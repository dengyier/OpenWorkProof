"""Replay a signed local handover snapshot using separately pinned trust.

This verifier never imports the handover service or opens its database. A
receipt records the local inbox decision for the snapshot's last revision.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import unicodedata

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from openworkproof.data_use import _WORK, _decode, _text
from openworkproof.use_audit import (
    HEX, AuditError, _check, _json, _keys, _number, _read_report,
)


_DECISIONS = {"grant", "hold", "retain", "revoke", "stop"}
_ACTIONS = {"fetched", "prepared", "accepted", "rejected", "viewed", "discarded"}
_DENIALS = {
    "revision_conflict", "inactive", "operation_conflict", "stage_conflict", "invalid_source",
    "role_denied", "scope_conflict", "source_changed",
}

_BOUNDARY = {
    "scope": "signed_local_handover_snapshot",
    "human_acceptance_obtained": False,
    "external_outcome": "unknown",
}


def _canonical(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":"),
    ).encode("utf-8")


def _identity(name: str) -> str:
    _check(type(name) is str and 1 <= len(name) <= 48, "HANDOVER_IDENTITY")
    _check(unicodedata.normalize("NFKC", name) == name, "HANDOVER_IDENTITY")
    parts = name.translate(str.maketrans("._'-", "    ")).split(" ")
    _check(all(part and all(c.isalpha() or c.isdecimal() for c in part) for part in parts),
           "HANDOVER_IDENTITY")
    return name.upper()


def _authenticate(blob: bytes, key: str, tenant: str, work: str) -> dict:
    _check(_text(tenant, HEX) and _text(work, _WORK), "HANDOVER_PIN")
    envelope = _json(blob)
    _keys(envelope, "payload signature")
    payload = envelope["payload"]
    _keys(payload, "schema tenant work binding purpose recipient fields owner reviewer events asOf")
    verifier = Ed25519PublicKey.from_public_bytes(_decode(key, 32))
    verifier.verify(_decode(envelope["signature"], 64), _canonical(payload))
    _check(payload["tenant"] == tenant and payload["work"] == work, "HANDOVER_PIN")
    _check(
        payload["schema"] == "openworkproof.handover.v1" and _text(payload["binding"], HEX)
        and payload["purpose"] == "handover.v1" and payload["recipient"] == "owner"
        and payload["fields"] == ["openCount", "nextDue"],
        "HANDOVER_SCOPE",
    )
    _number(payload["asOf"])
    _check(type(payload["events"]) is list and payload["events"], "HANDOVER_EMPTY")
    return payload


def _valid_denial(code, actor, owner, reviewer, current, stage, fetched):
    """Check only denials reachable by that role at this stage."""
    if code not in _DENIALS:
        return False
    participant = actor in (owner, reviewer)
    conflicts = actor.upper() in (owner.upper(), reviewer.upper())
    if code == "role_denied":
        return conflicts
    if conflicts and not participant:
        return False
    if code == "revision_conflict":
        return True
    if code == "scope_conflict":
        return not participant
    if code == "inactive":
        return not current
    if not current or not participant:
        return False
    if code in ("invalid_source", "source_changed"):
        if actor == reviewer:
            return stage == "prepared"
        if code == "invalid_source":
            return stage in ("idle", "accepted")
        return fetched and stage in ("idle", "prepared", "accepted")
    return code in ("operation_conflict", "stage_conflict")


def _replay(payload: dict) -> dict:
    owner, reviewer = payload["owner"], payload["reviewer"]
    roles = {_identity(owner), _identity(reviewer)}
    _check(len(roles) == 2, "HANDOVER_ROLES")
    pending = Counter()
    counts = Counter()
    expiry = {}
    revision = at = 0
    active = fetched = changed = False
    stage = "idle"
    scope = [payload[k] for k in ("purpose", "tenant", "work", "binding")]

    for seq, event in enumerate(payload["events"], start=1):
        _keys(event, "seq at kind revision actor operation code expiresAt")
        _number(event["seq"], seq, seq)
        _number(event["at"], at, payload["asOf"])
        at = event["at"]
        rev, end = event["revision"], event["expiresAt"]
        _number(rev, 1)
        _number(end, 1)
        kind, actor, op, code = (event[k] for k in ("kind", "actor", "operation", "code"))
        _check(type(kind) is str and type(code) is str)
        role = _identity(actor)
        counts[kind] += 1
        if kind in _DECISIONS:
            _check(rev == revision + 1 and op is None and code == "ok", "HANDOVER_REVISION")
            if kind == "stop":
                _check(active and at < end and actor in (owner, reviewer), "HANDOVER_STOP")
            else:
                _check(role not in roles, "HANDOVER_ROLES")
            if kind == "grant":
                _check(at < end <= at + 86_400_000, "HANDOVER_EXPIRY")
            else:
                _check(revision and end == expiry[revision], "HANDOVER_EXPIRY")
                if kind == "retain":
                    _check(active and at < end, "HANDOVER_RETAIN")
            revision = rev
            expiry[rev] = end
            active = kind in ("grant", "retain")
            fetched = changed = False
            stage = "idle"
            continue

        # Only an in-flight discard may refer to a prior authorization.
        _check(end == expiry.get(rev) and (kind == "discarded" or rev == revision),
               "HANDOVER_REVISION")
        if kind == "denied":
            _check(op is None and _valid_denial(
                code, actor, owner, reviewer, active and at < end, stage, fetched,
            ), "HANDOVER_DENIAL")
            changed |= code == "source_changed"
            continue
        _check(kind in _ACTIONS, "HANDOVER_ACTION")
        _check(op == hashlib.sha256(_canonical([*scope, rev])).hexdigest(), "HANDOVER_OPERATION")
        expected_actor = reviewer if kind in ("accepted", "rejected") else owner
        _check(actor == expected_actor, "HANDOVER_ROLES")
        if kind == "discarded":
            if rev != revision:
                expected_code = "revision_conflict"
            elif at >= end:
                expected_code = "inactive"
            elif stage != "idle":
                expected_code = "stage_conflict"
            else:
                expected_code = "source_changed"
            _check(pending[rev] > 0 and code == expected_code, "HANDOVER_DISCARD")
            changed |= code == "source_changed"
            pending[rev] -= 1
            continue
        _check(not changed or kind == "rejected", "HANDOVER_SOURCE_CHANGED")
        _check(active and at < end and code == "ok", "HANDOVER_INACTIVE")
        if kind == "fetched":
            _check(stage == "idle", "HANDOVER_FETCH")
            fetched = True
            pending[rev] += 1
        elif kind == "prepared":
            _check(stage == "idle" and pending[rev] > 0, "HANDOVER_PREPARE")
            pending[rev] -= 1
            stage = kind
        elif kind in ("accepted", "rejected"):
            _check(stage == "prepared", "HANDOVER_RECEIPT")
            stage = kind
        elif kind == "viewed":
            _check(stage == "accepted", "HANDOVER_VIEW")

    expired = payload["asOf"] >= expiry[revision]
    return {
        "verification": "VERIFIED",
        "expired": expired,
        "receipt": stage if not expired and stage in ("accepted", "rejected") else "unknown",
        "revision": revision, "as_of_ms": payload["asOf"], "events": len(payload["events"]),
        "accepted_count": counts["accepted"], "rejected_count": counts["rejected"],
        "denied_count": counts["denied"], "discarded_count": counts["discarded"],
        "pending_fetches": sum(pending.values()), **_BOUNDARY,
    }


def _failure(status: str, reason: str) -> dict:
    return {"verification": status, "receipt": "unknown", "reason": reason, **_BOUNDARY}


def verify_handover(blob: bytes, *, key: str, tenant: str, work: str) -> dict:
    """Return a bounded, non-identifying report for one supplied snapshot."""
    if not key or not tenant or not work:
        return _failure("UNKNOWN", "HANDOVER_MISSING_PIN")
    try:
        return _replay(_authenticate(blob, key, tenant, work))
    except InvalidSignature:
        return _failure("FAILED", "HANDOVER_SIGNATURE")
    except AuditError as error:
        return _failure("FAILED", str(error))
    except (ValueError, RecursionError, UnsupportedAlgorithm):
        return _failure("FAILED", "HANDOVER_INVALID")


class _Arguments(argparse.ArgumentParser):
    def error(self, message):
        raise argparse.ArgumentError(None, "missing or invalid audit arguments")


def main(argv: list[str] | None = None) -> int:
    parser = _Arguments(prog="python -m openworkproof.handover_audit", allow_abbrev=False)
    parser.add_argument("file", type=Path)
    parser.add_argument("--key", required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--work", required=True)
    try:
        args = parser.parse_args(argv)
        report = verify_handover(
            _read_report(args.file), key=args.key, tenant=args.tenant, work=args.work,
        )
    except argparse.ArgumentError:
        report = _failure("UNKNOWN", "HANDOVER_ARGUMENTS")
    except OSError:
        report = _failure("UNKNOWN", "HANDOVER_UNAVAILABLE")
    except ValueError:
        report = _failure("FAILED", "HANDOVER_INVALID")
    print(_canonical(report).decode("utf-8"))
    return {"VERIFIED": 0, "FAILED": 1, "UNKNOWN": 2}[report["verification"]]


if __name__ == "__main__":
    raise SystemExit(main())
