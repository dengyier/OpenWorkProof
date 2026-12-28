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
import sys
import unicodedata

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from openworkproof.data_use import _WORK, _decode, _text
from openworkproof.use_audit import (
    HEX, AuditError, _check, _json, _keys, _number, _read_report,
)


_DECISIONS = {"grant", "hold", "retain", "revoke", "stop"}
_ACTIONS = {"fetched", "prepared", "accepted", "rejected", "viewed", "discarded"}
_UPSTREAM = {"upstream_unknown", "upstream_stale", "upstream_gap",
             "upstream_revoked", "upstream_reapproval"}
_QUOTA = {"quota_exceeded", "quota_unknown", "quota_pending"}
_ATTEMPT_ACTIONS = {"prepare", "approve", "reject", "view"}
_DENIALS = _UPSTREAM | _QUOTA | {
    "revision_conflict", "inactive", "operation_conflict", "stage_conflict", "invalid_source",
    "role_denied", "scope_conflict", "source_changed",
}

_INGRESS_CODES = _DENIALS | {"ok", "not_current", "unavailable", "clock_regressed"}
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


def _operation(payload, revision):
    scope = [payload[k] for k in ("purpose", "tenant", "work", "binding")]
    return hashlib.sha256(_canonical([*scope, revision])).hexdigest()


def _check_attempt(event, owner, reviewer):
    """A signed attempt is request context, not evidence of execution."""
    item = event["attempt"]
    _keys(item, "id action revision")
    _number(item["revision"], 1)
    action, kind, code = item["action"], event["kind"], event["code"]
    _check(_text(item["id"], HEX) and type(action) is str and action in _ATTEMPT_ACTIONS,
           "HANDOVER_ATTEMPT")
    if kind == "denied":
        actor = event["actor"]
        expected = reviewer if action in ("approve", "reject") else owner
        _check(actor in (owner, reviewer) and (actor != expected) == (code == "role_denied"),
               "HANDOVER_ATTEMPT_ROLE")
        if code == "role_denied":
            return
        if code == "revision_conflict":
            _check(item["revision"] != event["revision"], "HANDOVER_ATTEMPT_REVISION")
            return
    else:
        expected = {"fetched":"prepare", "prepared":"prepare", "discarded":"prepare",
                    "accepted":"approve", "rejected":"reject", "viewed":"view"}
        _check(expected.get(kind) == action, "HANDOVER_ATTEMPT_ACTION")
    _check(item["revision"] == event["revision"], "HANDOVER_ATTEMPT_REVISION")


def _valid_denial(code, actor, owner, reviewer, current, stage, fetched, action):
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
    if code in _UPSTREAM:
        return action in (None, "prepare", "view", "approve")
    if code in _QUOTA:
        if actor == reviewer:
            return stage == "prepared" and action in (None, "approve")
        return stage == "accepted" and action in (None, "view") and code != "quota_exceeded"
    if code in ("invalid_source", "source_changed"):
        if action == "reject" or (actor == owner and stage != "accepted" and action == "view"):
            return False
        if actor == owner and code == "invalid_source" and stage == "accepted" and action == "prepare":
            return False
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
    for seq, event in enumerate(payload["events"], start=1):
        has_attempt = type(event) is dict and "attempt" in event
        _keys(event, "seq at kind revision actor operation code expiresAt" +
              (" attempt" if has_attempt else ""))
        _number(event["seq"], seq, seq)
        _number(event["at"], at, payload["asOf"])
        at = event["at"]
        rev, end = event["revision"], event["expiresAt"]
        _number(rev, 1)
        _number(end, 1)
        kind, actor, op, code = (event[k] for k in ("kind", "actor", "operation", "code"))
        _check(type(kind) is str and type(code) is str)
        role = _identity(actor)
        if has_attempt:
            _check_attempt(event, owner, reviewer)
        attempt = event.get("attempt", {})
        pending_key = (rev, attempt.get("id"))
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
                code, actor, owner, reviewer, active and at < end, stage, fetched, attempt.get("action"),
            ), "HANDOVER_DENIAL")
            changed |= code == "source_changed"
            continue
        _check(kind in _ACTIONS, "HANDOVER_ACTION")
        _check(op == _operation(payload, rev), "HANDOVER_OPERATION")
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
                expected_code = code if code in _UPSTREAM else "source_changed"
            _check(pending[pending_key] > 0 and code == expected_code, "HANDOVER_DISCARD")
            changed |= code == "source_changed"
            pending[pending_key] -= 1
            continue
        _check(not changed or kind == "rejected", "HANDOVER_SOURCE_CHANGED")
        _check(active and at < end and code == "ok", "HANDOVER_INACTIVE")
        if kind == "fetched":
            _check(stage == "idle", "HANDOVER_FETCH")
            fetched = True
            pending[pending_key] += 1
        elif kind == "prepared":
            _check(stage == "idle" and pending[pending_key] > 0, "HANDOVER_PREPARE")
            pending[pending_key] -= 1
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


def _verified_snapshot(blob, *, key, tenant, work):
    """Return the replayed payload only on successful authentication and replay."""
    if not key or not tenant or not work:
        return _failure("UNKNOWN", "HANDOVER_MISSING_PIN"), None
    try:
        payload = _authenticate(blob, key, tenant, work)
        return _replay(payload), payload
    except InvalidSignature:
        return _failure("FAILED", "HANDOVER_SIGNATURE"), None
    except AuditError as error:
        return _failure("FAILED", str(error)), None
    except (ValueError, RecursionError, UnsupportedAlgorithm):
        return _failure("FAILED", "HANDOVER_INVALID"), None


def verify_handover(blob: bytes, *, key: str, tenant: str, work: str) -> dict:
    """Return the existing non-identifying aggregate, without event projections."""
    report, _ = _verified_snapshot(blob, key=key, tenant=tenant, work=work)
    return report


def _ingress_claims(payload, records):
    if records is None:
        return [], "missing"
    try:
        _check(type(records) is list and len(records) <= 10_000)
        checked = []
        for row in records:
            _keys(row, "tenant work operation attempt event revision action layer code at")
            _number(row["revision"], 1)
            _number(row["at"])
            _check(row["work"] == payload["work"] and row["tenant"] == payload["tenant"])
            _check(row["operation"] == _operation(payload, row["revision"]))
            _check(_text(row["event"], HEX) and _text(row["attempt"], HEX))
            _check(type(row["action"]) is str and row["action"] in _ATTEMPT_ACTIONS)
            _check(type(row["code"]) is str and row["code"] in _INGRESS_CODES)
            _check(row["layer"] in ("harness", "sandbox", "unknown"))
            _check(row["code"] != "ok" or row["layer"] == "sandbox")
            _check(row["layer"] != "unknown" or row["code"] == "unavailable")
            checked.append(dict(row))
        return checked, "reported" if checked else "empty"
    except AuditError:
        return [], "invalid"


def verify_handover_evidence(blob: bytes, *, key: str, tenant: str, work: str,
                             ingress: list[dict] | None = None) -> dict:
    """Separate authenticated local events from unverified ingress declarations."""
    report, payload = _verified_snapshot(blob, key=key, tenant=tenant, work=work)
    events = []
    claims, status = [], "unbound"
    if payload is not None:
        claims, status = _ingress_claims(payload, ingress)
        for row in payload["events"]:
            attempt = row.get("attempt")
            events.append({
                "source": "sandbox_signed", "tenant": tenant, "work": work,
                **{k: row[k] for k in ("seq", "at", "kind", "revision", "code", "operation")},
                "attempt": attempt,
                "attemptOperation": _operation(payload, attempt["revision"]) if attempt else None,
            })
    return {**report, "signed_events": events, "ingress": claims, "ingress_status": status,
            "ingress_source": "harness_declaration"}


def verified_attempts(blob: bytes, *, key: str, tenant: str, work: str) -> list[dict]:
    """Project only signed operations with an explicit attempt. Never infer an old ID."""
    evidence = verify_handover_evidence(blob, key=key, tenant=tenant, work=work)
    return [{
        "tenant": tenant, "work": work, "operation": row["attemptOperation"],
        "attempt": row["attempt"]["id"], "action": row["attempt"]["action"],
        "revision": row["attempt"]["revision"], "layer": "sandbox",
        "event": hashlib.sha256(_canonical([tenant, work, row["seq"]])).hexdigest(),
        **{k: row[k] for k in ("at", "seq", "code", "kind")},
    } for row in evidence["signed_events"] if row["attempt"] is not None]


class _Arguments(argparse.ArgumentParser):
    def parse_args(self, args=None, namespace=None):
        # An unpadded raw Ed25519 key may start with '-' (base64url).
        parts = []
        for arg in sys.argv[1:] if args is None else args:
            if (parts and parts[-1] in ("--key", "--receiver-key")
                    and _text(arg, r"-[A-Za-z0-9_-]{42}")):
                parts[-1] += "=" + arg
            else:
                parts.append(arg)
        return super().parse_args(parts, namespace)

    def error(self, message):
        raise argparse.ArgumentError(None, "missing or invalid audit arguments")


def main(argv: list[str] | None = None) -> int:
    parser = _Arguments(prog="python -m openworkproof.handover_audit", allow_abbrev=False)
    parser.add_argument("file", type=Path)
    parser.add_argument("--key", required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--evidence", action="store_true", help="include signed event references")
    parser.add_argument("--ingress", type=Path, help="separate unverified Harness declarations")
    try:
        args = parser.parse_args(argv)
        blob = _read_report(args.file)
        pins = dict(key=args.key, tenant=args.tenant, work=args.work)
        if args.evidence or args.ingress is not None:
            claims = status = None
            if args.ingress is not None:
                try:
                    claims = _json(_read_report(args.ingress))
                    _check(type(claims) is list)
                except OSError:
                    status = "unavailable"
                except ValueError:
                    status = "invalid"
            report = verify_handover_evidence(blob, **pins, ingress=claims)
            if status and report["verification"] == "VERIFIED":
                report["ingress_status"] = status
        else:
            report = verify_handover(blob, **pins)
    except argparse.ArgumentError:
        report = _failure("UNKNOWN", "HANDOVER_ARGUMENTS")
    except OSError:
        report = _failure("UNKNOWN", "HANDOVER_UNAVAILABLE")
    except ValueError:
        report = _failure("FAILED", "HANDOVER_INVALID")
    print(_canonical(report).decode("utf-8"))
    if report.get("ingress_status") in ("invalid", "unavailable"):
        return 1 if report["ingress_status"] == "invalid" else 2
    return {"VERIFIED": 0, "FAILED": 1, "UNKNOWN": 2}[report["verification"]]


if __name__ == "__main__":
    raise SystemExit(main())
