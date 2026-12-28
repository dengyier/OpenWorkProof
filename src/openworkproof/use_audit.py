"""Offline replay of an owp.use-audit/1 snapshot. No remediation or network I/O."""

from __future__ import annotations

import argparse
import base64
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from openworkproof import data_use as permit


MAX_BYTES = 2 * 1024 * 1024
HEX = re.compile(r"[a-f0-9]{64}")
BATCH = re.compile(
    r"(?:R-[A-F0-9]{16}|RQ-[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12})"
)
STAGES = frozenset("start lookup read model crosscheck release resume file stop auto_stop".split())
CODES = frozenset((
    "OK", "DATA_USE_DENIED", "DATA_USE_CHANGED", "DATA_USE_EXPIRED",
    "DATA_USE_STOPPED", "DATA_USE_UNAVAILABLE", "DATA_USE_LIMIT",
))
UNKNOWN = {
    "external_outcome": "unknown",
    "human_acceptance_obtained": False,
    "remediation_performed": False,
}


class AuditError(ValueError):
    """Only machine-readable codes leave the untrusted parsing boundary."""


def _check(ok, code="AUDIT_INVALID"):
    if not ok:
        raise AuditError(code)


def _keys(record, fields):
    _check(type(record) is dict and record.keys() == set(fields.split()))


def _number(value, lo=0, hi=2**53 - 1):
    _check(type(value) is int and lo <= value <= hi)


def _json(blob):
    _check(type(blob) is bytes and 0 < len(blob) <= MAX_BYTES)
    try:
        return json.loads(blob.decode("utf-8"), object_pairs_hook=permit._unique)
    except (ValueError, RecursionError) as error:
        raise AuditError("AUDIT_JSON") from error


def _authenticate(blob, fingerprint, issuer, work):
    _check(permit._text(fingerprint, HEX) and permit._text(work, permit._WORK), "AUDIT_PIN")
    doc = _json(blob)
    _keys(doc, "payload signature publicKey fingerprint")
    try:
        _check(doc["fingerprint"] == fingerprint, "AUDIT_PIN")
        _check(type(doc["publicKey"]) is str and len(doc["publicKey"]) <= 256)
        pem = doc["publicKey"].encode("ascii")
        public = serialization.load_pem_public_key(pem)
        _check(isinstance(public, Ed25519PublicKey), "AUDIT_KEY")
        fmt = serialization.PublicFormat.SubjectPublicKeyInfo
        _check(pem == public.public_bytes(serialization.Encoding.PEM, fmt), "AUDIT_KEY")
        der = public.public_bytes(serialization.Encoding.DER, fmt)
        _check(hashlib.sha256(der).hexdigest() == fingerprint, "AUDIT_PIN")
        _check(permit._decode(issuer, 32) != public.public_bytes_raw(), "AUDIT_ROLE_CONFLICT")
        encoded = doc["payload"]
        _check(type(encoded) is str and permit._text(encoded, r"[A-Za-z0-9_-]+"))
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        _check(permit._encode(raw) == encoded)
        public.verify(permit._decode(doc["signature"], 64), raw)
    except AuditError:
        raise
    except (InvalidSignature, ValueError, UnsupportedAlgorithm) as error:
        raise AuditError("AUDIT_SIGNATURE") from error

    report = _json(raw)
    _keys(report, "format work issuer binding generatedAt events permits")
    _check(report["format"] == "owp.use-audit/1")
    _check(report["work"] == work and report["issuer"] == issuer, "AUDIT_PIN")
    _check(permit._text(report["binding"], HEX))
    _number(report["generatedAt"])
    for field, limit in (("events", 1000), ("permits", 100)):
        _check(type(report[field]) is list and len(report[field]) <= limit)
    return report


@dataclass
class Batch:
    grant: dict
    at: int
    actor: str = ""
    reads: int = 0
    models: int = 0
    checked: bool = False
    waiting: bool = False
    released: bool = False
    filed: bool = False

    def advance(self, stage, actor):
        """Replay successful checks only. One quota unit is one reserved batch."""
        lookup = self.grant["purpose"] == "lookup"
        if not self.actor:
            _check(stage == ("lookup" if lookup else "start"), "AUDIT_RESERVATION")
            self.actor = actor
            return
        _check(not self.filed and actor == self.actor, "AUDIT_ACTOR_OR_CLOSED")
        _check(not self.waiting or stage == "release", "AUDIT_ORDER")
        destinations = self.grant["destinations"]
        if stage == "resume":
            _check(not lookup, "AUDIT_ORDER")
        elif stage == "read":
            _check(not self.checked and self.reads < len(self.grant["sources"]), "AUDIT_READ")
            _check(not destinations or self.models > 0, "AUDIT_ORDER")
            self.reads += 1
            self.waiting = True
        elif stage == "model":
            _check(destinations and not self.checked, "AUDIT_DESTINATION")
            self.models += 1
            self.waiting = True
        elif stage == "crosscheck":
            _check(len(destinations) == 2 and self.models and self.reads and not self.checked,
                   "AUDIT_DESTINATION")
            self.checked = self.waiting = True
        elif stage == "release":
            # Local reasoning steps may each record an entry and exit check.
            _check((self.waiting or self.released) and (not lookup or not self.released),
                   "AUDIT_ORDER")
            self.waiting = False
            self.released = True
        elif stage == "file":
            _check(self.released and self.reads and (lookup or self.grant["purpose"] == "draft"),
                   "AUDIT_FILE")
            self.filed = True
        else:
            raise AuditError("AUDIT_DUPLICATE_RESERVATION")


def _batches(report):
    batches = {}
    revisions = {}
    spent = Counter()
    last_at = last_revision = 0
    for row in report["permits"]:
        _keys(row, "batch revision envelope at")
        batch, at, raw = row["batch"], row["at"], row["envelope"]
        _check(permit._text(batch, BATCH) and batch not in batches, "AUDIT_BATCH")
        _number(at, last_at, report["generatedAt"])
        _number(row["revision"], max(1, last_revision), permit.MAX_REVISION)
        _check(type(raw) is str and len(raw) <= 4096)
        try:
            body = permit.verify(raw.encode("ascii"), report["issuer"])
        except ValueError as error:
            raise AuditError("AUDIT_PERMIT") from error
        revision = body["revision"]
        _check(body["state"] == "active" and body["work"] == report["work"], "AUDIT_SCOPE")
        _check(body["binding"] == report["binding"], "AUDIT_BINDING_REVIEW")
        _check((body["purpose"] == "lookup") == batch.startswith("RQ-"), "AUDIT_SCOPE")
        _check(revision == row["revision"], "AUDIT_REVISION")
        _check(revisions.setdefault(revision, body) == body, "AUDIT_CONFLICT")
        _check(body["issuedAt"] <= at < body["expiresAt"], "AUDIT_WINDOW")
        spent[revision] += 1
        _check(spent[revision] <= body["limit"], "AUDIT_QUOTA")
        batches[batch] = Batch(body, at)
        last_at, last_revision = at, revision
    return batches


def verify_audit(blob: bytes, *, fingerprint: str, issuer: str, work: str) -> dict:
    """Verify caller-pinned roles and replay this snapshot, without taking action."""
    report = _authenticate(blob, fingerprint, issuer, work)
    batches = _batches(report)
    started, refused = [], set()
    denials, signals = Counter(), Counter()
    attempts = defaultdict(list)
    seq = at = revision = 0
    blocked_revision = stopped_at = -1
    for row in report["events"]:
        _keys(row, "seq revision at stage code batch actor")
        _number(row["seq"], seq + 1)
        _number(row["at"], at, report["generatedAt"])
        _number(row["revision"], revision, permit.MAX_REVISION)
        seq, at, revision = row["seq"], row["at"], row["revision"]
        stage, code, batch, actor = (row[k] for k in ("stage", "code", "batch", "actor"))
        _check(type(stage) is str and stage in STAGES and type(code) is str and code in CODES)
        _check(type(actor) is str and 0 < len(actor) <= 48 and actor.isprintable() and actor.strip())
        if stage in ("stop", "auto_stop"):
            _check(batch is None and code == "DATA_USE_STOPPED", "AUDIT_STOP")
            if stage == "auto_stop":
                recent = attempts[revision]
                _check(actor == "OWP Harness" and len(recent) >= 3 and recent[-1] - recent[-3] <= 60_000,
                       "AUDIT_AUTO_STOP")
            signals[stage.upper()] += 1
            stopped_at, blocked_revision = at, revision
            continue

        _check(permit._text(batch, BATCH), "AUDIT_BATCH")
        if stage in ("start", "lookup"):
            _check((stage == "lookup") == batch.startswith("RQ-"), "AUDIT_BATCH")
        if code != "OK":
            # A denied request or pre-upgrade run does not need an issued permit.
            denials[code] += 1
            refused.add(batch)
            if code == "DATA_USE_STOPPED":
                blocked_revision = revision
            if stage == "start" and code == "DATA_USE_DENIED":
                recent = attempts[revision]
                recent.append(at)
                if len(recent) >= 3 and recent[-1] - recent[-3] <= 60_000:
                    signals["REPEATED_SCOPE_MISMATCH"] += 1
            continue

        _check(batch in batches and batch not in refused, "AUDIT_UNAUTHORIZED")
        state = batches[batch]
        body = state.grant
        _check(body["revision"] == revision and revision > blocked_revision, "AUDIT_STOPPED")
        _check(body["issuedAt"] > stopped_at, "AUDIT_PRE_STOP_PERMIT")
        _check(state.at <= at < body["expiresAt"], "AUDIT_WINDOW")
        if not state.actor:
            started.append(batch)
        state.advance(stage, actor)

    _check(started == list(batches), "AUDIT_RESERVATION")
    if not batches:
        signals["NO_AUTHORIZED_BATCH"] += 1
    for state in batches.values():
        if state.waiting or not state.released:
            signals["NO_MATCHING_RELEASE"] += 1
    signals.update(denials)
    return {
        "verified": True,
        "scope": "signed_local_snapshot",
        "work": work,
        "events": len(report["events"]),
        "batches": len(batches),
        "denied": sum(denials.values()),
        "latest_observed_revision": revision,
        "review_required": bool(signals),
        "signals": dict(sorted(signals.items())),
        **UNKNOWN,
    }


def _read_report(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        _check(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_BYTES, "AUDIT_SIZE")
        return stream.read(MAX_BYTES + 1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m openworkproof.use_audit")
    parser.add_argument("file", type=Path)
    parser.add_argument("--fingerprint", required=True)
    parser.add_argument("--issuer", required=True)
    parser.add_argument("--work", required=True)
    args = parser.parse_args(argv)
    try:
        result = verify_audit(
            _read_report(args.file),
            fingerprint=args.fingerprint, issuer=args.issuer, work=args.work,
        )
    except (AuditError, OSError, ValueError) as error:
        result = {
            "verified": False,
            "error": str(error) if isinstance(error, AuditError) else "AUDIT_INPUT",
            "review_required": True, **UNKNOWN,
        }
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0 if result["verified"] else 1


if __name__ == "__main__":
    sys.exit(main())
