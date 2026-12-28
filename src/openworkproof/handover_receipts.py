"""Offline reconciliation of one signed local handover and its receiver records.

Only an independent pinned receiving authority can confirm business acceptance.
No network, delivery, retry, credential discovery or remediation is performed.
"""

from __future__ import annotations

import argparse
from hashlib import sha256
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from openworkproof.data_use import _WORK, _decode, _encode, _text
from openworkproof.handover_audit import (
    _Arguments, _canonical, _identity, _operation, _verified_snapshot,
)
from openworkproof.use_audit import HEX, _check, _json, _keys, _number, _read_report

SCHEMA = "openworkproof.handover-receipt.v1"
MAX_RECEIPTS = 512
RECORD_BYTES = 4096


def recipient_fingerprint(tenant: str, owner: str) -> str:
    """Tenant-scoped pseudonymous binding. Keep the actual account directory private."""
    _check(_text(tenant, HEX))
    _identity(owner)
    return sha256(_canonical(["handover.recipient.v1", tenant, owner])).hexdigest()


def _validate(record: dict) -> None:
    _keys(record, "schema id seq tenant work binding purpose revision operation recipient decision at supersedes")
    _check(record["schema"] == SCHEMA and record["decision"] in ("accepted", "rejected"))
    for key in ("id", "tenant", "binding", "operation", "recipient"):
        _check(_text(record[key], HEX))
    _check(_text(record["work"], _WORK))
    _check(_text(record["purpose"], r"[a-z][a-z0-9._-]{0,63}"))
    _number(record["seq"], 1)
    _number(record["revision"], 1)
    _number(record["at"])
    previous = record["supersedes"]
    _check(previous is None or (_text(previous, HEX) and previous != record["id"]))


def sign_receiver_record(record: dict, private_key: Ed25519PrivateKey) -> bytes:
    """For the receiving authority only, after it has committed its own decision."""
    _validate(record)
    signature = private_key.sign(_canonical(record))
    return _canonical({"payload": record, "signature": _encode(signature)})


def _authenticate_records(receipts: list[bytes], receiver_key: str, local_key: str) -> list[dict]:
    _check(type(receipts) is list and 0 < len(receipts) <= MAX_RECEIPTS)
    raw = _decode(receiver_key, 32)
    _check(raw != _decode(local_key, 32))
    receiver = Ed25519PublicKey.from_public_bytes(raw)
    records = []
    for blob in receipts:
        _check(type(blob) is bytes and 0 < len(blob) <= RECORD_BYTES)
        doc = _json(blob)
        _keys(doc, "payload signature")
        body = doc["payload"]
        _validate(body)
        receiver.verify(_decode(doc["signature"], 64), _canonical(body))
        records.append(body)
    return records


def _compare(records, scope, released_at, result):
    """Replayed identical events count once. Independent acceptances cannot merge."""
    unique = {_canonical(entry): entry for entry in records}
    ordered = sorted(unique.values(), key=lambda r: (r["seq"], r["id"]))
    by_id = {entry["id"]: entry for entry in ordered}
    result["receipt_count"] = len(ordered)
    result["history"] = [{k: r[k] for k in ("id","seq","at","decision","supersedes")}
                         for r in ordered]
    if len(by_id) != len(ordered) or len({r["seq"] for r in ordered}) != len(ordered):
        return dict(result, external_outcome="conflict", reason="conflicting_history")
    heads = {}
    for entry in ordered:
        if entry["at"] < released_at or any(entry[k] != v for k,v in scope.items()):
            return dict(result, external_outcome="conflict", reason="scope_mismatch")
        prior = entry["supersedes"]
        if prior is not None:
            if prior not in by_id:
                return dict(result, reason="missing_history")
            if prior not in heads or entry["at"] < heads[prior]["at"]:
                return dict(result, external_outcome="conflict", reason="conflicting_history")
            del heads[prior]
        heads[entry["id"]] = entry
    if len(heads) != 1:
        duplicate = all(entry["decision"] == "accepted" for entry in heads.values())
        return dict(result, external_outcome="conflict",
                    reason="duplicate_acceptance" if duplicate else "conflicting_history")
    if next(iter(heads.values()))["decision"] == "rejected":
        return dict(result, external_outcome="conflict", reason="receiver_rejected")
    return dict(result, external_outcome="accepted",
                reason="corrected" if len(by_id) > 1 else "matched")


def reconcile_handover_receipts(
    blob: bytes, *, key: str, tenant: str, work: str, receiver_key: str,
    receipts: list[bytes] | None, revision: int | None = None,
) -> dict:
    """Check all available receiving records for one operation, never an agent verdict.

    Pass the full history for the operation, including superseded records. None
    means the feed is unavailable. An empty list means no corresponding receipt.
    Supplying an older revision is historical review only, never authorization.
    """
    local, payload = _verified_snapshot(blob, key=key, tenant=tenant, work=work)
    result = {
        "source": "receiver_reconciliation", "verification": local["verification"],
        "local_receipt": local["receipt"], "external_outcome": "unknown",
        "reason": "unverified_local", "receiver_verification": "UNKNOWN",
        "tenant": None, "work": None, "revision": None, "operation": None,
        "receipt_count": 0, "history": [], "human_acceptance_obtained": False,
    }
    if payload is None:
        return result
    rev = local["revision"] if revision is None else revision
    if type(rev) is not int or not 1 <= rev <= local["revision"]:
        return dict(result, reason="invalid_revision")
    result.update(tenant=tenant, work=work, revision=rev)
    # The verified local state machine requires a matching acceptance before
    # a view. A pending approval or a denial is not proof of a local return.
    released = next((e for e in payload["events"] if e["revision"] == rev and e["kind"] == "viewed"), None)
    if released is None:
        return dict(result, reason="missing_local_release")
    scope = {k: payload[k] for k in ("tenant", "work", "binding", "purpose")}
    scope.update(revision=rev, operation=_operation(payload, rev),
                 recipient=recipient_fingerprint(tenant, payload["owner"]))
    result["operation"] = released["operation"]
    if receipts is None:
        return dict(result, reason="source_unavailable")
    if not receiver_key:
        return dict(result, reason="missing_receiver_key")
    if type(receipts) is list and not receipts:
        return dict(result, reason="missing_receipt")
    try:
        records = _authenticate_records(receipts, receiver_key, key)
    except (InvalidSignature, ValueError, RecursionError, UnsupportedAlgorithm):
        return dict(result, reason="unverified_receiver", receiver_verification="FAILED")
    result["receiver_verification"] = "VERIFIED"
    return _compare(records, scope, released["at"], result)


def main(argv: list[str] | None = None) -> int:
    parser = _Arguments(prog="python -m openworkproof.handover_receipts", allow_abbrev=False)
    parser.add_argument("file", type=Path)
    parser.add_argument("--key", required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--receiver-key", required=True)
    parser.add_argument("--receipt", action="append", type=Path, default=[])
    parser.add_argument("--revision", type=int)
    try:
        args = parser.parse_args(argv)
        _check(len(args.receipt) <= MAX_RECEIPTS)
        records = []
        for path in args.receipt:
            entry = _read_report(path)
            _check(len(entry) <= RECORD_BYTES)
            records.append(entry)
        report = reconcile_handover_receipts(
            _read_report(args.file), key=args.key, tenant=args.tenant, work=args.work,
            receiver_key=args.receiver_key, receipts=records, revision=args.revision,
        )
    except (argparse.ArgumentError, OSError, ValueError):
        report = {"verification":"UNKNOWN", "external_outcome":"unknown",
                  "reason":"unavailable_input", "human_acceptance_obtained":False}
    print(_canonical(report).decode("utf-8"))
    return {"accepted":0, "conflict":1, "unknown":2}[report["external_outcome"]]


if __name__ == "__main__":
    raise SystemExit(main())
