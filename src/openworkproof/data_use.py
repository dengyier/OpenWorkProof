"""Short-lived data-use authorizations for a trusted issuer and a local reader.

A signature authenticates a snapshot. Dispatch still needs a read of the
current snapshot, a pinned authority, and the runner's atomic quota counter.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
from pathlib import Path
import re
import stat
from typing import TYPE_CHECKING

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

if TYPE_CHECKING:
    from openworkproof.agency import AgencyProfileHistory
    from openworkproof.models import AgentRequest, PolicyDecision, ToolRequestArguments
    from openworkproof.policy import AuthorizationContext, ProspectiveExecutionFacts


SCHEMA = "owp.use/1"
MAX_TTL = 900_000
MAX_REVISION = 2**31 - 1
_MAX_TIME = 2**53 - 1
_MAX_BYTES = 4096
_REQUEST = frozenset(("work", "binding", "purpose", "sources", "destinations", "limit"))
_BODY = _REQUEST.union(("schema", "revision", "state", "issuedAt", "expiresAt"))
_ID = re.compile(r"[A-Za-z0-9_-]{1,48}")
_WORK = re.compile(r"DL-[A-F0-9]{12}")


class DataUseError(ValueError):
    """A stable failure code, without the untrusted document or file path."""


def _require(ok: bool, code: str = "USE_INVALID") -> None:
    if not ok:
        raise DataUseError(code)


def _text(value, pattern) -> bool:
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _integer(value, lo: int, hi: int) -> bool:
    return type(value) is int and lo <= value <= hi


def _ids(values: list[str], minimum: int) -> bool:
    return (
        type(values) is list
        and minimum <= len(values) <= 2
        and all(_text(v, _ID) for v in values)
        and sorted(set(values)) == values
    )


def validate_request(request: dict) -> None:
    """Validate the issuer request subset, with no default scope or use."""
    _require(type(request) is dict and request.keys() == _REQUEST)
    _require(_text(request["work"], _WORK))
    _require(_text(request["binding"], r"[a-f0-9]{64}"))
    purpose = request["purpose"]
    _require(type(purpose) is str and purpose in ("lookup", "extract", "compare", "draft"))
    sources, destinations = request["sources"], request["destinations"]
    _require(_ids(sources, 1) and _ids(destinations, 0))
    _require(set(sources).isdisjoint(destinations))
    if purpose in ("lookup", "compare"):
        _require(not destinations and len(sources) == (1 if purpose == "lookup" else 2))
    _require(_integer(request["limit"], 1, 100))


def _validate(body: dict) -> None:
    _require(type(body) is dict and body.keys() == _BODY)
    _require(body["schema"] == SCHEMA and body["state"] in ("active", "revoked"))
    validate_request({k: body[k] for k in _REQUEST})
    _require(_integer(body["revision"], 1, MAX_REVISION))
    issued, expires = body["issuedAt"], body["expiresAt"]
    _require(_integer(issued, 0, _MAX_TIME) and _integer(expires, 1, _MAX_TIME))
    _require(1 <= expires - issued <= MAX_TTL)


def _unique(items: list) -> dict:
    obj = dict(items)
    _require(len(obj) == len(items))
    return obj


def _parse(raw: bytes) -> dict:
    _require(type(raw) is bytes and len(raw) <= _MAX_BYTES)
    try:
        obj = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
    except (ValueError, RecursionError) as error:
        raise DataUseError("USE_INVALID") from error
    _require(type(obj) is dict)
    return obj


def _canonical(obj: dict) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("ascii")


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _decode(value: str, size: int | None = None) -> bytes:
    _require(type(value) is str and 0 < len(value) <= _MAX_BYTES)
    _require(_text(value, r"[A-Za-z0-9_-]+"))
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except binascii.Error as error:
        raise DataUseError("USE_INVALID") from error
    _require((size is None or len(decoded) == size) and _encode(decoded) == value)
    return decoded


def generate_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def public_key(private: Ed25519PrivateKey) -> str:
    return _encode(private.public_key().public_bytes_raw())


def seal(body: dict, private: Ed25519PrivateKey) -> dict[str, str]:
    """Sign the canonical body bytes, using the issuer's separate signing identity."""
    _validate(body)
    raw = _canonical(body)
    return {"payload": _encode(raw), "signature": _encode(private.sign(raw))}


def verify(envelope: dict | bytes, key: str) -> dict:
    """Authenticate structure and signature only. A signed revocation is valid."""
    if type(envelope) is bytes:
        envelope = _parse(envelope)
    _require(type(envelope) is dict and envelope.keys() == {"payload", "signature"})
    raw = _decode(envelope["payload"])
    signature = _decode(envelope["signature"], 64)
    authority = Ed25519PublicKey.from_public_bytes(_decode(key, 32))
    try:
        authority.verify(signature, raw)
    except InvalidSignature as error:
        raise DataUseError("USE_SIGNATURE") from error
    body = _parse(raw)
    _validate(body)
    _require(_canonical(body) == raw)
    return body


def _read(path: Path, *, private: bool = False) -> bytes:
    # Do not block on special files. Parent directories belong to the operator.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        info = os.fstat(source.fileno())
        _require(stat.S_ISREG(info.st_mode) and info.st_size <= _MAX_BYTES)
        if private:
            _require(
                info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0 and info.st_nlink == 1,
                "USE_INSECURE_FILE",
            )
        raw = source.read(_MAX_BYTES + 1)
    _require(len(raw) <= _MAX_BYTES)
    return raw


def check_current(
    directory: Path,
    key: str,
    expected: dict,
    *,
    revision: int,
    now_ms: int,
    used: int,
) -> dict:
    """Check a single prospective use against trusted, server-derived facts.

    The service pins the expected revision and maintains a durable quota per
    work/revision. Call under its reservation lock before one new dispatch.
    """
    validate_request(expected)
    _require(_integer(revision, 1, MAX_REVISION) and _integer(now_ms, 0, _MAX_TIME))
    _require(_integer(used, 0, _MAX_TIME))
    try:
        body = verify(_read(Path(directory) / (expected["work"] + ".json")), key)
    except OSError as error:
        raise DataUseError("USE_UNAVAILABLE") from error
    _require(body["work"] == expected["work"], "USE_SCOPE")
    _require(body["state"] == "active", "USE_REVOKED")
    _require(body["revision"] == revision, "USE_REVISION")
    _require(body["issuedAt"] <= now_ms < body["expiresAt"], "USE_WINDOW")
    _require(all(body[k] == v for k, v in expected.items()), "USE_SCOPE")
    _require(used < body["limit"], "USE_QUOTA")
    return body


def authorize_tool_call_with_data_use(
    context: AuthorizationContext,
    profile_history: AgencyProfileHistory,
    request: AgentRequest,
    request_arguments: ToolRequestArguments,
    execution_facts: ProspectiveExecutionFacts | None = None,
    *,
    directory: Path,
    key: str,
    expected: dict,
    revision: int,
    used: int,
) -> PolicyDecision:
    """Narrow existing authorization, preserving all original denials unchanged."""
    from openworkproof.agency_policy import authorize_tool_call_with_agency_profile
    from openworkproof.models import PolicyDecision

    decision = authorize_tool_call_with_agency_profile(
        context, profile_history, request, request_arguments, execution_facts,
    )
    if not decision.allowed:
        return decision
    try:
        check_current(
            directory,
            key,
            expected,
            revision=revision,
            now_ms=int(context.transaction_time.timestamp() * 1000),
            used=used,
        )
    except DataUseError as error:
        return PolicyDecision(
            allowed=False, decision="deny", error_code=str(error),
            reason="current data-use authorization unavailable or insufficient",
        )
    return decision


if __name__ == "__main__":
    from openworkproof.data_use_cli import main

    raise SystemExit(main())
