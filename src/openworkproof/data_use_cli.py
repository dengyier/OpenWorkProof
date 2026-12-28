"""Local operator commands. Run with python -m openworkproof.data_use."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import stat
import sys
from tempfile import NamedTemporaryFile
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from openworkproof.data_use import (
    MAX_TTL,
    SCHEMA,
    DataUseError,
    _WORK,
    _canonical,
    _parse,
    _read,
    _require,
    generate_private_key,
    public_key,
    seal,
    validate_request,
    verify,
)


def _directory(path: Path, *, private: bool = False) -> None:
    info = path.lstat()
    _require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and info.st_mode & (0o077 if private else 0o022) == 0,
        "USE_INSECURE_DIRECTORY",
    )


def _sync(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write(path: Path, document: bytes, *, private: bool) -> None:
    temp = NamedTemporaryFile(dir=path.parent, prefix=".owp-", delete=False)
    name = Path(temp.name)
    try:
        with temp:
            temp.write(document)
            temp.flush()
            if not private:
                os.fchmod(temp.fileno(), 0o640)
            os.fsync(temp.fileno())
        os.replace(name, path)
        _sync(path.parent)
    finally:
        name.unlink(missing_ok=True)


def _init(path: Path, ledger: Path) -> None:
    _directory(path.parent)
    # Do not recreate a missing key or history silently.
    _require(not os.path.lexists(path), "USE_ALREADY_INITIALIZED")
    ledger.mkdir(mode=0o700)
    key = generate_private_key()
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as out:
        out.write(key.private_bytes_raw())
        out.flush()
        os.fsync(out.fileno())
    _sync(path.parent)
    print(public_key(key))


def _current(path: Path, work: str, key: str) -> dict | None:
    try:
        body = verify(_read(path), key)
    except FileNotFoundError:
        return None
    _require(body["work"] == work, "USE_SCOPE")
    return body


def _publish(args, ledger: Path) -> None:
    import fcntl

    _directory(args.key.parent)
    _directory(ledger, private=True)
    _directory(args.directory)
    destination = args.directory.resolve()
    _require(not args.key.resolve().is_relative_to(destination), "USE_PRIVATE_PATH")
    _require(not destination.is_relative_to(ledger.resolve()), "USE_PRIVATE_PATH")
    private = Ed25519PrivateKey.from_private_bytes(_read(args.key, private=True))
    key = public_key(private)
    if args.command == "issue":
        request = _parse(_read(args.request))
        validate_request(request)
        work = request["work"]
    else:
        work = args.work
        _require(_WORK.fullmatch(work), "USE_SCOPE")
    filename = work + ".json"
    head, out = ledger / filename, destination / filename
    with (ledger / ".lock").open("a+b") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        last = _current(head, work, key)
        current = _current(out, work, key)
        revision = last["revision"] if last else 0
        _require(args.expected_revision == revision, "USE_REVISION_CONFLICT")
        if args.command == "restore":
            # Only republish the issuer's latest signed head after a publication
            # interruption. Never sign another grant or overwrite a newer head.
            _require(
                last is not None and (current is None or current["revision"] < revision),
                "USE_RESTORE_CONFLICT",
            )
            body = last
            wire = _read(head)
        else:
            # An interrupted publication must never force operators to restore
            # an active grant merely to withdraw it.
            _require(
                current == last
                or (args.command == "revoke" and last is not None
                    and (current is None or current["revision"] < revision)),
                "USE_HEAD_CONFLICT",
            )
            now = time.time_ns() // 1_000_000
            if last:
                _require(now >= last["issuedAt"], "USE_CLOCK")
            if args.command == "issue":
                body = {
                    **request,
                    "schema": SCHEMA,
                    "state": "active",
                    "revision": revision + 1,
                    "issuedAt": now,
                    "expiresAt": now + args.ttl_ms,
                }
            else:
                _require(last is not None and last["state"] == "active", "USE_NO_ACTIVE_HEAD")
                body = {
                    **last,
                    "revision": revision + 1,
                    "state": "revoked",
                    "issuedAt": now,
                    "expiresAt": now + MAX_TTL,
                }
            wire = _canonical(seal(body, private)) + b"\n"
            _atomic_write(head, wire, private=True)
        _atomic_write(out, wire, private=False)
        _require(_current(out, work, key) == body, "USE_PUBLICATION_FAILED")
    print(_canonical(body).decode("ascii"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m openworkproof.data_use")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init", help="Create an issuer key once and print its public key").add_argument(
        "--key", type=Path, required=True
    )
    for command in ("issue", "revoke", "restore"):
        p = sub.add_parser(command)
        p.add_argument("--key", type=Path, required=True)
        p.add_argument("--directory", type=Path, required=True, help="Existing readable snapshot directory")
        p.add_argument("--expected-revision", type=int, required=True, help="Use 0 only for the first issue")
        p.add_argument("--confirm", action="store_true", required=True, help="Apply this reviewed change")
        if command == "issue":
            p.add_argument("--request", type=Path, required=True)
            p.add_argument("--ttl-ms", type=int, default=300_000)
        else:
            p.add_argument("--work", required=True)
    args = parser.parse_args(argv)
    try:
        _require(os.name == "posix", "USE_POSIX_REQUIRED")
        ledger = args.key.with_name(args.key.name + ".state")
        if args.command == "init":
            _init(args.key, ledger)
        else:
            _publish(args, ledger)
    except (DataUseError, OSError, ValueError) as error:
        code = str(error) if isinstance(error, DataUseError) else "USE_FILE_ERROR"
        print(code, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
