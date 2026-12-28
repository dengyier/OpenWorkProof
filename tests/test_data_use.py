"""Offline authority conformance. The only keys here are temporary test keys."""

import base64
import json

import pytest

from openworkproof import data_use as use


REQUEST = {
    "work": "DL-A123456789BC",
    "binding": "b" * 64,
    "purpose": "extract",
    "sources": ["orders"],
    "destinations": ["approved-model"],
    "limit": 2,
}
NOW = 1_767_225_605_000  # 2026-01-01, 00:00:05 UTC


def grant(**changes):
    return {
        **REQUEST, "schema": "owp.use/1", "revision": 1, "state": "active",
        "issuedAt": NOW, "expiresAt": NOW + 900_000, **changes,
    }


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def test_signature_wire_format():
    private = use.generate_private_key()
    key = use.public_key(private)
    body = grant()
    wire = use.seal(dict(reversed(list(body.items()))), private)
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    assert len(key) == 43 and key == b64(private.public_key().public_bytes_raw())
    assert wire == {"payload": b64(canonical), "signature": b64(private.sign(canonical))}
    assert use.verify(wire, key) == body
    assert use.verify(json.dumps(wire).encode(), key) == body
    with pytest.raises(use.DataUseError):
        use.verify(wire, use.public_key(use.generate_private_key()))
    for defective in [
        {}, {**wire, "other": 1}, {**wire, "payload": wire["payload"] + "="},
        {**wire, "signature": wire["signature"] + "="},
        {**wire, "signature": use.seal(grant(limit=3), private)["signature"]},
        b'{"payload":0,' + json.dumps(wire).encode()[1:],
    ]:
        with pytest.raises(use.DataUseError):
            use.verify(defective, key)
    for noncanonical in [
        json.dumps(body).encode(), b'{"limit":2,' + canonical[1:],
        canonical.replace(b'"limit":2', b'"limit":2.0'), b"null",
    ]:
        with pytest.raises(use.DataUseError):
            use.verify(
                {"payload": b64(noncanonical), "signature": b64(private.sign(noncanonical))},
                key,
            )


@pytest.mark.parametrize("invalid", [
    {"schema": "owp.use/2"}, {"work": "DL-A123456789bC"}, {"work": "../file"},
    {"binding": "A" * 64}, {"binding": 0}, {"limit": True}, {"limit": 0},
    {"limit": 101}, {"limit": 1.0}, {"revision": 0}, {"revision": 2**31},
    {"revision": False}, {"state": "denied"}, {"purpose": "train"},
    {"sources": []}, {"sources": ["z", "a"]}, {"sources": ["a", "a"]},
    {"sources": ["a", "b", "c"]}, {"sources": [""]}, {"sources": "a"},
    {"sources": ["#"]}, {"sources": ["a"*49]}, {"destinations": ["orders"]},
    {"destinations": ["A", "A"]}, {"destinations": [5]}, {"destinations": {}},
    {"issuedAt": True}, {"issuedAt": -1}, {"issuedAt": NOW + 900_000},
    {"expiresAt": NOW + 900_001}, {"expiresAt": NOW - 1}, {"issuedAt": "0"},
    {"purpose": "lookup"}, {"purpose": "lookup", "sources": ["a","b"], "destinations": []},
    {"purpose": "compare"}, {"purpose": "compare", "sources": ["a","b"]},
    {"purpose": "compare", "destinations": []}, {"extra": True},
])
def test_invalid_body_rejected(invalid):
    with pytest.raises(use.DataUseError):
        use.seal(grant(**invalid), use.generate_private_key())


@pytest.mark.parametrize("change", [
    {"purpose": "lookup", "destinations": []},
    {"purpose": "compare", "sources": ["A", "a"], "destinations": []},
    {"purpose": "draft", "destinations": ["A", "a"]},
    {"limit": 100, "revision": 2**31 - 1, "expiresAt": NOW + 1},
])
def test_valid_boundary_values(change):
    private = use.generate_private_key()
    body = grant(**change)
    assert use.verify(use.seal(body, private), use.public_key(private)) == body



def _snapshot(path, private, **changes):
    body = grant(**changes)
    (path / (body["work"] + ".json")).write_text(json.dumps(use.seal(body, private)))
    return body


def test_live_snapshot_scope_and_revocation(tmp_path):
    private = use.generate_private_key()
    key = use.public_key(private)

    def check(revision=1, at=NOW, used=0, **changed):
        return use.check_current(
            tmp_path, key, {**REQUEST, **changed}, revision=revision, now_ms=at, used=used
        )

    with pytest.raises(use.DataUseError, match="USE_UNAVAILABLE"):
        check()
    _snapshot(tmp_path, private)
    assert check(used=0) == grant()
    assert check(at=NOW + 899_999, used=1) == grant()
    for kwargs in [
        {"purpose": "draft"}, {"binding": "0" * 64}, {"sources": ["elsewhere"]},
        {"destinations": []}, {"limit": 3},
    ]:
        with pytest.raises(use.DataUseError, match="USE_SCOPE"):
            check(**kwargs)
    for at in (NOW - 1, NOW + 900_000):
        with pytest.raises(use.DataUseError, match="USE_WINDOW"):
            check(at=at)
    with pytest.raises(use.DataUseError, match="USE_QUOTA"):
        check(used=2)
    with pytest.raises(use.DataUseError):
        check(used=-1)
    with pytest.raises(use.DataUseError, match="USE_REVISION"):
        check(revision=2)
    _snapshot(tmp_path, private, revision=2, state="revoked")
    with pytest.raises(use.DataUseError, match="USE_REVOKED"):
        check()
    _snapshot(tmp_path, private, revision=3)
    with pytest.raises(use.DataUseError, match="USE_REVISION"):
        check()
    assert check(revision=3)["state"] == "active"
    _snapshot(tmp_path, private, revision=1)
    with pytest.raises(use.DataUseError, match="USE_REVISION"):
        check(revision=3)


def test_intersection_does_not_expand_real_core_grants(
    tmp_path, signed_work_order, signed_root_grant, ephemeral_role_keys, fixed_now
):
    from conftest import SHA256_A, SHA256_B
    import test_agency_policy_v01 as agency
    from test_policy import _prospective_context
    from openworkproof.models import RepoReadArguments, ApplyPatchArguments

    context, child = _prospective_context(
        tmp_path=tmp_path, label="data-use", signed_work_order=signed_work_order,
        signed_root_grant=signed_root_grant, ephemeral_role_keys=ephemeral_role_keys,
        fixed_now=fixed_now,
    )
    case = agency._PolicyCase(context, child, signed_work_order, ephemeral_role_keys)
    profile = agency._mk_profile(case, SHA256_A, delegated=("owp.repo_read",))
    history = agency._history((profile,))
    read = RepoReadArguments(path="src")
    change = ApplyPatchArguments(
        target_paths=("src/app.py",), patch_digest=SHA256_B, patch_size_bytes=1,
    )
    private = use.generate_private_key()
    _snapshot(tmp_path, private)

    def decision(op=read, h=history, used=0):
        return use.authorize_tool_call_with_data_use(
            context, h, agency._request(case, op), op, directory=tmp_path,
            key=use.public_key(private), expected=REQUEST, revision=1, used=used,
        )

    assert decision() == agency._authorize(case, history, read)
    assert decision().allowed
    assert decision(used=2).error_code == "USE_QUOTA"
    assert decision(change).error_code == "AGENCY_ACTION_NOT_DELEGATED"
    assert decision(h=agency._history()).error_code == "AGENCY_PROFILE_REQUIRED"
    _snapshot(tmp_path, private, revision=2, state="revoked")
    assert not decision().allowed
    assert decision().error_code == "USE_REVOKED"
    assert decision(change) == agency._authorize(case, history, change)
    permitted = agency._history((agency._mk_profile(
        case, SHA256_B, delegated=("owp.apply_patch", "owp.repo_read"),
    ),))
    out_of_scope = RepoReadArguments(path="other")
    denied = agency._authorize(case, permitted, out_of_scope)
    assert not denied.allowed
    assert decision(out_of_scope, h=permitted) == denied


def test_cli_issuance_revocation_and_restore(tmp_path, capsys):
    from openworkproof.data_use_cli import main

    key_path = tmp_path / "auth.key"
    directory = tmp_path / "snapshots"
    directory.mkdir(mode=0o700)
    req = tmp_path / "request.json"
    req.write_text(json.dumps(REQUEST))
    published = directory / (REQUEST["work"] + ".json")
    init = ["init", "--key", str(key_path)]
    assert main(init) == 0
    key = capsys.readouterr().out.strip()
    assert len(key) == 43 and key_path.stat().st_mode & 0o077 == 0
    assert main(init) == 1
    common = ["--key", str(key_path), "--directory", str(directory)]
    issue = ["issue", *common, "--request", str(req), "--expected-revision"]
    with pytest.raises(SystemExit):
        main([*issue, "0"])
    assert not published.exists()
    assert main([*issue, "0", "--confirm", "--ttl-ms", "900001"]) == 1
    assert not published.exists()
    req.write_text('{"work":"bad",' + json.dumps(REQUEST)[1:])
    assert main([*issue, "0", "--confirm"]) == 1
    assert not published.exists()
    req.write_text(json.dumps(REQUEST))
    assert main([*issue, "0", "--confirm"]) == 0
    original = published.read_bytes()
    assert use.verify(original, key)["revision"] == 1
    assert main([*issue, "0", "--confirm"]) == 1
    assert published.read_bytes() == original
    work = [*common, "--work", REQUEST["work"], "--confirm", "--expected-revision"]
    assert main(["revoke", *work, "1"]) == 0
    revoked = published.read_bytes()
    assert use.verify(revoked, key)["state"] == "revoked"
    assert use.verify(revoked, key)["revision"] == 2
    assert main(["revoke", *work, "2"]) == 1
    published.write_bytes(original)
    assert main([*issue, "1", "--confirm"]) == 1
    assert main([*issue, "2", "--confirm"]) == 1
    assert main(["restore", *work, "1"]) == 1
    assert main(["restore", *work, "2"]) == 0
    assert published.read_bytes() == revoked
    published.unlink()
    assert main([*issue, "0", "--confirm"]) == 1
    assert main(["restore", *work, "2"]) == 0
    assert main([*issue, "2", "--confirm"]) == 0
    assert use.verify(published.read_bytes(), key)["revision"] == 3
    assert main(["restore", *work, "2"]) == 1
    published.unlink()
    assert main(["revoke", *work, "3"]) == 0
    assert use.verify(published.read_bytes(), key)["state"] == "revoked"
    key_path.chmod(0o644)
    assert main([*issue, "4", "--confirm"]) == 1


def test_cli_concurrent_issuers_have_one_winner(tmp_path):
    import subprocess
    import sys
    from openworkproof.data_use_cli import main

    private = tmp_path / "private.key"
    directory = tmp_path / "snapshots"
    directory.mkdir()
    req = tmp_path / "req.json"
    req.write_text(json.dumps(REQUEST))
    assert main(["init", "--key", str(private)]) == 0
    command = [
        sys.executable, "-B", "-m", "openworkproof.data_use", "issue",
        "--request", str(req), "--directory", str(directory), "--key", str(private),
        "--expected-revision", "0", "--confirm",
    ]
    calls = [subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(2)]
    captures = [p.communicate(timeout=15) for p in calls]
    assert sorted(p.returncode for p in calls) == [0, 1]
    assert any(b"USE_REVISION_CONFLICT" in stderr for _, stderr in captures)
    assert {p.name for p in directory.iterdir()} == {REQUEST["work"] + ".json"}



def test_reader_fails_closed_for_invalid_publications(tmp_path):
    private = use.generate_private_key()
    key = use.public_key(private)
    target = tmp_path / (REQUEST["work"] + ".json")
    for raw in [b"[]", b'{"payload":""}', b"x" * 4097, b"not json", b"[" * 1100]:
        target.write_bytes(raw)
        with pytest.raises(use.DataUseError):
            use.check_current(tmp_path, key, REQUEST, revision=1, now_ms=NOW, used=0)
    target.unlink()
    original = tmp_path / "other.json"
    original.write_text(json.dumps(use.seal(grant(), private)))
    target.symlink_to(original)
    with pytest.raises(use.DataUseError):
        use.check_current(tmp_path, key, REQUEST, revision=1, now_ms=NOW, used=0)


def test_unpublished_revocation_recovers_only_latest_head(tmp_path, monkeypatch):
    from openworkproof import data_use_cli as cli

    key_path = tmp_path / "authority.key"
    directory = tmp_path / "public"
    directory.mkdir()
    request = tmp_path / "request.json"
    request.write_text(json.dumps(REQUEST))
    assert cli.main(["init", "--key", str(key_path)]) == 0
    common = ["--key", str(key_path), "--directory", str(directory), "--confirm"]
    issue = ["issue", *common, "--request", str(request), "--expected-revision"]
    work = [*common, "--work", REQUEST["work"], "--expected-revision"]
    assert cli.main([*issue, "0"]) == 0
    target = directory / (REQUEST["work"] + ".json")
    before = target.read_bytes()
    save = cli._atomic_write

    def simulate_io_failure(path, wire, *, private):
        if not private:
            raise OSError("simulated directory unavailable")
        save(path, wire, private=True)

    with monkeypatch.context() as m:
        m.setattr(cli, "_atomic_write", simulate_io_failure)
        assert cli.main(["revoke", *work, "1"]) == 1
    assert target.read_bytes() == before
    assert cli.main([*issue, "1"]) == 1
    assert cli.main([*issue, "2"]) == 1
    assert cli.main(["restore", *work, "2"]) == 0
    assert target.read_bytes() != before
    assert cli.main(["revoke", *work, "2"]) == 1
