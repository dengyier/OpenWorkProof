"""Offline replay of the signed Harness audit contract with temporary identities."""

import copy
import hashlib
import json

import pytest
from cryptography.hazmat.primitives import serialization

from openworkproof import data_use as grants
from openworkproof import use_audit as audit

WORK = "DL-B11111111111"
OTHER = "DL-CAFECAFED00D"
RUN = "R-0123456789ABCDEF"
NEXT = "R-0123456789ABCDEA"
QUERY = "RQ-91d67a6c-2956-4ef3-b867-a1f4fe733419"
BINDING = "a" * 64


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def event(seq, stage, code="OK", *, batch=RUN, revision=1, actor="李明"):
    return {
        "seq": seq, "revision": revision, "at": 1000 + seq, "stage": stage,
        "code": code, "batch": batch, "actor": actor,
    }


def permit(key, batch=RUN, at=1000, **updates):
    body = {
        "work": WORK, "binding": BINDING, "purpose": "draft", "sources": ["file"],
        "destinations": ["model-a","model-b"], "limit": 1, "revision": 1,
        "schema": "owp.use/1", "state": "active", "issuedAt": 900, "expiresAt": 2000,
        **updates,
    }
    return {
        "batch": batch, "revision": body["revision"],
        "envelope": dump(grants.seal(body, key)), "at": at,
    }


def wrap(key, report):
    raw = dump(report).encode() if isinstance(report, dict) else report
    pub = key.public_key()
    fmt = serialization.PublicFormat.SubjectPublicKeyInfo
    der = pub.public_bytes(serialization.Encoding.DER, fmt)
    return {
        "payload": grants._encode(raw),
        "signature": grants._encode(key.sign(raw)),
        "publicKey": pub.public_bytes(serialization.Encoding.PEM, fmt).decode(),
        "fingerprint": hashlib.sha256(der).hexdigest(),
    }


@pytest.fixture
def case():
    authority = grants.generate_private_key()
    workspace = grants.generate_private_key()
    report = {
        "format": "owp.use-audit/1", "work": WORK,
        "issuer": grants.public_key(authority), "binding": BINDING, "generatedAt": 3000,
        "events": [
            event(1, "start"), event(3, "model"), event(4, "release"),
            event(5, "read"), event(6, "release"), event(8, "resume"),
            event(9, "model"), event(10, "release"), event(11, "crosscheck"),
            event(12, "release"), event(13, "file"),
            event(14, "start", "DATA_USE_LIMIT", batch=NEXT),
        ],
        "permits": [permit(authority)],
    }
    pins = dict(
        fingerprint=wrap(workspace, report)["fingerprint"],
        issuer=grants.public_key(authority), work=WORK,
    )

    def check(*, doc=None, **overrides):
        raw = dump(wrap(workspace, report) if doc is None else doc).encode()
        return audit.verify_audit(raw, **{**pins, **overrides})

    return report, workspace, authority, pins, check


def test_both_signatures_and_batch_replay(case):
    report, workspace, authority, pins, check = case
    outcome = check()
    assert outcome["verified"] and outcome["events"] == 12 and outcome["batches"] == 1
    assert outcome["denied"] == 1 and outcome["signals"]
    assert outcome["external_outcome"] == "unknown"
    assert outcome["human_acceptance_obtained"] is False
    assert "李明" not in dump(outcome)


def test_lookup_and_active_permit_renewal(case):
    report, workspace, authority, pins, check = case
    report["events"] = [
        event(1, "start"),
        event(2, "stop", "DATA_USE_STOPPED", batch=None, actor="另一人"),
        event(3, "release", "DATA_USE_STOPPED"),
        event(5, "lookup", batch=QUERY, revision=2),
        event(6, "read", batch=QUERY, revision=2),
        event(7, "release", batch=QUERY, revision=2),
        event(8, "file", batch=QUERY, revision=2),
    ]
    report["permits"].append(permit(
        authority, QUERY, at=1005, purpose="lookup", destinations=[], revision=2,
        issuedAt=1004,
    ))
    assert check()["batches"] == 2


def test_denials_need_no_authorization(case):
    report, _, _, _, check = case
    report["permits"] = []
    report["events"] = [
        event(3, "start", "DATA_USE_UNAVAILABLE", revision=0),
        event(6, "lookup", "DATA_USE_DENIED", batch=QUERY),
        event(9, "start", "DATA_USE_CHANGED", batch=NEXT),
        event(10, "stop", "DATA_USE_STOPPED", batch=None, actor="张三"),
    ]
    result = check()
    assert result["verified"] and result["batches"] == 0 and result["denied"] == 3
    assert result["review_required"]
    report["events"] = []
    assert check()["signals"]


def test_independent_pins_and_strict_shapes(case):
    report, workspace, authority, pins, check = case
    original = wrap(workspace, report)
    for change in [
        {"work": OTHER}, {"fingerprint": "a" * 64}, {"issuer": grants.public_key(workspace)},
        {"doc": wrap(grants.generate_private_key(), report)},
        {"doc": {**original, "fingerprint": "a" * 64}},
        {"doc": {**original, "publicKey": wrap(authority, report)["publicKey"]}},
        {"doc": {**original, "payload": original["payload"] + "="}},
        {"doc": {**original, "signature": "AA"}},
        {"doc": {**original, "extra": None}},
        {"doc": wrap(workspace, b'{"issuer":"old",' + dump(report).encode()[1:])},
    ]:
        with pytest.raises(audit.AuditError):
            check(**change)


@pytest.mark.parametrize("mutate", [
    lambda r: r.update(work=OTHER),
    lambda r: r.update(format="other"),
    lambda r: r.update(binding="a"),
    lambda r: r.update(generatedAt=1002),
    lambda r: r["events"][0].update(seq=True),
    lambda r: r["events"][0].update(revision=False),
    lambda r: r["events"][1].update(seq=1),
    lambda r: r["events"][1].update(at=999),
    lambda r: r["events"][3].update(stage="start"),
    lambda r: r["events"][3].update(revision=2),
    lambda r: r["events"][3].update(stage="read-other"),
    lambda r: r["events"][3].update(code="OKAY"),
    lambda r: r["events"][3].update(actor="someone"),
    lambda r: r["events"][2].update(at=2001),
    lambda r: r["events"][0].update(stage="read"),
    lambda r: r["events"][1].update(batch=NEXT),
    lambda r: r["events"].pop(2),
    lambda r: r["permits"].clear(),
    lambda r: r["permits"].append(copy.deepcopy(r["permits"][0])),
    lambda r: r["permits"][0].update(revision=2),
    lambda r: r["permits"][0].update(at=1002),
    lambda r: r["permits"][0].update(envelope="{}"),
    lambda r: r["permits"][0].update(at=899),
    lambda r: r["events"][0].update(code="DATA_USE_DENIED"),
    lambda r: r["events"][0].update(batch=QUERY),
    lambda r: r["events"][5].update(code="DATA_USE_CHANGED"),
    lambda r: r["events"].append(event(15, "read")),
])
def test_reject_resigned_inconsistent_history(case, mutate):
    report, _, _, _, check = case
    mutate(report)
    with pytest.raises(audit.AuditError):
        check()


@pytest.mark.parametrize("bad", [
    {"work": OTHER}, {"binding":"e" * 64}, {"state":"revoked"},
    {"destinations":[]}, {"destinations":["x"]},
    {"issuedAt":1002}, {"expiresAt":1003},
])
def test_check_issuer_scope_and_timing(case, bad):
    report, _, issuer, _, check = case
    report["permits"] = [permit(issuer, **bad)]
    with pytest.raises(audit.AuditError):
        check()


def test_quota_reuse_and_wrong_issuer(case):
    report, _, issuer, _, check = case
    report["permits"] = [permit(grants.generate_private_key())]
    with pytest.raises(audit.AuditError):
        check()
    report["events"] = [event(1, "start"), event(2, "start", batch=NEXT)]
    report["permits"] = [permit(issuer), permit(issuer, NEXT, at=1002)]
    with pytest.raises(audit.AuditError):
        check()
    report["permits"][0] = permit(issuer, limit=2)
    with pytest.raises(audit.AuditError):
        check()
    report["permits"][1] = permit(issuer, NEXT, at=1002, limit=2)
    assert check()["batches"] == 2
    report["permits"].reverse()
    with pytest.raises(audit.AuditError):
        check()


@pytest.mark.parametrize("mode", ["stop", "auto_stop", "denied"])
def test_old_snapshot_cannot_follow_stop(case, mode):
    report, _, issuer, _, check = case
    events = report["events"] = [event(1, "start")]
    if mode == "auto_stop":
        events.extend(event(i, "start", "DATA_USE_DENIED", batch="R-" + str(i)*16)
                      for i in range(2, 5))
        events.append(event(5, "auto_stop", "DATA_USE_STOPPED", batch=None, actor="OWP Harness"))
    elif mode == "stop":
        events.append(event(5, "stop", "DATA_USE_STOPPED", batch=None))
    else:
        events.append(event(5, "resume", "DATA_USE_STOPPED"))
    events.append(event(6, "read"))
    with pytest.raises(audit.AuditError):
        check()
    if mode == "denied":
        return
    events[-1] = event(8, "start", batch=NEXT, revision=2)
    report["permits"].append(permit(issuer, NEXT, at=1008, revision=2, issuedAt=1005))
    with pytest.raises(audit.AuditError):
        check()
    report["permits"][1] = permit(issuer, NEXT, at=1008, revision=2, issuedAt=1006)
    assert check()["batches"] == 2


def test_auto_stop_signals_require_evidence(case):
    report, _, issuer, _, check = case
    report["permits"] = []
    report["events"] = [
        event(1, "start", "DATA_USE_DENIED"),
        event(2, "start", "DATA_USE_DENIED", batch=NEXT),
        event(3, "start", "DATA_USE_DENIED", batch="R-0000000000000000"),
        event(4, "auto_stop", "DATA_USE_STOPPED", batch=None, actor="OWP Harness"),
    ]
    result = check()
    assert result["signals"]["AUTO_STOP"] == result["signals"]["REPEATED_SCOPE_MISMATCH"] == 1
    report["events"][2].update(at=61002)
    report["events"][3].update(at=61002)
    report["generatedAt"] = 62000
    with pytest.raises(audit.AuditError, match="AUTO_STOP"):
        check()


def test_cli_round_trip_and_no_raw_actor(case, tmp_path, capsys):
    report, workspace, issuer, pins, check = case
    path = tmp_path / "audit.json"
    doc = wrap(workspace, report)
    path.write_text(dump(doc))
    argv = [str(path), "--work", WORK, "--issuer", pins["issuer"],
            "--fingerprint", pins["fingerprint"]]
    assert audit.main(argv) == 0
    assert json.loads(capsys.readouterr().out) == check()
    path.write_text('{"signature":"duplicate",' + dump(doc)[1:])
    assert audit.main(argv) == 1
    failed = json.loads(capsys.readouterr().out)
    assert failed["verified"] is False
    assert failed["external_outcome"] == "unknown"
    path.write_bytes(b"x" * (audit.MAX_BYTES + 1))
    assert audit.main(argv) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "AUDIT_SIZE"
    path.unlink()
    assert audit.main(argv) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "AUDIT_INPUT"
