"""Independently signed handover fixtures, including inconsistent signed histories."""
from base64 import urlsafe_b64encode
import hashlib
import json
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from openworkproof.handover_audit import verify_handover


TENANT = "a" * 64
WORK = "DL-12345678ABCD"
BINDING = "b" * 64
OWNER = "Amy 陈"
REVIEWER = "Lin-W"
ADMIN = "主管"
START = 1_900_000_000_000
END = START + 120_000


def _encode(raw):
    return urlsafe_b64encode(raw).rstrip(b"=").decode()


def _json(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _operation(revision):
    return hashlib.sha256(_json(["handover.v1", TENANT, WORK, BINDING, revision])).hexdigest()


def _payload(kinds="grant fetched prepared accepted viewed"):
    events = []
    revision = 0
    for seq, kind in enumerate(kinds.split(), 1):
        actor, code, operation = OWNER, "ok", None
        if kind in {"grant", "retain", "revoke", "hold", "stop"}:
            revision += 1
            actor = OWNER if kind == "stop" else ADMIN
        elif kind == "denied":
            code = "role_denied"
        else:
            operation = _operation(revision)
            if kind in {"accepted", "rejected"}:
                actor = REVIEWER
            if kind == "discarded":
                code = "stage_conflict"
        events.append(dict(
            seq=seq, kind=kind, revision=revision, actor=actor, operation=operation,
            at=START + seq, expiresAt=END, code=code,
        ))
    return dict(
        schema="openworkproof.handover.v1", tenant=TENANT, work=WORK, binding=BINDING,
        purpose="handover.v1", recipient="owner", fields=["openCount", "nextDue"],
        owner=OWNER, reviewer=REVIEWER, events=events, asOf=START + 100,
    )


@pytest.fixture
def signer():
    return Ed25519PrivateKey.generate()


def _pinned(signer):
    return dict(key=_encode(signer.public_key().public_bytes_raw()), tenant=TENANT, work=WORK)


def _signed(signer, data):
    return _json(dict(payload=data, signature=_encode(signer.sign(_json(data)))))


def _check(signer, payload):
    return verify_handover(_signed(signer, payload), **_pinned(signer))


def test_accepted_only_means_signed_local_record(signer):
    result = _check(signer, _payload())
    assert (result["verification"], result["receipt"]) == ("VERIFIED", "accepted")
    assert result["accepted_count"] == result["revision"] == 1
    assert result["external_outcome"] == "unknown"
    assert not result["human_acceptance_obtained"]
    for private in (OWNER, REVIEWER, ADMIN, BINDING, _operation(1), "nextDue"):
        assert private not in _json(result).decode()


@pytest.mark.parametrize("kinds,receipt", [
    ("grant", "unknown"),
    ("grant fetched prepared", "unknown"),
    ("grant denied fetched prepared rejected denied", "rejected"),
    ("grant fetched prepared accepted viewed viewed", "accepted"),
    ("grant fetched prepared retain fetched prepared accepted", "accepted"),
    ("grant hold grant fetched prepared accepted", "accepted"),
    ("grant fetched fetched prepared discarded accepted", "accepted"),
])
def test_valid_histories_and_local_receipts(signer, kinds, receipt):
    result = _check(signer, _payload(kinds))
    assert result["verification"] == "VERIFIED" and result["receipt"] == receipt
    assert result["pending_fetches"] == 0


def test_prior_receipt_survives_stop_but_is_not_current_authority(signer):
    result = _check(signer, _payload("grant fetched prepared accepted stop"))
    assert result["verification"] == "VERIFIED"
    assert result["receipt"] == "unknown" and result["accepted_count"] == 1


def test_inflight_discard_can_reference_the_old_revision_after_revoke(signer):
    data = _payload("grant fetched revoke discarded")
    data["events"][-1].update(revision=1, operation=_operation(1), code="revision_conflict")
    result = _check(signer, data)
    assert (result["verification"], result["receipt"]) == ("VERIFIED", "unknown")
    assert result["pending_fetches"] == 0
    assert _check(signer, _payload("grant fetched revoke"))["pending_fetches"] == 1


@pytest.mark.parametrize("kinds", [
    "", "hold", "stop", "retain", "revoke", "denied", "other",
    "grant prepared", "grant accepted", "grant fetched accepted", "grant viewed",
    "grant fetched prepared viewed", "grant fetched prepared rejected accepted",
    "grant fetched prepared accepted accepted", "grant fetched prepared fetched",
    "grant fetched prepared revoke accepted", "grant fetched prepared retain accepted",
    "grant fetched stop prepared", "grant fetched prepared accepted stop viewed",
    "grant revoke retain", "grant revoke stop", "grant hold fetched",
    "grant fetched discarded", "grant discarded", "grant fetched discarded discarded",
    "grant fetched prepared accepted grant viewed",
])
def test_signed_impossible_transitions_fail(signer, kinds):
    assert _check(signer, _payload(kinds))["verification"] == "FAILED"


@pytest.mark.parametrize("change", [
    {"schema": "other"}, {"purpose": "training"}, {"recipient": "external"},
    {"fields": ["nextDue", "openCount"]}, {"fields": ["openCount", "nextDue", "notes"]},
    {"notes": "private"}, {"reviewer": OWNER.upper()}, {"owner": "Ａmy 陈"},
    {"owner": "Alice  Zhang"}, {"reviewer": "bad@"}, {"owner": "a" * 49},
    {"binding": "x"}, {"binding": "0" * 64}, {"asOf": START}, {"asOf": True},
    {"work": "DL-000000000001"}, {"tenant": "0" * 64},
])
def test_signed_invalid_scope_is_rejected(signer, change):
    assert _check(signer, _payload() | change)["verification"] == "FAILED"


@pytest.mark.parametrize("index,change", [
    (0, {"actor": OWNER.lower()}), (0, {"seq": True}), (0, {"revision": True}),
    (0, {"revision": 2}), (0, {"operation": _operation(1)}),
    (0, {"expiresAt": START + 86_400_002}), (0, {"expiresAt": START}),
    (1, {"at": START}), (1, {"actor": ADMIN}), (1, {"code": "role_denied"}),
    (2, {"operation": _operation(2)}), (2, {"data": "private"}), (2, {"revision": 2}),
    (3, {"actor": OWNER}), (3, {"actor": REVIEWER.lower()}), (3, {"seq": 5}),
    (3, {"operation": None}), (4, {"actor": REVIEWER}), (4, {"expiresAt": END + 1}),
])
def test_signed_malformed_events_fail(signer, index, change):
    payload = _payload()
    payload["events"][index].update(change)
    assert _check(signer, payload)["verification"] == "FAILED"


def test_expiration_is_exclusive_and_retain_cannot_extend_it(signer):
    payload = _payload("grant fetched prepared accepted")
    payload["asOf"] = payload["events"][-1]["at"] = END
    assert _check(signer, payload)["verification"] == "FAILED"
    payload = _payload("grant retain")
    payload["events"][-1]["expiresAt"] += 1
    assert _check(signer, payload)["verification"] == "FAILED"


def test_expiry_cannot_be_stopped_but_can_discard_pending_data(signer):
    payload = _payload("grant stop")
    payload["asOf"] = payload["events"][-1]["at"] = END
    assert _check(signer, payload)["verification"] == "FAILED"
    payload = _payload("grant fetched discarded")
    payload["asOf"] = payload["events"][-1]["at"] = END
    payload["events"][-1]["code"] = "inactive"
    assert _check(signer, payload)["verification"] == "VERIFIED"
    payload["events"][-1]["code"] = "revision_conflict"
    assert _check(signer, payload)["verification"] == "FAILED"


def test_tampering_missing_trust_or_untrusted_inputs(signer):
    raw = _signed(signer, _payload())
    pins = _pinned(signer)
    assert verify_handover(raw, **_pinned(Ed25519PrivateKey.generate()))["verification"] == "FAILED"
    assert verify_handover(raw, **(pins | {"key": ""}))["verification"] == "UNKNOWN"
    for bad in [
        b"{}", b"[", b"[" * 2000, b"\xff", b" " * 2_100_000,
        raw.replace(b'"grant"', b'"hold"'), raw.replace(b'"seq":1', b'"seq":1,"seq":1'),
        raw.replace(b'"asOf":', b'"asOf":NaN,"x":'),
        _json(json.loads(raw) | {"key": pins["key"]}),
    ]:
        result = verify_handover(bad, **pins)
        assert result["verification"] == "FAILED" and result["receipt"] == "unknown"


def test_cli_one_json_no_private_values(signer, tmp_path):
    path = tmp_path / "local.json"
    args = [sys.executable, "-B", "-m", "openworkproof.handover_audit", str(path),
            "--key", _pinned(signer)["key"], "--tenant", TENANT, "--work", WORK]
    for raw, code, status in [(None, 2, "UNKNOWN"), (b"private", 1, "FAILED"),
                              (_signed(signer, _payload()), 0, "VERIFIED")]:
        if raw is not None:
            path.write_bytes(raw)
        cmd = subprocess.run(args, capture_output=True, text=True)
        assert cmd.returncode == code and not cmd.stderr
        assert len(cmd.stdout.splitlines()) == 1 and json.loads(cmd.stdout)["verification"] == status
        assert str(path) not in cmd.stdout and "private" not in cmd.stdout

    missing_pin = subprocess.run(args[:-2], capture_output=True, text=True)
    assert missing_pin.returncode == 2 and not missing_pin.stderr
    assert json.loads(missing_pin.stdout)["verification"] == "UNKNOWN"


def test_expired_receipt_is_historical_even_without_a_new_decision(signer):
    data = _payload()
    data["asOf"] = END
    result = _check(signer, data)
    assert result["verification"] == "VERIFIED" and result["expired"] is True
    assert result["receipt"] == "unknown" and result["accepted_count"] == 1


def test_j07_source_changed_during_read_cannot_persist_a_preparation(signer):
    data = _payload("grant fetched discarded")
    data["events"][-1]["code"] = "source_changed"
    result = _check(signer, data)
    assert result["verification"] == "VERIFIED" and result["discarded_count"] == 1
    for kinds in ("grant fetched revoke discarded", "grant fetched fetched prepared discarded"):
        data = _payload(kinds)
        data["events"][-1].update(code="source_changed", revision=1, operation=_operation(1))
        assert _check(signer, data)["verification"] == "FAILED"


@pytest.mark.parametrize("kinds,code,actor,valid", [
    ("grant", "scope_conflict", ADMIN, True),
    ("grant", "scope_conflict", OWNER, False),
    ("grant", "revision_conflict", ADMIN, True),
    ("grant", "revision_conflict", REVIEWER, True),
    ("grant", "revision_conflict", REVIEWER.lower(), False),
    ("grant", "role_denied", REVIEWER.lower(), True),
    ("grant", "role_denied", ADMIN, False),
    ("grant", "operation_conflict", ADMIN, False),
    ("grant", "stage_conflict", ADMIN, False),
    ("grant", "invalid_source", ADMIN, False),
    ("grant", "inactive", OWNER, False),
    ("grant hold", "inactive", ADMIN, True),
    ("grant revoke", "inactive", OWNER, True),
    ("grant revoke", "operation_conflict", OWNER, False),
    ("grant", "source_changed", ADMIN, False),
    ("grant", "source_changed", OWNER, False),
    ("grant fetched prepared", "source_changed", OWNER, True),
    ("grant fetched prepared", "source_changed", REVIEWER, True),
    ("grant fetched prepared accepted", "source_changed", OWNER, True),
    ("grant fetched prepared accepted", "source_changed", REVIEWER, False),
    ("grant fetched prepared rejected", "source_changed", OWNER, False),
])
def test_denial_actor_and_stage_match_command_boundary(signer, kinds, code, actor, valid):
    data = _payload(kinds + " denied")
    data["events"][-1].update(code=code, actor=actor)
    assert _check(signer, data)["verification"] == ("VERIFIED" if valid else "FAILED")


@pytest.mark.parametrize("kinds,actor,valid", [
    ("grant", OWNER, True),
    ("grant", REVIEWER, False),
    ("grant fetched prepared", OWNER, False),
    ("grant fetched prepared", REVIEWER, True),
    ("grant fetched prepared accepted", OWNER, True),
    ("grant fetched prepared accepted", REVIEWER, False),
])
def test_invalid_source_denial_matches_data_or_inbox_check(signer, kinds, actor, valid):
    data = _payload(kinds + " denied")
    data["events"][-1].update(code="invalid_source", actor=actor)
    assert _check(signer, data)["verification"] == ("VERIFIED" if valid else "FAILED")


@pytest.mark.parametrize("kinds,valid", [
    ("grant fetched denied", True),
    ("grant fetched discarded denied", True),
    ("grant fetched discarded denied grant fetched prepared accepted", True),
    ("grant fetched discarded fetched", False),
    ("grant fetched denied prepared", False),
    ("grant fetched prepared denied accepted", False),
    ("grant fetched prepared denied rejected", True),
    ("grant fetched prepared accepted denied viewed", False),
    ("grant fetched prepared grant denied", False),
])
def test_changed_source_cannot_advance_the_same_revision(signer, kinds, valid):
    data = _payload(kinds)
    for event in data["events"]:
        if event["kind"] in ("discarded", "denied"):
            event["code"] = "source_changed"
    assert _check(signer, data)["verification"] == ("VERIFIED" if valid else "FAILED")
