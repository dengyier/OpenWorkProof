"""Only authenticated receiving-side facts can corroborate a local handover."""
import json
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from openworkproof.handover_receipts import (
    recipient_fingerprint, reconcile_handover_receipts, sign_receiver_record,
)
from test_handover_audit import (
    BINDING, OWNER, START, TENANT, WORK, _json, _operation, _payload, _pinned, _signed,
)
from test_handover_audit import signer as signer


@pytest.fixture
def receiver():
    return Ed25519PrivateKey.generate()


def _record(**changes):
    return dict(schema="openworkproof.handover-receipt.v1", id="a"*64, seq=1,
                tenant=TENANT, work=WORK, binding=BINDING, purpose="handover.v1",
                revision=1, operation=_operation(1), recipient=recipient_fingerprint(TENANT, OWNER),
                decision="accepted", at=START+10, supersedes=None) | changes


def _receipt(receiver, **changes):
    return sign_receiver_record(_record(**changes), receiver)


def check(signer, receiver, records, *, payload=None, **options):
    raw = _signed(signer,_payload() if payload is None else payload)
    pins = _pinned(signer) | {"receiver_key":_pinned(receiver)["key"]}
    return reconcile_handover_receipts(raw, receipts=records, **(pins | options))


def test_own_signature_never_counts_as_receiver(signer,receiver):
    own = _receipt(signer)
    for key in (_pinned(signer)["key"],_pinned(receiver)["key"],""):
        result = check(signer,receiver,[own],receiver_key=key)
        assert result["external_outcome"] == "unknown"
        assert result["receiver_verification"] != "VERIFIED"
        assert result["verification"]=="VERIFIED"


def test_real_key_and_exact_scope_are_required(signer,receiver):
    result = check(signer,receiver,[_receipt(receiver)])
    assert result["external_outcome"] == "accepted" and result["reason"]=="matched"
    assert result["receiver_verification"] == "VERIFIED"
    assert result["operation"]==_operation(1) and result["revision"]==1
    assert not result["human_acceptance_obtained"]
    assert OWNER not in str(result) and BINDING not in str(result)


@pytest.mark.parametrize("changes", [
    {"work":"DL-000000000123"}, {"revision":2}, {"purpose":"transfer.v1"},
    {"recipient":"4"*64}, {"binding":"3"*64}, {"tenant":"4"*64},
    {"operation":"2"*64}, {"at":START+4},
])
def test_valid_signature_invalid_scope_is_a_conflict(signer,receiver,changes):
    result = check(signer,receiver,[_receipt(receiver,**changes)])
    assert result["external_outcome"]=="conflict" and result["reason"]=="scope_mismatch"


@pytest.mark.parametrize("records,reason",[(None,"source_unavailable"),([],"missing_receipt")])
def test_missing_evidence_stays_unknown(signer,receiver,records,reason):
    result = check(signer,receiver,records)
    assert result["external_outcome"]=="unknown" and result["reason"]==reason


def test_duplicate_physical_acceptances_differ_from_replayed_message(signer,receiver):
    a = _receipt(receiver)
    duplicate = _receipt(receiver,seq=2,id="b"*64)
    once = check(signer,receiver,[a,a])
    assert once["receipt_count"]==1 and once["external_outcome"]=="accepted"
    twice = check(signer,receiver,[a,duplicate])
    assert twice["external_outcome"]=="conflict" and twice["reason"]=="duplicate_acceptance"


def test_authoritative_correction_preserves_rejection_and_order(signer,receiver):
    reject = _receipt(receiver,decision="rejected")
    correct = _receipt(receiver,id="b"*64,seq=2,supersedes="a"*64)
    assert check(signer,receiver,[reject])["reason"]=="receiver_rejected"
    assert check(signer,receiver,[correct])["reason"]=="missing_history"
    result = check(signer,receiver,[correct,reject,correct])
    assert result["external_outcome"]=="accepted" and result["reason"]=="corrected"
    assert [e["decision"] for e in result["history"]]==["rejected","accepted"]
    fork = _receipt(receiver,id="c"*64,seq=3,supersedes="a"*64)
    assert check(signer,receiver,[correct,reject,fork])["external_outcome"]=="conflict"


@pytest.mark.parametrize("changes", [
    {"seq":2}, {"id":"f"*64}, {"id":"f"*64,"seq":2,"supersedes":"a"*64,"at":START+8},
    {"id":"f"*64,"seq":2,"decision":"rejected"},
])
def test_conflicting_or_noncausal_receipts_cannot_clear(signer,receiver,changes):
    records = [_receipt(receiver),_receipt(receiver,**changes)]
    assert check(signer,receiver,records)["external_outcome"]=="conflict"


def test_no_confirmed_local_release_or_wrong_revision_cannot_claim_receipt(signer,receiver):
    for history in ("grant","grant fetched prepared","grant fetched prepared accepted",
                    "grant fetched prepared accepted viewed stop"):
        result = check(signer,receiver,[_receipt(receiver)],payload=_payload(history))
        assert result["reason"]=="missing_local_release" and result["external_outcome"]=="unknown"
    historical = check(signer,receiver,[_receipt(receiver)],revision=1,
                       payload=_payload("grant fetched prepared accepted viewed stop"))
    assert historical["external_outcome"]=="accepted" and historical["local_receipt"]=="unknown"
    for rev in (True,-1,0,"1"):
        assert check(signer,receiver,[_receipt(receiver)],revision=rev)["external_outcome"]=="unknown"


def test_failed_local_signature_never_projects_operation(signer,receiver):
    result = check(signer,receiver,[_receipt(receiver)],key=_pinned(receiver)["key"])
    assert result["verification"]=="FAILED" and result["operation"] is None
    assert result["external_outcome"]=="unknown"


def test_malformed_or_unsigned_cannot_piggyback_on_valid_record(signer,receiver):
    a = _receipt(receiver)
    for bad in [b"{}",b"[",b"["*2000,a.replace(b"accepted",b"rejected"),b" "*16385,
                a.replace(b'"seq":1',b'"seq":1,"seq":1'),json.loads(a),_json(_record())]:
        result = check(signer,receiver,[a,bad])
        assert result["external_outcome"]=="unknown" and result["receiver_verification"]=="FAILED"


@pytest.mark.parametrize("change", [
    {"id":""},{"revision":True},{"seq":False},{"recipient":OWNER},{"decision":"viewed"},
    {"notes":"private"},{"supersedes":"a"*64},{"at":-1},{"schema":"other"},
])
def test_receiver_rejects_unstructured_facts(receiver,change):
    with pytest.raises(ValueError):
        _receipt(receiver,**change)


def test_cli_only_prints_scoped_result(signer,receiver,tmp_path):
    local, remote = tmp_path/"sender.json", tmp_path/"receiver.json"
    local.write_bytes(_signed(signer,_payload()))
    remote.write_bytes(_receipt(receiver))
    args = [sys.executable,"-B","-m","openworkproof.handover_receipts",str(local),
            "--key",_pinned(signer)["key"],"--tenant",TENANT,"--work",WORK,
            "--receiver-key",_pinned(receiver)["key"]]
    for extra,rc,expected in [([],2,"unknown"),(["--receipt",str(remote)],0,"accepted")]:
        p = subprocess.run(args+extra,capture_output=True,text=True)
        assert not p.stderr and p.returncode==rc and json.loads(p.stdout)["external_outcome"]==expected
        assert OWNER not in p.stdout and BINDING not in p.stdout


def test_conflicting_id_preserves_both_signed_claims_and_deduplicates_replay(signer,receiver):
    a = _receipt(receiver)
    b = _receipt(receiver,decision="rejected")
    result = check(signer,receiver,[a,b,a])
    assert result["external_outcome"]=="conflict"
    assert result["receipt_count"]==2
    assert {e["decision"] for e in result["history"]}=={"accepted","rejected"}
