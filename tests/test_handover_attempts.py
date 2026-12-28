"""Attribution only after local signature verification. Ingress remains a claim."""
import pytest

from openworkproof.handover_audit import verify_handover_evidence, verified_attempts
from test_handover_audit import (
    OWNER, REVIEWER, START, TENANT, WORK, _check, _operation, _payload, _pinned, _signed,
)
from test_handover_audit import signer as signer


def attempt(action="view", revision=1, identity="d"):
    return dict(id=identity*64, action=action, revision=revision)


def ingress(**changes):
    return dict(tenant=TENANT,work=WORK,operation=_operation(1),attempt="d"*64,event="f"*64,
                revision=1,action="view",layer="harness",code="source_changed",at=START + 6) | changes


def _attributed():
    payload = _payload()
    for e, name, action in zip(payload["events"][1:], "aabc", ["prepare","prepare","approve","view"]):
        e["attempt"] = attempt(action, identity=name)
    return payload


def test_v4_signed_projection_and_ingress_are_distinct(signer):
    payload = _attributed()
    raw = _signed(signer, payload)
    claims = [ingress()]
    out = verify_handover_evidence(raw, **_pinned(signer), ingress=claims)
    assert out["verification"] == "VERIFIED" and out["denied_count"] == 0
    assert out["ingress"] == claims and out["ingress_status"] == "reported"
    assert out["ingress_source"] == "harness_declaration"
    assert len(out["signed_events"]) == 5
    last = out["signed_events"][-1]
    assert last["attempt"]["action"] == "view"
    assert last["source"] == "sandbox_signed" and last["attemptOperation"] == _operation(1)
    assert "actor" not in last
    projections = verified_attempts(raw, **_pinned(signer))
    assert len(projections) == 4 and len({row["event"] for row in projections}) == 4
    assert projections[0]["attempt"] == projections[1]["attempt"]
    assert projections[-1]["kind"] == "viewed"
    assert verified_attempts(raw, **_pinned(signer)) == projections


def test_legacy_events_never_fabricate_attempts_or_missing_ingress(signer):
    raw = _signed(signer, _payload())
    out = verify_handover_evidence(raw, **_pinned(signer))
    assert out["ingress_status"] == "missing" and out["ingress"] == []
    assert all(item["attempt"] is None for item in out["signed_events"])
    assert verified_attempts(raw, **_pinned(signer)) == []
    assert verify_handover_evidence(raw, **_pinned(signer), ingress=[])["ingress_status"] == "empty"


def test_invalid_signature_never_projects_claims_or_signed_records(signer):
    raw = _signed(signer, _attributed()).replace(b'"viewed"', b'"denied"')
    result = verify_handover_evidence(raw, **_pinned(signer), ingress=[ingress()])
    assert result["verification"] == "FAILED" and result["signed_events"] == result["ingress"] == []
    assert not verified_attempts(raw, **_pinned(signer))


@pytest.mark.parametrize("change", [
    dict(work="DL-000000000101"),dict(tenant="f"*64),dict(operation="2"*64),
    dict(layer="harness",code="ok"),dict(layer="unknown",code="invalid_source"),
    dict(action="send"),dict(at=False),dict(revision=True),dict(event="x"),
    dict(attempt=""),dict(code="unrecognized"),dict(notes="PII"),
])
def test_unbound_or_untyped_entry_does_not_change_signed_assessment(signer, change):
    out = verify_handover_evidence(_signed(signer,_payload()), **_pinned(signer), ingress=[ingress(**change)])
    assert out["verification"] == "VERIFIED" and out["ingress_status"] == "invalid"
    assert out["ingress"] == [] and out["denied_count"] == 0


def test_denied_uses_requested_version_and_has_no_executed_operation(signer):
    data = _payload("grant retain denied")
    data["events"][-1].update(code="revision_conflict",attempt=attempt())
    evidence = verify_handover_evidence(_signed(signer,data), **_pinned(signer), ingress=[ingress()])
    row = evidence["signed_events"][-1]
    assert row["operation"] is None and row["revision"] == 2
    assert row["attemptOperation"] == _operation(1)
    assert evidence["ingress_status"] == "reported"


@pytest.mark.parametrize("index,wrong", [
    (0,attempt()), (1,attempt("approve")), (1,attempt("prepare",2)),
    (1,attempt("prepare",identity="9")), (3,attempt("reject")),
    (4,attempt("view",True)), (4,attempt("view",0)), (4,attempt()|{"id":"bad"}),
    (4,attempt()|{"extra":"bad"}), (4,None),
])
def test_signed_but_inconsistent_attempts_are_not_evidence(signer,index,wrong):
    data = _attributed()
    data["events"][index]["attempt"] = wrong
    assert _check(signer,data)["verification"] == "FAILED"


@pytest.mark.parametrize("code", ["upstream_unknown","upstream_gap","upstream_stale",
                                  "upstream_revoked","upstream_reapproval"])
def test_upstream_boundaries_include_stopped_inflight_preparation(signer,code):
    data = _payload("grant fetched discarded")
    data["events"][1]["attempt"] = attempt("prepare")
    data["events"][2].update(attempt=attempt("prepare"),code=code)
    assert _check(signer,data)["verification"] == "VERIFIED"
    for actor, action in [(OWNER,"view"),(OWNER,"prepare"),(REVIEWER,"approve"),(REVIEWER,"reject")]:
        data = _payload("grant denied")
        data["events"][-1].update(actor=actor,attempt=attempt(action),code=code)
        assert (_check(signer,data)["verification"] == "VERIFIED") == (action!="reject")


@pytest.mark.parametrize("code", ["quota_unknown","quota_exceeded","quota_pending"])
def test_quota_applies_only_at_the_review_and_inbox_boundaries(signer,code):
    for stage,actor,action,valid in [
        ("grant fetched prepared",REVIEWER,"approve",True),
        ("grant fetched prepared",REVIEWER,"reject",False),
        ("grant fetched prepared accepted",OWNER,"view",code!="quota_exceeded"),
        ("grant",OWNER,"prepare",False), ("grant",REVIEWER,"approve",False),
    ]:
        data = _payload(stage+" denied")
        data["events"][-1].update(actor=actor,attempt=attempt(action),code=code)
        assert (_check(signer,data)["verification"] == "VERIFIED") == valid


def test_dash_prefixed_raw_public_key_is_a_value_not_a_cli_option(signer,tmp_path,capsys):
    import json
    from openworkproof.handover_audit import main
    path = tmp_path / "handover.json"
    path.write_bytes(_signed(signer, _payload()))
    # An unrelated syntactically valid key. A bad signature must be FAILED, not missing arguments.
    code = main([str(path), "--key", "-"+"a"*41+"A", "--work", WORK, "--tenant", TENANT])
    assert code == 1 and json.loads(capsys.readouterr().out)["reason"] == "HANDOVER_SIGNATURE"


def test_cli_evidence_projection_is_opt_in_and_declarations_stay_separate(signer,tmp_path,capsys):
    import json
    from openworkproof.handover_audit import main
    path = tmp_path / "handover.json"
    path.write_bytes(_signed(signer, _attributed()))
    args = [str(path),"--key",_pinned(signer)["key"],"--tenant",TENANT,"--work",WORK]
    assert main(args)==0
    assert "signed_events" not in json.loads(capsys.readouterr().out)
    assert main(args+["--evidence"])==0
    assert json.loads(capsys.readouterr().out)["ingress_status"]=="missing"
    claims = tmp_path/"entry.json"
    args += ["--ingress", str(claims)]
    assert main(args)==2
    assert json.loads(capsys.readouterr().out)["ingress_status"]=="unavailable"
    claims.write_text('[{"code":"ok","code":"x"}]')
    assert main(args)==1
    report = json.loads(capsys.readouterr().out)
    assert report["verification"]=="VERIFIED" and report["ingress_status"]=="invalid"
    claims.write_text(json.dumps([ingress()]))
    assert main(args)==0
    result = json.loads(capsys.readouterr().out)
    assert result["ingress"] == [ingress()] and result["signed_events"][-1]["kind"]=="viewed"
