from dataclasses import replace
from datetime import timedelta

import pytest

from conftest import SHA256_A, SHA256_B
from openworkproof.agency_policy import authorize_tool_call_with_agency_profile
from openworkproof.live_agency import LiveAgencyState, authorize_tool_call_with_live_agency
from openworkproof.models import RepoReadArguments
from openworkproof.policy import AuthorizationPolicyError
from test_agency_policy_v01 import _history, _mk_profile, _mk_transition, _request
from test_agency_policy_v01 import policy_case as policy_case


@pytest.fixture
def call(policy_case):
    profile = _mk_profile(policy_case, SHA256_A, delegated=("owp.repo_read",))
    args = RepoReadArguments(path="src")
    return policy_case.context, _history((profile,)), _request(policy_case, args), args


def _run(call, resolve, *, revision=1, phase="dispatch", elapsed=0, tenant=SHA256_B):
    return authorize_tool_call_with_live_agency(
        *call, tenant=tenant, revision=revision, phase=phase, resolve=resolve,
        clock=lambda: call[0].transaction_time + timedelta(seconds=elapsed),
    )


def _state(call, query, **kwargs):
    now = call[0].transaction_time
    state = LiveAgencyState(
        query=query, status="active", revision=1, observed_at=now,
        expires_at=now + timedelta(seconds=120),
    )
    return replace(state, **kwargs)


def test_c8_missing_local_revocation_queries_current_authority(call):
    assert authorize_tool_call_with_agency_profile(*call).allowed
    calls = []

    def resolve(query):
        calls.append(query)
        return _state(call, query, status="revoked", revision=2)

    result = _run(call, resolve)
    assert not result.allowed and result.error_code == "LIVE_AGENCY_REVOKED"
    query, = calls
    assert query.work_order_digest == call[0].work_order.digest
    assert query.profile_digest == call[1].profiles[0].digest
    assert query.grant_id == call[2].grant_id
    assert query.request_digest == call[2].digest
    assert query.actor_key_id == call[2].actor_key_id
    assert (query.tenant, query.revision, query.phase) == (SHA256_B, 1, "dispatch")


def test_preexisting_rejections_win_without_contacting_resolver(call, policy_case):
    profile = call[1].profiles[0]
    history = _history((profile,), (_mk_transition(policy_case, target=profile),))
    for denied in [
        (call[0], history, *call[2:]),
        (replace(call[0], current_state="sealed"), *call[1:]),
    ]:
        expected = authorize_tool_call_with_agency_profile(*denied)
        assert not expected.allowed
        assert _run(denied, lambda _: pytest.fail("unexpected query")) == expected


def test_invalid_request_preserves_original_integrity_exception(call):
    malformed = (*call[:3], RepoReadArguments(path="different"))
    with pytest.raises(AuthorizationPolicyError):
        _run(malformed, lambda _: pytest.fail("unexpected query"))


def test_release_rechecks_current_state_after_read_and_rejects_replay(call):
    states = []

    def resolve(query):
        states.append(_state(call, query))
        return states[0]

    assert _run(call, resolve).allowed
    assert not _run(call, resolve).allowed
    assert states[0].query.challenge != states[1].query.challenge
    denied = _run(call, lambda q: _state(call, q, status="hold"), phase="release")
    assert not denied.allowed and denied.error_code == "LIVE_AGENCY_HOLD"


def test_retain_does_not_promote_pending_work_across_revisions(call):
    def resolve(query):
        return _state(call, query, status="retained", revision=2)

    assert not _run(call, resolve).allowed
    assert _run(call, resolve, revision=2) == authorize_tool_call_with_agency_profile(*call)


@pytest.mark.parametrize("change", [
    {"revision": True}, {"revision": 2}, {"revision": 0}, {"status": "unknown"},
    {"status": "ACTIVE"}, {"observed_at": None}, {"expires_at": None},
])
def test_invalid_reply_or_unconfirmed_version_is_not_permission(call, change):
    assert not _run(call, lambda q: _state(call, q, **change)).allowed


@pytest.mark.parametrize("change", [
    {"tenant": SHA256_A}, {"request_digest": SHA256_B}, {"phase": "release"},
    {"revision": True}, {"profile_digest": SHA256_B},
])
def test_cross_scope_or_ambiguous_reply_denied(call, change):
    assert not _run(call, lambda q: _state(call, replace(q, **change))).allowed


@pytest.mark.parametrize("change", [
    {"tenant": ""}, {"revision": True}, {"revision": 0}, {"phase": "other"},
])
def test_scope_is_required_before_lookup(call, change):
    assert not _run(call, lambda _: pytest.fail("unexpected query"), **change).allowed


def test_outage_or_incomplete_reply_has_no_offline_fallback(call):
    def unreachable(_):
        raise TimeoutError("private backend location")

    for resolver in (unreachable, lambda _: None, lambda _: {}):
        result = _run(call, resolver)
        assert not result.allowed
        assert "private" not in str(result)


def test_expiry_future_stale_and_slow_lookup_are_blocked(call):
    now = call[0].transaction_time
    for changes in [
        {"expires_at": now},
        {"observed_at": now - timedelta(milliseconds=1)},
        {"observed_at": now + timedelta(milliseconds=1)},
        {"observed_at": now.replace(tzinfo=None)},
    ]:
        assert not _run(call, lambda q: _state(call, q, **changes)).allowed
    assert not _run(call, lambda q: _state(call, q), elapsed=3).allowed
    assert not _run(call, lambda q: _state(call, q), elapsed=-1).allowed


def test_base_expiry_during_lookup_is_checked_again(call, policy_case):
    expiry = call[0].transaction_time.strftime("%Y-%m-%dT%H:%M:%SZ")
    profile = _mk_profile(policy_case, SHA256_A, delegated=("owp.repo_read",), expires_at=expiry)
    case = (call[0], _history((profile,)), *call[2:])
    assert authorize_tool_call_with_agency_profile(*case).allowed
    assert not _run(case, lambda q: _state(call, q), elapsed=1).allowed
