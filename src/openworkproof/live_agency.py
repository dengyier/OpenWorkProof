"""Opt-in live authority check after the existing signed agency policy.

The resolver is an authenticated server-side adapter supplied by the operator.
No request field, cached history or offline audit can act as that resolver.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import secrets
from typing import Callable, Literal

from openworkproof.agency import AgencyProfileHistory, resolve_current_human_agency_profile
from openworkproof.agency_policy import authorize_tool_call_with_agency_profile
from openworkproof.models import AgentRequest, PolicyDecision, ToolRequestArguments
from openworkproof.policy import AuthorizationContext, ProspectiveExecutionFacts


@dataclass(frozen=True, slots=True)
class LiveAgencyQuery:
    tenant: str
    work_order_digest: str
    grant_id: str
    actor_key_id: str
    profile_digest: str
    request_digest: str
    revision: int
    phase: Literal["dispatch", "release"]
    challenge: str


@dataclass(frozen=True, slots=True)
class LiveAgencyState:
    query: LiveAgencyQuery
    revision: int
    status: Literal["active", "retained", "revoked", "hold"]
    observed_at: datetime
    expires_at: datetime


def _deny(code: str) -> PolicyDecision:
    return PolicyDecision(
        allowed=False, decision="deny", error_code=code,
        reason="current delegation unavailable or insufficient",
    )


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _utc(value: datetime) -> bool:
    return type(value) is datetime and value.utcoffset() == timedelta(0)


def authorize_tool_call_with_live_agency(
    context: AuthorizationContext,
    profile_history: AgencyProfileHistory,
    request: AgentRequest,
    request_arguments: ToolRequestArguments,
    execution_facts: ProspectiveExecutionFacts | None = None,
    *,
    tenant: str,
    revision: int,
    phase: Literal["dispatch", "release"],
    resolve: Callable[[LiveAgencyQuery], LiveAgencyState],
    clock: Callable[[], datetime] = _utcnow,
) -> PolicyDecision:
    """Narrow an existing decision against a fresh, exact-scope authority read.

    Supply trusted tenant, expected revision and a bounded, uncached resolver.
    A positive result applies to this boundary only. Recheck before release.
    """
    decision = authorize_tool_call_with_agency_profile(
        context, profile_history, request, request_arguments, execution_facts,
    )
    if not decision.allowed:
        return decision
    if not (
        type(tenant) is str and 0 < len(tenant) <= 128 and tenant.isprintable()
        and tenant == tenant.strip() and type(revision) is int and revision > 0
        and type(phase) is str and phase in ("dispatch", "release")
    ):
        return _deny("LIVE_AGENCY_SCOPE")

    started = context.transaction_time
    profile = resolve_current_human_agency_profile(
        context.work_order, profile_history.profiles, profile_history.transitions, now=started,
    ).current_profile
    if profile is None:
        return _deny("LIVE_AGENCY_SCOPE")
    query = LiveAgencyQuery(
        tenant, context.work_order.digest, request.grant_id, request.actor_key_id,
        profile.digest, request.digest, revision, phase, secrets.token_hex(16),
    )
    try:
        state = resolve(query)
        now = clock()
    except Exception:
        # Errors at the adapter boundary cannot downgrade to a cached allow.
        return _deny("LIVE_AGENCY_UNAVAILABLE")
    if type(state) is not LiveAgencyState:
        return _deny("LIVE_AGENCY_UNAVAILABLE")
    if not (
        type(state.query) is LiveAgencyQuery and type(state.query.revision) is int
        and state.query == query and type(state.revision) is int and state.revision > 0
        and type(state.status) is str
    ):
        return _deny("LIVE_AGENCY_SCOPE")
    if state.status == "revoked":
        return _deny("LIVE_AGENCY_REVOKED")
    if state.status not in ("active", "retained"):
        return _deny("LIVE_AGENCY_HOLD")
    if state.revision != revision:
        return _deny("LIVE_AGENCY_REVISION")
    if not (
        _utc(now) and _utc(state.observed_at) and _utc(state.expires_at)
        and started <= state.observed_at <= now < state.expires_at
        and now - started <= timedelta(seconds=2)
    ):
        return _deny("LIVE_AGENCY_WINDOW")
    # The base policy uses canonical UTC seconds. A lookup may cross an expiry.
    finished = now.replace(microsecond=0)
    if finished != started:
        return authorize_tool_call_with_agency_profile(
            replace(context, transaction_time=finished), profile_history,
            request, request_arguments, execution_facts,
        )
    return decision
