"""``/api/auth/*`` - session, login, MFA enrolment/verification, logout, password change, own security notices
(docs/specs/API.md; round 2: docs/handoff/auth-round2.md)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response

from paycheck.api.deps import (
    clear_session_cookie,
    client_address,
    core_of,
    device_cookie,
    issued_session_info,
    optional_session,
    rate_limit_auth,
    require_account_holder,
    require_permission,
    require_stage,
    session_info_for,
    session_token,
    set_device_cookie,
    set_session_cookie,
    user_agent,
)
from paycheck.api.schemas import LoginRequest, MfaCodeRequest, MfaEnrolment, PasswordChangeRequest, SessionInfo
from paycheck.api.schemas_auth import SecurityNoticesView, SecurityNoticeView
from paycheck.auth.notifications import notices_for, previous_sign_in
from paycheck.auth.rbac import Permission
from paycheck.auth.sessions import FULLY_AUTHENTICATED, IssuedSession, SessionContext
from paycheck.interfaces import Principal

router = APIRouter(prefix="/auth", tags=["auth"])

EnrolmentSession = Annotated[SessionContext, Depends(require_stage("mfa_enrolment"))]
PasswordVerifiedSession = Annotated[SessionContext, Depends(require_stage("password_verified"))]
# Fully authenticated with account.self, or the forced-change stage (paycheck.api.deps.require_account_holder).
AccountHolder = Annotated[SessionContext, Depends(require_account_holder)]
Holder = Annotated[Principal, Depends(require_permission(Permission.ACCOUNT_SELF))]

# Logout clears the cache and storage; the session cookie is expired explicitly. "cookies" is not named because it
# would also drop the device cookie, which protects this browser's sign-ins against lockout by others.
LOGOUT_CLEAR_SITE_DATA = '"cache", "storage"'


def _remember_device(request: Request, response: Response, issued: IssuedSession, user_id: int) -> None:
    """A session that has just become fully authenticated earns this browser a (fresh) device cookie."""
    if issued.stage == FULLY_AUTHENTICATED:
        core = core_of(request)
        set_device_cookie(response, core.settings, core.authenticator.device_cookie(user_id))


@router.get("/session", response_model=SessionInfo)
def get_session(request: Request, response: Response) -> SessionInfo:
    """Current stage (``anonymous`` without a valid session) and the CSRF token for this session."""
    context = optional_session(request)
    token = session_token(request)
    if context is None or token is None:
        if token:
            clear_session_cookie(response, core_of(request).settings)
        return SessionInfo(stage="anonymous")
    return session_info_for(context, token)


@router.post("/login", response_model=SessionInfo, dependencies=[Depends(rate_limit_auth)])
def login(body: LoginRequest, request: Request, response: Response) -> SessionInfo:
    core = core_of(request)
    result = core.authenticator.login(
        username=body.username,
        password=body.password,
        user_agent=user_agent(request),
        presented_token=session_token(request),
        client_address=client_address(request),
        device_cookie=device_cookie(request),
    )
    set_session_cookie(response, core.settings, result.issued.token)
    return issued_session_info(result.issued, result.user)


@router.get("/mfa/enrolment", response_model=MfaEnrolment)
def mfa_enrolment(request: Request, context: EnrolmentSession) -> MfaEnrolment:
    material = core_of(request).authenticator.enrolment(context)
    return MfaEnrolment(otpauth_uri=material.otpauth_uri, secret_base32=material.secret_base32, qr_svg=material.qr_svg)


@router.post("/mfa/enrolment/confirm", response_model=SessionInfo, dependencies=[Depends(rate_limit_auth)])
def mfa_enrolment_confirm(body: MfaCodeRequest, request: Request, response: Response, context: EnrolmentSession) -> SessionInfo:
    core = core_of(request)
    issued = core.authenticator.confirm_enrolment(context, body.code, client_address=client_address(request))
    set_session_cookie(response, core.settings, issued.token)
    _remember_device(request, response, issued, context.user.user_id)
    return issued_session_info(issued, context.user)


@router.post("/mfa/verify", response_model=SessionInfo, dependencies=[Depends(rate_limit_auth)])
def mfa_verify(body: MfaCodeRequest, request: Request, response: Response, context: PasswordVerifiedSession) -> SessionInfo:
    """Second factor; continues to ``mfa_verified``, or to ``password_change_required`` while the account's
    administrator-issued credential is still to be replaced (the forced change comes after MFA)."""
    core = core_of(request)
    issued = core.authenticator.verify_mfa(context, body.code, client_address=client_address(request))
    set_session_cookie(response, core.settings, issued.token)
    _remember_device(request, response, issued, context.user.user_id)
    return issued_session_info(issued, context.user)


@router.post("/logout", status_code=204, response_class=Response)
def logout(request: Request) -> Response:
    core = core_of(request)
    core.authenticator.logout(optional_session(request), session_token(request), client_address=client_address(request))
    response = Response(status_code=204)
    clear_session_cookie(response, core.settings)
    response.headers["Clear-Site-Data"] = LOGOUT_CLEAR_SITE_DATA  # ASVS 8.2.3
    return response


@router.post("/password", status_code=204, response_class=Response, dependencies=[Depends(rate_limit_auth)])
def change_password(body: PasswordChangeRequest, request: Request, context: AccountHolder) -> Response:
    """Re-wraps (or creates) the signing key, revokes the user's *other* sessions and rotates this one; the new CSRF
    token and stage must be fetched from ``GET /api/auth/session``. From stage ``password_change_required`` the
    session continues to ``mfa_verified`` if it has already passed the second factor (accounts with a confirmed
    authenticator verify it before the forced change), otherwise to ``mfa_enrolment``. After an administrator
    reset, ``current_password`` is the recovery code the sign-in used."""
    core = core_of(request)
    issued = core.authenticator.change_password(
        context, current_password=body.current_password, new_password=body.new_password,
        client_address=client_address(request),
    )
    response = Response(status_code=204)
    set_session_cookie(response, core.settings, issued.token)
    _remember_device(request, response, issued, context.user.user_id)  # the password changed: old cookies are void
    return response


@router.get("/notices", response_model=SecurityNoticesView)
def notices(request: Request, principal: Holder) -> SecurityNoticesView:
    """Security-relevant events about the caller's own account (paycheck.auth.notifications) - shown by the console
    after sign-in, e.g. that an administrator reset the authenticator."""
    core = core_of(request)
    context = optional_session(request)
    now = core.clock.now()
    with core.database.connection() as conn:
        items = notices_for(conn, principal.public_id, now=now)
        before = context.session.created_at if context is not None else now
        previous = previous_sign_in(conn, principal.public_id, before=before)
    return SecurityNoticesView(
        notices=[SecurityNoticeView(action=n.action, occurred_at=n.occurred_at, client_net=n.client_net) for n in items],
        previous_sign_in_at=previous,
    )
