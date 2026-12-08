from fastapi import APIRouter, Header, Request

from app.core.exceptions import ServiceError
from app.schemas.users import DeactivateRequest, DeactivateResponse
from app.services.deactivation import deactivate_account

router = APIRouter(tags=["users"])


@router.post(
    "/users/deactivate",
    response_model=DeactivateResponse,
    summary="Deactivate an account in the approved Microsoft domain",
    responses={
        401: {"description": "Missing or invalid bearer token"},
        403: {"description": "Client or target account is outside the allowed scope"},
        404: {"description": "No matching account"},
        409: {"description": "Identifier matched multiple accounts"},
        422: {"description": "Invalid request"},
        502: {"description": "Microsoft Graph rejected or could not complete the request"},
        503: {"description": "Required integration is unavailable or not configured"},
    },
)
async def deactivate_user(
    payload: DeactivateRequest,
    request: Request,
    authorization: str | None = Header(default=None),
):
    context = request.state.audit_context
    context["target_identifier"] = payload.upn[:256]
    stage = "authentication"
    try:
        principal = await request.app.state.authenticator.authenticate(authorization)
        context["authentication_status"] = "authenticated"
        request.state.client_identity = principal.client_id
        stage = "deactivation"
        result = await deactivate_account(
            payload.upn,
            request.app.state.settings.domain,
            request.app.state.graph_client,
            audit_context=context,
        )
        return DeactivateResponse(
            request_id=request.state.request_id,
            upn=result.upn,
            account_enabled=False,
            already_disabled=result.already_disabled,
        )
    except ServiceError as exc:
        if stage == "authentication":
            context["authentication_status"] = "unavailable" if exc.status_code == 503 else "failed"
            context["outcome"] = exc.code.upper()
        elif context.get("outcome") is None:
            context["outcome"] = exc.code.upper()
        request.state.error_code = exc.code
        raise
    except Exception:
        context["outcome"] = "INTERNAL_ERROR"
        if stage == "authentication":
            context["authentication_status"] = "error"
        else:
            if context.get("lookup_status") == "in_progress":
                context["lookup_status"] = "failed"
            if context.get("disable_status") == "in_progress":
                context["disable_status"] = "failed"
        raise
