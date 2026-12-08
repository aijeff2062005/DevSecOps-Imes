import json
import logging
import time
import uuid
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.api.routes.health import router as health_router
from app.api.routes.users import router as users_router
from app.auth.keycloak import Authenticator, KeycloakJWTAuthenticator
from app.core.audit import AuditLogger
from app.core.config import DEFAULT_MAX_REQUEST_BODY_BYTES, Settings
from app.core.exceptions import ServiceError
from app.integrations.microsoft_graph import AccountDirectory, MicrosoftGraphClient
from app.testing.mocks import LocalMockAuthenticator, LocalMockGraphClient


class RequestAuditMiddleware:
    def __init__(
        self,
        app: Any,
        audit: AuditLogger,
        max_request_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES,
    ):
        self.app = app
        self.audit = audit
        self.max_request_body_bytes = max_request_body_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path", "").rstrip("/") != "/api/v1/users/deactivate":
            await self.app(scope, receive, send)
            return

        request_id = str(uuid.uuid4())
        state = scope.setdefault("state", {})
        state["request_id"] = request_id
        audit_context = {
            "action": "DEACTIVATE_USER",
            "target_identifier": None,
            "target_upn": None,
            "target_user_id": None,
            "authentication_status": "not_attempted",
            "lookup_status": "not_attempted",
            "authorization_status": "not_attempted",
            "disable_status": "not_attempted",
            "account_enabled_before": None,
            "account_enabled_after": None,
            "outcome": None,
        }
        state["audit_context"] = audit_context
        started_at = time.monotonic()
        body_parts: list[bytes] = []
        body_size = 0
        request_messages: list[dict[str, Any]] = []
        status_code = 500
        body_too_large = False

        async def send_with_request_id(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
                headers = list(message.get("headers", []))
                headers.append((b"x-request-id", request_id.encode("ascii")))
                message["headers"] = headers
            await send(message)

        error: Exception | None = None
        content_length = next(
            (value for key, value in scope.get("headers", []) if key.lower() == b"content-length"),
            None,
        )
        if content_length is not None:
            try:
                body_too_large = int(content_length) > self.max_request_body_bytes
            except ValueError:
                pass

        try:
            while not body_too_large:
                message = await receive()
                if message["type"] == "http.disconnect":
                    request_messages.append(message)
                    break
                if message["type"] != "http.request":
                    request_messages.append(message)
                    continue
                chunk = message.get("body", b"")
                if body_size + len(chunk) > self.max_request_body_bytes:
                    body_too_large = True
                    body_parts.clear()
                    chunk = b""
                    message = {}
                    break
                body_size += len(chunk)
                body_parts.append(chunk)
                request_messages.append(message)
                if not message.get("more_body", False):
                    break

            if body_too_large:
                state["error_code"] = "request_body_too_large"
                audit_context["outcome"] = "REQUEST_BODY_TOO_LARGE"
                response = JSONResponse(
                    status_code=413,
                    content={
                        "error": {
                            "code": "request_body_too_large",
                            "message": "Request body exceeds the allowed size.",
                        },
                        "request_id": request_id,
                    },
                )
                await response(scope, receive, send_with_request_id)
            else:
                message_index = 0

                async def receive_buffered():
                    nonlocal message_index
                    if message_index < len(request_messages):
                        message = request_messages[message_index]
                        message_index += 1
                        return message
                    return await receive()

                await self.app(scope, receive_buffered, send_with_request_id)
        except Exception as exc:
            error = exc
            raise
        finally:
            try:
                body = json.loads(b"".join(body_parts))
                if isinstance(body, dict) and isinstance(body.get("upn"), str):
                    if audit_context["target_identifier"] is None:
                        audit_context["target_identifier"] = body["upn"][:256]
            except (ValueError, UnicodeDecodeError):
                pass
            if audit_context["outcome"] is None:
                audit_context["outcome"] = "SUCCESS" if 200 <= status_code < 300 else "REQUEST_FAILED"
            self.audit.record_request(
                request_id=request_id,
                method=scope.get("method", ""),
                path=scope.get("path", ""),
                client_identity=state.get("client_identity"),
                status_code=status_code,
                duration_ms=(time.monotonic() - started_at) * 1000,
                context=audit_context,
                error_code=state.get("error_code") or ("internal_error" if error else None),
            )


def create_app(
    settings: Settings | None = None,
    authenticator: Authenticator | None = None,
    graph_client: AccountDirectory | None = None,
    audit_logger: AuditLogger | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    settings.validate_runtime()
    if settings.is_production and (authenticator is not None or graph_client is not None):
        raise ValueError("Injected authentication or Graph clients are forbidden in production.")
    logging.basicConfig(
        level=getattr(logging, settings.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    audit = audit_logger or AuditLogger(settings)

    if settings.use_mocks:
        if settings.is_production:
            raise ValueError("Mock integrations cannot be enabled in production.")
        authenticator = authenticator or LocalMockAuthenticator(settings.mock_bearer_token)
        graph_client = graph_client or LocalMockGraphClient()
    else:
        authenticator = authenticator or KeycloakJWTAuthenticator(settings)
        graph_client = graph_client or MicrosoftGraphClient(settings)

    service = FastAPI(
        title="IMES Account Deactivation Service",
        description="Partner API for deactivating Microsoft accounts in the approved domain.",
        version="0.2.0",
    )
    service.state.settings = settings
    service.state.authenticator = authenticator
    service.state.graph_client = graph_client
    service.state.audit = audit
    service.state.ready = settings.use_mocks or not settings.missing_production_settings()

    @service.exception_handler(ServiceError)
    async def service_error_handler(request: Request, exc: ServiceError):
        request.state.error_code = exc.code
        context = getattr(request.state, "audit_context", None)
        if context and context.get("outcome") is None:
            context["outcome"] = exc.code.upper()
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {"code": exc.code, "message": exc.message},
                "request_id": getattr(request.state, "request_id", ""),
            },
        )

    @service.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):
        request.state.error_code = "invalid_request"
        context = getattr(request.state, "audit_context", None)
        if context:
            context["outcome"] = "INVALID_REQUEST"
        return JSONResponse(
            status_code=422,
            content={
                "error": {"code": "invalid_request", "message": "The request body is invalid."},
                "request_id": getattr(request.state, "request_id", ""),
            },
        )

    @service.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logging.getLogger("imes.service").exception(
            "Unhandled service error; request_id=%s", getattr(request.state, "request_id", "unknown")
        )
        request.state.error_code = "internal_error"
        context = getattr(request.state, "audit_context", None)
        if context:
            context["outcome"] = "INTERNAL_ERROR"
        return JSONResponse(
            status_code=500,
            content={
                "error": {"code": "internal_error", "message": "An unexpected error occurred."},
                "request_id": getattr(request.state, "request_id", ""),
            },
        )

    service.include_router(health_router)
    service.include_router(users_router, prefix="/api/v1")
    service.add_middleware(
        RequestAuditMiddleware,
        audit=audit,
        max_request_body_bytes=settings.max_request_body_bytes,
    )
    return service


app = create_app()
