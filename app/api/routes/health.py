from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter(tags=["health"])


@router.get(
    "/health/live",
    summary="Process liveness",
    description="Returns success when the HTTP process is serving. Does not probe integrations or modify accounts.",
)
async def liveness():
    return {"status": "ok"}


@router.get(
    "/health/ready",
    summary="Configuration readiness",
    description=(
        "Checks required configuration presence (or local mock mode). Does not probe Keycloak/Microsoft connectivity, "
        "credentials, or permissions and never modifies accounts."
    ),
)
async def readiness(request: Request):
    if not request.app.state.ready:
        return JSONResponse(status_code=503, content={"status": "not_ready", "reason": "integrations_not_configured"})
    return {"status": "ready"}
