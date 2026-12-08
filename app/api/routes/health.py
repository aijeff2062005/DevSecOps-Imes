from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter(tags=["health"])


@router.get("/health/live")
async def liveness():
    return {"status": "ok"}


@router.get("/health/ready")
async def readiness(request: Request):
    if not request.app.state.ready:
        return JSONResponse(status_code=503, content={"status": "not_ready", "reason": "integrations_not_configured"})
    return {"status": "ready"}
