from pydantic import BaseModel, ConfigDict, Field


class DeactivateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    upn: str = Field(min_length=3, max_length=256, description="Exact email address or UPN to deactivate")


class DeactivateResponse(BaseModel):
    success: bool = True
    request_id: str
    upn: str
    account_enabled: bool = False
    already_disabled: bool


class ErrorDetail(BaseModel):
    code: str
    message: str


class ErrorResponse(BaseModel):
    error: ErrorDetail
    request_id: str
