from dataclasses import dataclass
import os

OFFICIAL_GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"
DEFAULT_MAX_REQUEST_BODY_BYTES = 16_384


def _truthy(value: str | None) -> bool:
    return (value or "").strip().casefold() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    app_env: str = "local"
    log_level: str = "INFO"
    audit_log_path: str = "./logs/audit.jsonl"
    audit_max_bytes: int = 10_485_760
    audit_backup_count: int = 5
    max_request_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES
    domain: str = "imespro.ai"
    keycloak_issuer: str = ""
    keycloak_jwks_url: str = ""
    keycloak_audience: str = ""
    keycloak_allowed_client_id: str = ""
    keycloak_required_role: str = ""
    keycloak_role_source: str = ""
    keycloak_role_resource_client_id: str = ""
    microsoft_tenant_id: str = ""
    microsoft_client_id: str = ""
    microsoft_client_secret: str = ""
    graph_base_url: str = "https://graph.microsoft.com/v1.0"
    use_mocks: bool = False
    mock_bearer_token: str = "local-homichi-token"

    @property
    def is_production(self) -> bool:
        return self.app_env.casefold() in {"production", "prod", "prd"}

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            app_env=os.getenv("APP_ENV", "local").strip().casefold(),
            log_level=os.getenv("LOG_LEVEL", "INFO").strip().upper(),
            audit_log_path=os.getenv("AUDIT_LOG_PATH", "./logs/audit.jsonl"),
            audit_max_bytes=int(os.getenv("AUDIT_MAX_BYTES", "10485760")),
            audit_backup_count=int(os.getenv("AUDIT_BACKUP_COUNT", "5")),
            max_request_body_bytes=int(os.getenv("MAX_REQUEST_BODY_BYTES", str(DEFAULT_MAX_REQUEST_BODY_BYTES))),
            domain=os.getenv("ALLOWED_USER_DOMAIN", "imespro.ai").strip().casefold(),
            keycloak_issuer=os.getenv("KEYCLOAK_ISSUER", "").rstrip("/"),
            keycloak_jwks_url=os.getenv("KEYCLOAK_JWKS_URL", ""),
            keycloak_audience=os.getenv("KEYCLOAK_AUDIENCE", "").strip(),
            keycloak_allowed_client_id=os.getenv("KEYCLOAK_ALLOWED_CLIENT_ID", "").strip(),
            keycloak_required_role=os.getenv("KEYCLOAK_REQUIRED_ROLE", "").strip(),
            keycloak_role_source=os.getenv("KEYCLOAK_ROLE_SOURCE", "").strip().casefold(),
            keycloak_role_resource_client_id=os.getenv("KEYCLOAK_ROLE_RESOURCE_CLIENT_ID", "").strip(),
            microsoft_tenant_id=os.getenv("MICROSOFT_TENANT_ID", ""),
            microsoft_client_id=os.getenv("MICROSOFT_CLIENT_ID", ""),
            microsoft_client_secret=os.getenv("MICROSOFT_CLIENT_SECRET", ""),
            graph_base_url=os.getenv("GRAPH_BASE_URL", "https://graph.microsoft.com/v1.0").rstrip("/"),
            use_mocks=_truthy(os.getenv("USE_MOCK_INTEGRATIONS")),
            mock_bearer_token=os.getenv("MOCK_BEARER_TOKEN", "local-homichi-token"),
        )

    def missing_production_settings(self) -> list[str]:
        required = {
            "KEYCLOAK_ISSUER": self.keycloak_issuer,
            "KEYCLOAK_JWKS_URL": self.keycloak_jwks_url,
            "KEYCLOAK_AUDIENCE": self.keycloak_audience,
            "KEYCLOAK_ALLOWED_CLIENT_ID": self.keycloak_allowed_client_id,
            "KEYCLOAK_REQUIRED_ROLE": self.keycloak_required_role,
            "KEYCLOAK_ROLE_SOURCE": self.keycloak_role_source,
            "MICROSOFT_TENANT_ID": self.microsoft_tenant_id,
            "MICROSOFT_CLIENT_ID": self.microsoft_client_id,
            "MICROSOFT_CLIENT_SECRET": self.microsoft_client_secret,
        }
        if self.keycloak_role_source == "resource_access":
            required["KEYCLOAK_ROLE_RESOURCE_CLIENT_ID"] = self.keycloak_role_resource_client_id
        return [name for name, value in required.items() if not value]

    def validate_runtime(self) -> None:
        if self.app_env.casefold() not in {"local", "dev", "test", "production", "prod", "prd"}:
            raise ValueError("APP_ENV must be local, test, or production.")
        if self.is_production and self.use_mocks:
            raise ValueError("Mock integrations are forbidden in production.")
        if self.is_production and self.graph_base_url != OFFICIAL_GRAPH_BASE_URL:
            raise ValueError("GRAPH_BASE_URL must be https://graph.microsoft.com/v1.0 in production.")
        missing = self.missing_production_settings()
        if self.is_production and missing:
            raise ValueError(f"Missing production configuration: {', '.join(missing)}")
        if self.keycloak_role_source and self.keycloak_role_source not in {"realm_access", "resource_access"}:
            raise ValueError("KEYCLOAK_ROLE_SOURCE must be realm_access or resource_access.")
        if self.is_production and self.keycloak_role_source not in {"realm_access", "resource_access"}:
            raise ValueError("KEYCLOAK_ROLE_SOURCE must identify the actual Keycloak token claim location.")
        if not self.domain or "." not in self.domain or "@" in self.domain:
            raise ValueError("ALLOWED_USER_DOMAIN must be a bare DNS domain.")
        if self.domain.casefold() != "imespro.ai":
            raise ValueError("This service is approved only for the imespro.ai domain.")
        if self.audit_max_bytes < 1024 or self.audit_backup_count < 1:
            raise ValueError("Audit rotation settings are outside the allowed range.")
        if not 512 <= self.max_request_body_bytes <= 1_048_576:
            raise ValueError("MAX_REQUEST_BODY_BYTES must be between 512 and 1048576.")
