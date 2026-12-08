import asyncio
from dataclasses import dataclass
import time
from typing import Protocol

import httpx
import jwt

from app.core.config import Settings
from app.core.exceptions import ServiceError


@dataclass(frozen=True)
class PartnerPrincipal:
    client_id: str


class Authenticator(Protocol):
    async def authenticate(self, authorization: str | None) -> PartnerPrincipal: ...


class KeycloakJWTAuthenticator:
    """Verifies Keycloak access tokens against the realm's published JWKS."""

    def __init__(self, settings: Settings, http_client: httpx.AsyncClient | None = None):
        self.settings = settings
        self.http_client = http_client
        self._jwks: dict | None = None
        self._jwks_expires_at = 0.0
        self._jwks_lock = asyncio.Lock()

    async def authenticate(self, authorization: str | None) -> PartnerPrincipal:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise ServiceError(401, "missing_bearer_token", "A bearer access token is required.")

        token = authorization[7:].strip()
        if not token:
            raise ServiceError(401, "invalid_access_token", "The access token is invalid or expired.")
        required_settings = (
            self.settings.keycloak_issuer,
            self.settings.keycloak_jwks_url,
            self.settings.keycloak_audience,
            self.settings.keycloak_allowed_client_id,
            self.settings.keycloak_required_role,
            self.settings.keycloak_role_source,
        )
        if not all(required_settings):
            raise ServiceError(503, "keycloak_not_configured", "Keycloak authentication is not configured.")
        if self.settings.keycloak_role_source not in {"realm_access", "resource_access"}:
            raise ServiceError(503, "keycloak_role_claim_not_configured", "The Keycloak role claim location is not configured.")
        if self.settings.keycloak_role_source == "resource_access" and not self.settings.keycloak_role_resource_client_id:
            raise ServiceError(503, "keycloak_role_claim_not_configured", "The Keycloak role resource client is not configured.")

        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or not header.get("kid"):
                raise ServiceError(401, "invalid_access_token", "The access token is invalid or expired.")
            jwks = await self._get_jwks()
            jwk = next((key for key in jwks.get("keys", []) if key.get("kid") == header["kid"]), None)
            if not jwk:
                self._jwks_expires_at = 0
                jwks = await self._get_jwks(force=True)
                jwk = next((key for key in jwks.get("keys", []) if key.get("kid") == header["kid"]), None)
            if not jwk:
                raise ServiceError(401, "invalid_access_token", "The access token is invalid or expired.")

            signing_key = jwt.PyJWK.from_dict(jwk, algorithm="RS256").key
            claims = jwt.decode(
                token,
                signing_key,
                algorithms=["RS256"],
                audience=self.settings.keycloak_audience,
                issuer=self.settings.keycloak_issuer,
                options={"require": ["exp", "iss", "aud"]},
                leeway=30,
            )
        except ServiceError:
            raise
        except httpx.HTTPError as exc:
            raise ServiceError(503, "keycloak_unavailable", "Keycloak signing keys could not be reached.") from exc
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, StopIteration) as exc:
            raise ServiceError(401, "invalid_access_token", "The access token is invalid or expired.") from exc

        client_id = claims.get("azp") or claims.get("client_id")
        if client_id != self.settings.keycloak_allowed_client_id:
            raise ServiceError(403, "client_not_allowed", "This client is not allowed to call the service.")

        if self.settings.keycloak_role_source == "realm_access":
            role_container = claims.get("realm_access")
        else:
            resource_access = claims.get("resource_access")
            role_container = (
                resource_access.get(self.settings.keycloak_role_resource_client_id)
                if isinstance(resource_access, dict)
                else None
            )
        roles = role_container.get("roles") if isinstance(role_container, dict) else None
        if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
            raise ServiceError(403, "client_role_missing", "The token does not contain the configured role claim.")
        if self.settings.keycloak_required_role not in roles:
            raise ServiceError(403, "client_role_missing", "The token does not have the required service role.")

        return PartnerPrincipal(client_id=client_id)

    async def _get_jwks(self, force: bool = False) -> dict:
        if not force and self._jwks and time.monotonic() < self._jwks_expires_at:
            return self._jwks
        async with self._jwks_lock:
            if not force and self._jwks and time.monotonic() < self._jwks_expires_at:
                return self._jwks
            if self.http_client:
                response = await self.http_client.get(self.settings.keycloak_jwks_url, timeout=5)
            else:
                async with httpx.AsyncClient(timeout=5) as client:
                    response = await client.get(self.settings.keycloak_jwks_url)
            response.raise_for_status()
            try:
                jwks = response.json()
            except ValueError as exc:
                raise httpx.DecodingError("Invalid JWKS document") from exc
            if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
                raise httpx.DecodingError("Invalid JWKS document")
            self._jwks = jwks
            self._jwks_expires_at = time.monotonic() + 300
            return jwks
