"""Run a safe, read-only Keycloak Client Credentials integration check.

The client secret is used only in memory to request a token. This script never
prints or persists the token/secret and never imports or calls Microsoft Graph.
"""

import asyncio
from dataclasses import replace
from datetime import datetime, timezone
import getpass
import json
import os
from pathlib import Path
import sys

import httpx
import jwt
from dotenv.parser import parse_stream

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.auth.keycloak import KeycloakJWTAuthenticator  # noqa: E402
from app.core.config import Settings  # noqa: E402
from app.core.exceptions import ServiceError  # noqa: E402


_DOTENV_CONFIG_KEYS = (
    "KEYCLOAK_ISSUER",
    "KEYCLOAK_JWKS_URL",
    "KEYCLOAK_AUDIENCE",
    "KEYCLOAK_ALLOWED_CLIENT_ID",
    "KEYCLOAK_REQUIRED_ROLE",
    "KEYCLOAK_ROLE_SOURCE",
    "KEYCLOAK_ROLE_RESOURCE_CLIENT_ID",
    "KEYCLOAK_TOKEN_CLIENT_ID",
)
_DOTENV_KEYS = {*_DOTENV_CONFIG_KEYS, "KEYCLOAK_TOKEN_CLIENT_SECRET"}


def _load_test_configuration() -> str | None:
    """Load only Keycloak test settings; keep the test secret out of os.environ."""
    env_file = Path(__file__).resolve().parents[1] / ".env"
    values: dict[str, str | None] = {}
    if env_file.is_file():
        with env_file.open(encoding="utf-8") as stream:
            for binding in parse_stream(stream):
                if binding.key in _DOTENV_KEYS:
                    values[binding.key] = binding.value

    for name in _DOTENV_CONFIG_KEYS:
        if not os.getenv(name) and values.get(name):
            os.environ[name] = str(values[name])

    # This secret is deliberately not copied into backend Settings or the
    # process environment. The caller keeps it in a local variable for the
    # token endpoint request only.
    return os.getenv("KEYCLOAK_TOKEN_CLIENT_SECRET") or values.get("KEYCLOAK_TOKEN_CLIENT_SECRET")


def _required_env(settings: Settings) -> list[str]:
    required = {
        "KEYCLOAK_ISSUER": settings.keycloak_issuer,
        "KEYCLOAK_JWKS_URL": settings.keycloak_jwks_url,
        "KEYCLOAK_AUDIENCE": settings.keycloak_audience,
        "KEYCLOAK_ALLOWED_CLIENT_ID": settings.keycloak_allowed_client_id,
        "KEYCLOAK_REQUIRED_ROLE": settings.keycloak_required_role,
        "KEYCLOAK_ROLE_SOURCE": settings.keycloak_role_source,
        "KEYCLOAK_TOKEN_CLIENT_ID": os.getenv("KEYCLOAK_TOKEN_CLIENT_ID") or settings.keycloak_allowed_client_id,
    }
    if settings.keycloak_role_source == "resource_access":
        required["KEYCLOAK_ROLE_RESOURCE_CLIENT_ID"] = settings.keycloak_role_resource_client_id
    return [name for name, value in required.items() if not value]


def _read_roles(claims: dict, settings: Settings) -> list[str] | None:
    if settings.keycloak_role_source == "realm_access":
        container = claims.get("realm_access")
    else:
        resources = claims.get("resource_access")
        container = resources.get(settings.keycloak_role_resource_client_id) if isinstance(resources, dict) else None
    roles = container.get("roles") if isinstance(container, dict) else None
    return roles if isinstance(roles, list) and all(isinstance(role, str) for role in roles) else None


async def _expect_denial(
    label: str,
    settings: Settings,
    token: str,
    client: httpx.AsyncClient,
    expected_status: int,
) -> bool:
    try:
        await KeycloakJWTAuthenticator(settings, client).authenticate(f"Bearer {token}")
    except ServiceError as exc:
        passed = exc.status_code == expected_status
        print(f"{label}: {'PASS' if passed else 'FAIL'} (HTTP {exc.status_code}, expected {expected_status})")
        return passed
    print(f"{label}: FAIL (token was accepted; expected HTTP {expected_status})")
    return False


async def run_check(client_secret: str | None = None) -> int:
    settings = Settings.from_env()
    missing = _required_env(settings)
    if missing:
        print("Missing configuration: " + ", ".join(missing))
        return 2

    token_client_id = os.getenv("KEYCLOAK_TOKEN_CLIENT_ID") or settings.keycloak_allowed_client_id
    if not client_secret:
        try:
            client_secret = getpass.getpass("Keycloak Client Secret (input hidden; not saved): ")
        except (EOFError, OSError):
            print("Missing KEYCLOAK_TOKEN_CLIENT_SECRET and no interactive secure prompt is available.")
            return 2
    if not client_secret:
        print("Client Secret is empty; no token request was made.")
        return 2

    timeout = httpx.Timeout(10.0, connect=5.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        discovery_url = f"{settings.keycloak_issuer}/.well-known/openid-configuration"
        try:
            discovery_response = await client.get(discovery_url)
            discovery_response.raise_for_status()
            discovery = discovery_response.json()
        except httpx.HTTPStatusError as exc:
            print(f"OIDC discovery: FAIL (HTTP {exc.response.status_code}; response body suppressed)")
            return 1
        except (httpx.HTTPError, ValueError) as exc:
            print(f"OIDC discovery: FAIL ({type(exc).__name__}; details suppressed)")
            return 1

        if discovery.get("issuer", "").rstrip("/") != settings.keycloak_issuer:
            print("OIDC issuer: FAIL (configured issuer does not match discovery)")
            return 1
        if discovery.get("jwks_uri") != settings.keycloak_jwks_url:
            print("JWKS URL: FAIL (configured URL does not match discovery)")
            return 1
        token_endpoint = discovery.get("token_endpoint")
        if not token_endpoint:
            print("OIDC discovery: FAIL (token_endpoint missing)")
            return 1
        print("OIDC discovery issuer/JWKS: PASS")

        try:
            token_response = await client.post(
                token_endpoint,
                auth=(token_client_id, client_secret),
                data={"grant_type": "client_credentials"},
            )
        except httpx.HTTPError:
            print("Client Credentials token request: FAIL (network error; details suppressed)")
            return 1
        if token_response.status_code != 200:
            print(f"Client Credentials token request: FAIL (HTTP {token_response.status_code}; response body suppressed)")
            return 1
        try:
            token_payload = token_response.json()
            access_token = token_payload.get("access_token")
        except (ValueError, AttributeError):
            access_token = None
        if not isinstance(access_token, str) or not access_token:
            print("Client Credentials token request: FAIL (access_token missing; response body suppressed)")
            return 1
        print("Client Credentials token request: PASS (token retained in memory only)")

        authenticator = KeycloakJWTAuthenticator(settings, client)
        try:
            principal = await authenticator.authenticate(f"Bearer {access_token}")
        except ServiceError as exc:
            print(f"Backend JWT/claim validation: FAIL ({exc.code}, HTTP {exc.status_code})")
            return 1

        # Decode only after the production verifier has validated signature and claims.
        claims = jwt.decode(access_token, options={"verify_signature": False})
        roles = _read_roles(claims, settings)
        expiry = datetime.fromtimestamp(int(claims["exp"]), timezone.utc).isoformat()
        print("Backend JWT validation (signature/issuer/audience/expiry/client/role): PASS")
        print("Verified issuer: " + str(claims.get("iss")))
        print("Verified audience: " + json.dumps(claims.get("aud"), ensure_ascii=False))
        print("Verified client identity: " + principal.client_id)
        print("Verified token expiration (UTC): " + expiry)
        print("Verified role claim path: " + (
            "realm_access.roles" if settings.keycloak_role_source == "realm_access"
            else f'resource_access["{settings.keycloak_role_resource_client_id}"].roles'
        ))
        print("Required role present: " + str(settings.keycloak_required_role in (roles or [])))

        tampered_parts = access_token.split(".")
        if len(tampered_parts) != 3 or not tampered_parts[2]:
            print("Invalid-signature probe: FAIL (unexpected JWT format)")
            return 1
        signature = tampered_parts[2]
        tampered_parts[2] = ("A" if signature[0] != "A" else "B") + signature[1:]
        tampered_token = ".".join(tampered_parts)

        probes = [
            await _expect_denial("Tampered signature", settings, tampered_token, client, 401),
            await _expect_denial(
                "Wrong expected audience", replace(settings, keycloak_audience="integration-test-invalid-audience"),
                access_token, client, 401,
            ),
            await _expect_denial(
                "Wrong expected issuer", replace(settings, keycloak_issuer=settings.keycloak_issuer + "/invalid"),
                access_token, client, 401,
            ),
            await _expect_denial(
                "Wrong allowed client", replace(settings, keycloak_allowed_client_id="integration-test-other-client"),
                access_token, client, 403,
            ),
            await _expect_denial(
                "Role not granted", replace(settings, keycloak_required_role="integration-test-ungranted-role"),
                access_token, client, 403,
            ),
        ]
        print("Expired-token rejection: covered by local unit test; a live token is not modified or stored.")
        print("Microsoft Graph: NOT CALLED")
        return 0 if all(probes) else 1


if __name__ == "__main__":
    test_client_secret = _load_test_configuration()
    preflight_settings = Settings.from_env()
    preflight_missing = _required_env(preflight_settings)
    if preflight_missing:
        print("Missing configuration: " + ", ".join(preflight_missing))
        raise SystemExit(2)
    try:
        raise SystemExit(asyncio.run(run_check(test_client_secret)))
    except KeyboardInterrupt:
        print("Integration check interrupted; token and secret were not persisted.")
        raise SystemExit(130)
    except Exception as exc:
        # Avoid printing exception text that might contain URL/request details.
        print(f"Integration check failed ({type(exc).__name__}); details suppressed.")
        raise SystemExit(1)
