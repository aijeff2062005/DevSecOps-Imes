import base64
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from app.auth.keycloak import KeycloakJWTAuthenticator
from app.core.config import Settings
from app.core.exceptions import ServiceError
from app.main import create_app


def _b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@pytest.fixture
def token_setup():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_numbers = private_key.public_key().public_numbers()
    kid = "unit-test-key"
    jwks = {"keys": [{
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
        "n": _b64url_uint(public_numbers.n), "e": _b64url_uint(public_numbers.e),
    }]}

    def make_token(
        client_id="homichi-client",
        audience="imes-account-deactivation",
        issuer="https://keycloak.example/realms/imes",
        expires=None,
        role_source="realm_access",
        roles=("account:deactivate",),
        signing_key=None,
        resource_client_id="homichi-ms-account-lock-dev",
        omit_claims=(),
    ):
        now = int(time.time())
        claims = {
            "iss": issuer,
            "aud": audience,
            "azp": client_id,
            "iat": now,
            "exp": expires if expires is not None else now + 120,
        }
        if role_source == "realm_access":
            claims["realm_access"] = {"roles": list(roles)}
        elif role_source == "resource_access":
            claims["resource_access"] = {resource_client_id: {"roles": list(roles)}}
        for claim in omit_claims:
            claims.pop(claim, None)
        return jwt.encode(
            claims,
            signing_key or private_key,
            algorithm="RS256",
            headers={"kid": kid},
        )

    return jwks, make_token, other_private_key


def _settings(**overrides):
    values = {
        "app_env": "test",
        "keycloak_issuer": "https://keycloak.example/realms/imes",
        "keycloak_jwks_url": "https://keycloak.example/realms/imes/protocol/openid-connect/certs",
        "keycloak_audience": "imes-account-deactivation",
        "keycloak_allowed_client_id": "homichi-client",
        "keycloak_required_role": "account:deactivate",
        "keycloak_role_source": "realm_access",
    }
    values.update(overrides)
    return Settings(**values)


@pytest.mark.asyncio
async def test_valid_realm_role_and_resource_client_role(token_setup):
    jwks, make_token, _ = token_setup
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=jwks))) as client:
        realm_auth = KeycloakJWTAuthenticator(_settings(), client)
        realm_principal = await realm_auth.authenticate(f"Bearer {make_token()}")
        resource_auth = KeycloakJWTAuthenticator(
            _settings(
                keycloak_role_source="resource_access",
                keycloak_role_resource_client_id="homichi-ms-account-lock-dev",
                keycloak_required_role="lock-account",
            ),
            client,
        )
        resource_principal = await resource_auth.authenticate(
            f"Bearer {make_token(role_source='resource_access', roles=('lock-account',))}"
        )
    assert realm_principal.client_id == "homichi-client"
    assert resource_principal.client_id == "homichi-client"


@pytest.mark.asyncio
async def test_invalid_signature_issuer_audience_expiration_and_client_are_rejected(token_setup):
    jwks, make_token, other_private_key = token_setup
    now = int(time.time())
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=jwks))) as client:
        auth = KeycloakJWTAuthenticator(_settings(), client)
        cases = [
            (make_token(signing_key=other_private_key), 401),
            (make_token(issuer="https://wrong.example/realms/imes"), 401),
            (make_token(audience="other-api"), 401),
            (make_token(expires=now - 60), 401),
            (make_token(client_id="other-client"), 403),
        ]
        for token, expected_status in cases:
            with pytest.raises(ServiceError) as exc:
                await auth.authenticate(f"Bearer {token}")
            assert exc.value.status_code == expected_status


@pytest.mark.asyncio
async def test_required_issuer_audience_and_expiration_claims_cannot_be_omitted(token_setup):
    jwks, make_token, _ = token_setup
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=jwks))) as client:
        auth = KeycloakJWTAuthenticator(_settings(), client)
        for required_claim in ("iss", "aud", "exp"):
            token = make_token(omit_claims=(required_claim,))
            with pytest.raises(ServiceError) as exc:
                await auth.authenticate(f"Bearer {token}")
            assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_required_role_missing_or_wrong_returns_403(token_setup):
    jwks, make_token, _ = token_setup
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=jwks))) as client:
        for token in (
            make_token(roles=()),
            make_token(roles=("account:read",)),
            make_token(role_source="resource_access"),
        ):
            auth = KeycloakJWTAuthenticator(_settings(), client)
            with pytest.raises(ServiceError) as exc:
                await auth.authenticate(f"Bearer {token}")
            assert exc.value.status_code == 403
            assert exc.value.code == "client_role_missing"

        wrong_resource_key = KeycloakJWTAuthenticator(
            _settings(
                keycloak_role_source="resource_access",
                keycloak_role_resource_client_id="different-resource-client",
                keycloak_required_role="lock-account",
            ),
            client,
        )
        actual_claim = make_token(role_source="resource_access", roles=("lock-account",))
        with pytest.raises(ServiceError) as wrong_key_exc:
            await wrong_resource_key.authenticate(f"Bearer {actual_claim}")
        assert wrong_key_exc.value.status_code == 403
        assert wrong_key_exc.value.code == "client_role_missing"


@pytest.mark.asyncio
async def test_missing_or_unidentified_role_configuration_fails_closed(token_setup):
    jwks, make_token, _ = token_setup
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=jwks))) as client:
        missing_role = KeycloakJWTAuthenticator(_settings(keycloak_required_role=""), client)
        with pytest.raises(ServiceError) as exc:
            await missing_role.authenticate(f"Bearer {make_token()}")
        assert exc.value.status_code == 503

        unidentified_source = KeycloakJWTAuthenticator(_settings(keycloak_role_source=""), client)
        with pytest.raises(ServiceError) as source_exc:
            await unidentified_source.authenticate(f"Bearer {make_token()}")
        assert source_exc.value.status_code == 503

        missing_resource_key = KeycloakJWTAuthenticator(
            _settings(keycloak_role_source="resource_access", keycloak_role_resource_client_id=""), client,
        )
        with pytest.raises(ServiceError) as resource_exc:
            await missing_resource_key.authenticate(f"Bearer {make_token(role_source='resource_access')}")
        assert resource_exc.value.status_code == 503


@pytest.mark.asyncio
async def test_missing_bearer_is_rejected_without_keycloak_call():
    auth = KeycloakJWTAuthenticator(_settings())
    with pytest.raises(ServiceError) as exc:
        await auth.authenticate(None)
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_authentication_and_role_failures_never_call_graph(token_setup, tmp_path):
    jwks, make_token, other_private_key = token_setup

    class NeverCallGraph:
        def __init__(self):
            self.lookup_calls = 0
            self.disable_calls = 0

        async def find_users_by_identifier(self, identifier):
            self.lookup_calls += 1
            return []

        async def disable_user(self, user_id):
            self.disable_calls += 1

    graph = NeverCallGraph()
    keycloak_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json=jwks))
    )
    auth = KeycloakJWTAuthenticator(_settings(), keycloak_client)
    app = create_app(_settings(audit_log_path=str(tmp_path / "audit.jsonl")), auth, graph)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as api_client:
        tokens = [
            None,
            make_token(signing_key=other_private_key),
            make_token(issuer="https://wrong.example/realms/imes"),
            make_token(audience="other-api"),
            make_token(expires=int(time.time()) - 60),
            make_token(client_id="other-client"),
            make_token(roles=()),
        ]
        expected_statuses = [401, 401, 401, 401, 401, 403, 403]
        for token, expected_status in zip(tokens, expected_statuses):
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            response = await api_client.post(
                "/api/v1/users/deactivate",
                headers=headers,
                json={"upn": "person@imespro.ai"},
            )
            assert response.status_code == expected_status
    await keycloak_client.aclose()
    assert graph.lookup_calls == 0
    assert graph.disable_calls == 0


@pytest.mark.asyncio
async def test_missing_required_role_configuration_never_calls_graph(token_setup, tmp_path):
    jwks, make_token, _ = token_setup

    class NeverCallGraph:
        def __init__(self):
            self.lookup_calls = 0

        async def find_users_by_identifier(self, identifier):
            self.lookup_calls += 1
            return []

        async def disable_user(self, user_id):
            raise AssertionError("Graph must not be called without role configuration")

    graph = NeverCallGraph()
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json=jwks))
    ) as keycloak_client:
        auth = KeycloakJWTAuthenticator(_settings(keycloak_required_role=""), keycloak_client)
        app = create_app(_settings(audit_log_path=str(tmp_path / "audit.jsonl")), auth, graph)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as api_client:
            response = await api_client.post(
                "/api/v1/users/deactivate",
                headers={"Authorization": f"Bearer {make_token()}"},
                json={"upn": "person@imespro.ai"},
            )
    assert response.status_code == 503
    assert graph.lookup_calls == 0


def test_production_startup_requires_role_and_actual_claim_location():
    settings = _settings(
        app_env="production",
        microsoft_tenant_id="tenant",
        microsoft_client_id="application",
        microsoft_client_secret="test-secret",
        keycloak_required_role="",
    )
    with pytest.raises(ValueError, match="KEYCLOAK_REQUIRED_ROLE"):
        create_app(settings)

    settings = _settings(
        app_env="production",
        microsoft_tenant_id="tenant",
        microsoft_client_id="application",
        microsoft_client_secret="test-secret",
        keycloak_role_source="",
    )
    with pytest.raises(ValueError, match="KEYCLOAK_ROLE_SOURCE"):
        create_app(settings)
