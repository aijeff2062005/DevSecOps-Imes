import json

import httpx
import pytest

from app.auth.keycloak import PartnerPrincipal
from app.core.config import Settings
from app.core.exceptions import ServiceError
from app.integrations.microsoft_graph import GraphUser
from app.main import create_app
from app.testing.mocks import LocalMockAuthenticator, LocalMockGraphClient


class FakeAuthenticator:
    async def authenticate(self, authorization):
        if authorization != "Bearer test-access-token":
            raise ServiceError(401, "invalid_access_token", "The access token is invalid or expired.")
        return PartnerPrincipal("homichi-client")


class FakeGraph:
    def __init__(self, users):
        self.users = users
        self.disable_calls = []

    async def find_users_by_identifier(self, identifier):
        return [user for user in self.users if identifier in {user.user_principal_name.casefold(), (user.mail or "").casefold()}]

    async def disable_user(self, user_id):
        self.disable_calls.append(user_id)
        self.users = [
            GraphUser(user.id, user.user_principal_name, user.mail, False) if user.id == user_id else user
            for user in self.users
        ]


async def _post(client, upn="person@imespro.ai", token="test-access-token"):
    return await client.post(
        "/api/v1/users/deactivate",
        headers={"Authorization": f"Bearer {token}"} if token else {},
        json={"upn": upn},
    )


@pytest.mark.asyncio
async def test_api_success_retry_and_audit_does_not_log_token(tmp_path):
    graph = FakeGraph([GraphUser("u1", "person@imespro.ai", "person@imespro.ai", True)])
    app = create_app(
        Settings(app_env="test", audit_log_path=str(tmp_path / "audit.jsonl")),
        FakeAuthenticator(), graph,
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        first = await _post(client)
        second = await _post(client)

    assert first.status_code == 200
    assert first.json()["already_disabled"] is False
    assert first.headers["x-request-id"] == first.json()["request_id"]
    assert second.status_code == 200
    assert second.json()["already_disabled"] is True
    assert graph.disable_calls == ["u1"]

    audit_text = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert "person@imespro.ai" in audit_text
    assert "test-access-token" not in audit_text
    assert len(audit_text.splitlines()) == 2
    audit_events = [json.loads(line) for line in audit_text.splitlines()]
    assert [event["outcome"] for event in audit_events] == ["DISABLED", "ALREADY_DISABLED"]
    assert audit_events[0]["authentication_status"] == "authenticated"
    assert audit_events[0]["lookup_status"] == "matched"
    assert audit_events[0]["authorization_status"] == "allowed"
    assert audit_events[0]["disable_status"] == "disabled"
    assert audit_events[1]["disable_status"] == "already_disabled"
    assert audit_events[0]["target_user_id"] == "u1"


@pytest.mark.asyncio
async def test_api_rejects_missing_invalid_out_of_scope_and_not_found(tmp_path):
    graph = FakeGraph([])
    app = create_app(
        Settings(app_env="test", audit_log_path=str(tmp_path / "audit.jsonl")),
        FakeAuthenticator(), graph,
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        assert (await _post(client, token=None)).status_code == 401
        assert (await _post(client, token="bad-token")).status_code == 401
        assert (await _post(client, upn="person@notimespro.ai")).status_code == 403
        assert (await _post(client, upn="missing@imespro.ai")).status_code == 404
        invalid = await client.post(
            "/api/v1/users/deactivate",
            headers={"Authorization": "Bearer test-access-token"},
            json={"upn": "x@imespro.ai", "extra": 1},
        )
        assert invalid.status_code == 422
    assert graph.disable_calls == []


@pytest.mark.asyncio
async def test_api_rejects_ambiguous_user_and_graph_failure(tmp_path):
    duplicate_users = [
        GraphUser("u1", "same@imespro.ai", "same@imespro.ai", True),
        GraphUser("u2", "same@imespro.ai", "same@imespro.ai", True),
    ]
    app = create_app(
        Settings(app_env="test", audit_log_path=str(tmp_path / "duplicate.jsonl")),
        FakeAuthenticator(), FakeGraph(duplicate_users),
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        assert (await _post(client, upn="same@imespro.ai")).status_code == 409

    class FailingGraph(FakeGraph):
        async def disable_user(self, user_id):
            raise ServiceError(502, "graph_unavailable", "Microsoft Graph is temporarily unavailable.")

    app = create_app(
        Settings(app_env="test", audit_log_path=str(tmp_path / "failure.jsonl")),
        FakeAuthenticator(), FailingGraph([GraphUser("u1", "person@imespro.ai", None, True)]),
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await _post(client)
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "graph_unavailable"


def test_local_mocks_are_refused_in_production(tmp_path):
    settings = Settings(app_env="production", use_mocks=True, audit_log_path=str(tmp_path / "audit.jsonl"))
    with pytest.raises(ValueError, match="Mock integrations"):
        create_app(settings)


def test_production_without_real_integrations_fails_startup():
    with pytest.raises(ValueError, match="Missing production configuration"):
        create_app(Settings(app_env="production"))
    with pytest.raises(ValueError, match="Missing production configuration"):
        create_app(Settings(app_env="prod"))


@pytest.mark.asyncio
async def test_configured_local_mock_mode_supports_safe_retry(tmp_path):
    settings = Settings(
        app_env="local", use_mocks=True, mock_bearer_token="local-token",
        audit_log_path=str(tmp_path / "mock-audit.jsonl"),
    )
    graph = LocalMockGraphClient()
    app = create_app(settings, LocalMockAuthenticator("local-token"), graph)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.get("/health/live")).status_code == 200
        assert (await client.get("/health/ready")).status_code == 200
        headers = {"Authorization": "Bearer local-token"}
        first = await client.post("/api/v1/users/deactivate", headers=headers, json={"upn": "homichi.demo@imespro.ai"})
        second = await client.post("/api/v1/users/deactivate", headers=headers, json={"upn": "homichi.demo@imespro.ai"})
    assert first.status_code == second.status_code == 200
    assert first.json()["already_disabled"] is False
    assert second.json()["already_disabled"] is True
    assert graph.disable_calls == ["mock-user-1"]
