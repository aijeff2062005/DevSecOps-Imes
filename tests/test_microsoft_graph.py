import httpx
import pytest

from app.core.config import Settings
from app.core.exceptions import ServiceError
from app.integrations.microsoft_graph import MicrosoftGraphClient


@pytest.mark.asyncio
async def test_graph_client_uses_app_token_and_only_disables_account_enabled():
    calls = []

    async def handler(request):
        calls.append(request)
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "mock-graph-token", "expires_in": 3600})
        if request.method == "GET":
            return httpx.Response(200, json={"value": [{
                "id": "user-1", "userPrincipalName": "person@imespro.ai",
                "mail": "person@imespro.ai", "accountEnabled": True,
            }]})
        return httpx.Response(204)

    settings = Settings(
        app_env="test", microsoft_tenant_id="tenant-id",
        microsoft_client_id="app-id", microsoft_client_secret="app-secret",
        graph_base_url="https://graph.test/v1.0",
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        graph = MicrosoftGraphClient(settings, client)
        users = await graph.find_users_by_identifier("person@imespro.ai")
        await graph.disable_user(users[0].id)

    assert len(users) == 1
    assert users[0].account_enabled is True
    patch = next(call for call in calls if call.method == "PATCH")
    assert patch.headers["authorization"] == "Bearer mock-graph-token"
    assert patch.content == b'{"accountEnabled":false}'
    assert "/revokeSignInSessions" not in str(patch.url)


@pytest.mark.asyncio
async def test_missing_graph_configuration_fails_closed():
    graph = MicrosoftGraphClient(Settings(app_env="test"))
    with pytest.raises(ServiceError) as exc:
        await graph.find_users_by_identifier("person@imespro.ai")
    assert exc.value.status_code == 503


@pytest.mark.asyncio
async def test_graph_redirect_is_rejected_without_forwarding_access_token():
    requests = []

    async def handler(request):
        requests.append(request)
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "mock-graph-token", "expires_in": 3600})
        return httpx.Response(
            302,
            headers={"Location": "https://attacker.example/collect"},
        )

    settings = Settings(
        app_env="test",
        microsoft_tenant_id="tenant-id",
        microsoft_client_id="app-id",
        microsoft_client_secret="app-secret",
        graph_base_url="https://graph.test/v1.0",
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        follow_redirects=True,
    ) as client:
        graph = MicrosoftGraphClient(settings, client)
        with pytest.raises(ServiceError) as exc:
            await graph.find_users_by_identifier("person@imespro.ai")

    assert exc.value.status_code == 502
    assert exc.value.code == "graph_redirect_rejected"
    assert len(requests) == 2
    assert requests[1].headers["authorization"] == "Bearer mock-graph-token"
    assert all(request.url.host != "attacker.example" for request in requests)
