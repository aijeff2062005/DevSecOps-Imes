import pytest

from app.core.exceptions import ServiceError
from app.integrations.microsoft_graph import GraphUser
from app.services.deactivation import deactivate_account


class FakeGraph:
    def __init__(self, users):
        self.users = users
        self.disable_calls = []

    async def find_users_by_identifier(self, identifier):
        return self.users

    async def disable_user(self, user_id):
        self.disable_calls.append(user_id)


@pytest.mark.asyncio
async def test_active_user_is_disabled_once():
    graph = FakeGraph([GraphUser("u1", "person@imespro.ai", "person@imespro.ai", True)])
    result = await deactivate_account("person@imespro.ai", "imespro.ai", graph)
    assert result.account_enabled is False
    assert result.already_disabled is False
    assert graph.disable_calls == ["u1"]


@pytest.mark.asyncio
async def test_disabled_user_succeeds_without_update():
    graph = FakeGraph([GraphUser("u1", "person@imespro.ai", None, False)])
    result = await deactivate_account("person@imespro.ai", "imespro.ai", graph)
    assert result.already_disabled is True
    assert graph.disable_calls == []


@pytest.mark.asyncio
async def test_missing_or_ambiguous_user_is_rejected():
    with pytest.raises(ServiceError) as missing:
        await deactivate_account("person@imespro.ai", "imespro.ai", FakeGraph([]))
    assert missing.value.status_code == 404

    users = [
        GraphUser("u1", "person@imespro.ai", "person@imespro.ai", True),
        GraphUser("u2", "person@imespro.ai", "person@imespro.ai", True),
    ]
    with pytest.raises(ServiceError) as ambiguous:
        await deactivate_account("person@imespro.ai", "imespro.ai", FakeGraph(users))
    assert ambiguous.value.status_code == 409


@pytest.mark.asyncio
async def test_domain_check_is_exact_and_happens_before_graph_lookup():
    graph = FakeGraph([])
    with pytest.raises(ServiceError) as exc:
        await deactivate_account("person@notimespro.ai", "imespro.ai", graph)
    assert exc.value.status_code == 403
    assert graph.users == []
