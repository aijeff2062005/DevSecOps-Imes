import hmac

from app.auth.keycloak import PartnerPrincipal
from app.core.exceptions import ServiceError
from app.integrations.microsoft_graph import GraphUser


class LocalMockAuthenticator:
    def __init__(self, expected_token: str):
        self.expected_token = expected_token

    async def authenticate(self, authorization: str | None) -> PartnerPrincipal:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise ServiceError(401, "missing_bearer_token", "A bearer access token is required.")
        token = authorization[7:].strip()
        if not hmac.compare_digest(token, self.expected_token):
            raise ServiceError(401, "invalid_access_token", "The access token is invalid or expired.")
        return PartnerPrincipal(client_id="homichi-local-mock")


class LocalMockGraphClient:
    def __init__(self):
        demo = GraphUser(
            id="mock-user-1",
            user_principal_name="homichi.demo@imespro.ai",
            mail="homichi.demo@imespro.ai",
            account_enabled=True,
        )
        self.users = {demo.id: demo}
        self.disable_calls: list[str] = []

    async def find_users_by_identifier(self, identifier: str) -> list[GraphUser]:
        normalized = identifier.casefold()
        return [
            user for user in self.users.values()
            if normalized in {user.user_principal_name.casefold(), (user.mail or "").casefold()}
        ]

    async def disable_user(self, user_id: str) -> None:
        user = self.users[user_id]
        self.users[user_id] = GraphUser(user.id, user.user_principal_name, user.mail, False)
        self.disable_calls.append(user_id)
