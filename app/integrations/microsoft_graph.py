import asyncio
from dataclasses import dataclass
import time
from typing import Protocol
from urllib.parse import quote

import httpx

from app.core.config import Settings
from app.core.exceptions import ServiceError


@dataclass(frozen=True)
class GraphUser:
    id: str
    user_principal_name: str
    mail: str | None
    account_enabled: bool


class AccountDirectory(Protocol):
    async def find_users_by_identifier(self, identifier: str) -> list[GraphUser]: ...
    async def disable_user(self, user_id: str) -> None: ...


class MicrosoftGraphClient:
    """Microsoft Graph app-only client. No mock or user credential fallback."""

    def __init__(self, settings: Settings, http_client: httpx.AsyncClient | None = None):
        self.settings = settings
        self.http_client = http_client
        self._access_token: str | None = None
        self._token_expires_at = 0.0
        self._token_lock = asyncio.Lock()

    async def find_users_by_identifier(self, identifier: str) -> list[GraphUser]:
        safe_value = identifier.replace("'", "''")
        fields = "id,userPrincipalName,mail,accountEnabled"
        by_upn = await self._get_users(f"userPrincipalName eq '{safe_value}'", fields)
        by_mail = await self._get_users(f"mail eq '{safe_value}'", fields)
        return list({user.id: user for user in [*by_upn, *by_mail]}.values())

    async def disable_user(self, user_id: str) -> None:
        encoded_id = quote(user_id, safe="")
        await self._request("PATCH", f"{self.settings.graph_base_url}/users/{encoded_id}", json={"accountEnabled": False})

    async def _get_users(self, filter_expression: str, fields: str) -> list[GraphUser]:
        payload = await self._request(
            "GET",
            f"{self.settings.graph_base_url}/users",
            params={"$filter": filter_expression, "$select": fields, "$top": "2"},
        )
        values = payload.get("value", []) if isinstance(payload, dict) else []
        users = []
        for item in values:
            if not isinstance(item, dict) or not item.get("id") or not item.get("userPrincipalName"):
                continue
            users.append(GraphUser(
                id=str(item["id"]),
                user_principal_name=str(item["userPrincipalName"]),
                mail=str(item["mail"]) if item.get("mail") else None,
                account_enabled=bool(item.get("accountEnabled", True)),
            ))
        return users

    async def _request(self, method: str, url: str, **kwargs):
        token = await self._get_access_token()
        headers = kwargs.pop("headers", {})
        headers.update({"Authorization": f"Bearer {token}", "Accept": "application/json"})
        try:
            if self.http_client:
                response = await self.http_client.request(
                    method, url, headers=headers, timeout=15, follow_redirects=False, **kwargs
                )
            else:
                async with httpx.AsyncClient(timeout=15) as client:
                    response = await client.request(
                        method, url, headers=headers, follow_redirects=False, **kwargs
                    )
        except httpx.HTTPError as exc:
            raise ServiceError(502, "graph_unavailable", "Microsoft Graph is temporarily unavailable.") from exc
        if 300 <= response.status_code < 400:
            raise ServiceError(502, "graph_redirect_rejected", "Microsoft Graph returned an unexpected redirect.")
        if response.status_code == 429 or response.status_code >= 500:
            raise ServiceError(502, "graph_unavailable", "Microsoft Graph is temporarily unavailable.")
        if response.status_code >= 400:
            code = "graph_permission_denied" if response.status_code == 403 else "graph_request_failed"
            raise ServiceError(502, code, "Microsoft Graph rejected the account operation.")
        if response.status_code == 204 or not response.content:
            return None
        try:
            return response.json()
        except ValueError as exc:
            raise ServiceError(502, "invalid_graph_response", "Microsoft Graph returned an invalid response.") from exc

    async def _get_access_token(self) -> str:
        if self._access_token and time.monotonic() < self._token_expires_at:
            return self._access_token
        async with self._token_lock:
            if self._access_token and time.monotonic() < self._token_expires_at:
                return self._access_token
            settings = self.settings
            if not all((settings.microsoft_tenant_id, settings.microsoft_client_id, settings.microsoft_client_secret)):
                raise ServiceError(503, "microsoft_not_configured", "Microsoft integration is not configured.")
            url = f"https://login.microsoftonline.com/{settings.microsoft_tenant_id}/oauth2/v2.0/token"
            data = {
                "client_id": settings.microsoft_client_id,
                "client_secret": settings.microsoft_client_secret,
                "scope": "https://graph.microsoft.com/.default",
                "grant_type": "client_credentials",
            }
            try:
                if self.http_client:
                    response = await self.http_client.post(url, data=data, timeout=10, follow_redirects=False)
                else:
                    async with httpx.AsyncClient(timeout=10) as client:
                        response = await client.post(url, data=data, follow_redirects=False)
                response.raise_for_status()
                payload = response.json()
                if not isinstance(payload, dict) or not isinstance(payload.get("access_token"), str):
                    raise ValueError("access_token missing")
                token = payload["access_token"]
                lifetime = max(int(payload.get("expires_in", 300)), 60)
            except (httpx.HTTPError, ValueError, TypeError) as exc:
                raise ServiceError(503, "microsoft_auth_unavailable", "Microsoft application authentication failed.") from exc
            self._access_token = str(token)
            self._token_expires_at = time.monotonic() + lifetime - min(60, lifetime // 5)
            return self._access_token
