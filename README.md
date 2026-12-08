# IMES Account Deactivation Service

FastAPI backend that accepts Homichi requests to disable Microsoft accounts whose **user principal name** is in the approved `imespro.ai` domain. It does not revoke sessions, delete users, change licenses, or unlock accounts. It has no database or admin UI.

## API

`POST /api/v1/users/deactivate`

```http
Authorization: Bearer <Keycloak access token>
Content-Type: application/json
```

```json
{"upn":"employee@imespro.ai"}
```

The API checks the exact identifier and user domain, resolves exactly one account, and updates `accountEnabled=false` only when the account is currently enabled. A repeated request returns `200` without another Graph update. Request/response details and error codes are in [`docs/api-contract.md`](docs/api-contract.md).

## Local run with mocks

Requirements: Python 3.10+ (the Docker image uses Python 3.12).

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
Copy-Item .env.example .env
uvicorn app.main:app --reload --env-file .env
```

The local mock token is `local-homichi-token` and the mock user is `homichi.demo@imespro.ai`. This mock only changes in-memory mock state; it never calls Keycloak, Entra ID, or Microsoft Graph.

```powershell
curl.exe -X POST http://127.0.0.1:8000/api/v1/users/deactivate `
  -H "Authorization: Bearer local-homichi-token" `
  -H "Content-Type: application/json" `
  -d '{"upn":"homichi.demo@imespro.ai"}'
```

OpenAPI is at `/docs`; health probes are `/health/live` and `/health/ready`. Local audit records go to `./logs/audit.jsonl`.

## Tests

```powershell
python -m pytest -q
```

Tests use fake Keycloak/Graph behavior or HTTPX mock transports. They do not connect to Microsoft or Keycloak.

## Configuration and production

Copy the required settings from `.env.example` into the IMES Cloud secret/configuration service. Production requires Keycloak issuer/JWKS/audience/allowed client/required role/actual role claim source and Microsoft tenant/app credentials; the app exits at startup if these are missing. The Docker image sets `APP_ENV=production`, runs as a non-root user, and refuses mock mode.

Mount `/service/logs` to a persistent, access-controlled volume. The application writes rotating JSON Lines audit logs; retention and backup remain an IMES operations setting. Never commit `.env` or put secrets/access tokens in logs.

Before a production deployment, obtain the actual Keycloak realm/client/audience/role values, Microsoft tenant/app registration and consent, approved secret delivery, test account, and IMES Cloud runtime details. No real tenant was used in this implementation.

Setup guides:

- [Microsoft App Registration and Graph permissions](docs/microsoft-setup.md)
- [Keycloak Client Credentials](docs/keycloak-setup.md)
- [Keycloak integration test](docs/keycloak-integration-test.md)
- [Deployment notes](docs/deployment.md)
