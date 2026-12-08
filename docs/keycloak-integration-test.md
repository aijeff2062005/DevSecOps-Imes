# Keycloak integration test

`scripts/keycloak_integration_check.py` obtains a real Client Credentials token, validates it with the same `KeycloakJWTAuthenticator` used by the API, then checks denial cases. It never calls Microsoft Graph, writes the token to disk, or prints the token/client secret.

## Environment variables

For local integration testing, put these values in the repository-root `.env` (or set them in the process environment). The checker reads only the listed Keycloak test settings from `.env`; process environment values take precedence. It does not load the Microsoft variables from `.env` into the checker process.

| Variable | Source / meaning |
|---|---|
| `KEYCLOAK_ISSUER` | Exact realm issuer URL, also the base for OIDC discovery |
| `KEYCLOAK_JWKS_URL` | `jwks_uri` from `<issuer>/.well-known/openid-configuration` |
| `KEYCLOAK_AUDIENCE` | The API audience expected in the token; confirm the service audience mapper and actual `aud` claim with the administrator |
| `KEYCLOAK_ALLOWED_CLIENT_ID` | Client identity the API accepts; must match the actual `azp` or `client_id` claim |
| `KEYCLOAK_REQUIRED_ROLE` | `lock-account` |
| `KEYCLOAK_ROLE_SOURCE` | `resource_access` |
| `KEYCLOAK_ROLE_RESOURCE_CLIENT_ID` | `homichi-ms-account-lock-dev` |
| `KEYCLOAK_TOKEN_CLIENT_ID` | Client ID used only by this test to request a token; defaults to `KEYCLOAK_ALLOWED_CLIENT_ID` |
| `KEYCLOAK_TOKEN_CLIENT_SECRET` | Test-only secret used only for the token request. It is not copied into process environment or backend `Settings`. If omitted, the script prompts without echoing input. |

The role settings above match the claim path confirmed by the Keycloak administrator:
`resource_access["homichi-ms-account-lock-dev"].roles` contains `lock-account`.

The audience and client identity are not inferred from the client secret. Use the issuer's discovery document and a real issued token to confirm them. The script compares the configured issuer/JWKS with discovery, then prints only verified issuer, audience, client identity, expiry, and required-role presence.

## Run

```powershell
python scripts/keycloak_integration_check.py
```

The script requests `grant_type=client_credentials` from the discovered token endpoint. It then checks:

- Real token signature via the configured realm JWKS, issuer, audience, expiration, client identity and required role.
- Tampered signature is rejected with `401`.
- Wrong expected issuer/audience are rejected with `401`.
- Wrong allowed client or ungranted role are rejected with `403`.
- Expired-token rejection is covered by `tests/test_keycloak.py`; an issued token is never modified or persisted.

The client secret may be placed in the ignored local `.env` for this test, or entered at the hidden prompt. The checker passes it only to the Keycloak token request, does not print or log it, does not copy it into backend `Settings` or the environment, and does not persist it. `.env` and `.env.*` are excluded by `.gitignore` and `.dockerignore`; the production Dockerfile copies only `app/` and runtime requirements, not `.env` or `scripts/`. Never populate `.env.example` with credentials. The test does not call the API's Microsoft Graph client.
