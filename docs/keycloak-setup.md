# Keycloak Client Credentials guide

The Homichi system obtains a short-lived bearer access token from Keycloak IMES. The service validates the token's signature, issuer, audience, expiry, client identity and a mandatory role. The service does not need Homichi's client secret; Homichi keeps that credential and sends only the access token to this API.

## Keycloak administrator setup

1. In the approved IMES realm, create a dedicated confidential OIDC client for Homichi.
2. Enable **Client authentication** and **Service accounts roles**; disable browser/redirect flows not needed for this service.
3. Configure a minimal client role or scope for this service. Do not enable broad full-scope access for production.
4. Ensure the issued access token contains the service audience configured as `KEYCLOAK_AUDIENCE` and the caller identity in `azp` or `client_id` matching `KEYCLOAK_ALLOWED_CLIENT_ID`.
   The service currently accepts RS256-signed access tokens; confirm the realm uses RS256 before integration.
5. Inspect a real access token's decoded payload using an approved secure tool. Do not send the token itself. Record whether the required role appears under `realm_access.roles` or `resource_access.<client-id>.roles`, and record the exact role name. Set `KEYCLOAK_ROLE_SOURCE` to that exact source, `KEYCLOAK_REQUIRED_ROLE` to the exact role, and, for `resource_access`, set `KEYCLOAK_ROLE_RESOURCE_CLIENT_ID` to the exact claim key. The service does not fall back between claim locations.
6. Deliver the client ID and secret to Homichi through the approved secure channel. Do not put Homichi's secret in this service's environment.
7. Give the service the realm issuer URL and JWKS URL. These are available in the realm's OpenID Connect discovery document at `<issuer>/.well-known/openid-configuration` as `issuer` and `jwks_uri`.

Keycloak's token endpoint is:

```text
<issuer>/protocol/openid-connect/token
```

Homichi obtains an access token with:

```bash
curl --request POST \
  --user "$KEYCLOAK_CLIENT_ID:$KEYCLOAK_CLIENT_SECRET" \
  --header "Content-Type: application/x-www-form-urlencoded" \
  --data "grant_type=client_credentials" \
  "${KEYCLOAK_ISSUER}/protocol/openid-connect/token"
```

Then Homichi calls the service with `Authorization: Bearer <access_token>`. Keycloak's service-account flow uses the client credentials and `grant_type=client_credentials`; see the [Keycloak Server Administration Guide](https://www.keycloak.org/docs/latest/server_admin/#_service-accounts) and [OIDC endpoints](https://www.keycloak.org/securing-apps/oidc-layers).

## Values needed by the service

```text
KEYCLOAK_ISSUER=<realm issuer URL>
KEYCLOAK_JWKS_URL=<jwks_uri from OIDC discovery>
KEYCLOAK_AUDIENCE=<service audience included in tokens>
KEYCLOAK_ALLOWED_CLIENT_ID=<dedicated Homichi client ID>
KEYCLOAK_REQUIRED_ROLE=lock-account
KEYCLOAK_ROLE_SOURCE=resource_access
KEYCLOAK_ROLE_RESOURCE_CLIENT_ID=homichi-ms-account-lock-dev
```

The currently confirmed role location is `resource_access["homichi-ms-account-lock-dev"].roles`, and the required role is `lock-account`. Production startup fails if the role name or claim source is missing. A signed token without the configured role receives `403`. Before integration, verify a real token's issuer, audience, `azp`/`client_id`, role claim and signing key ID with the Keycloak administrator. Never paste a live token or secret into a ticket or log.
