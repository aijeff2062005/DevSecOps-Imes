# API contract (proposed)

## Deactivate a Microsoft account

`POST /api/v1/users/deactivate`

Headers:

```http
Authorization: Bearer <Keycloak access token>
Content-Type: application/json
```

Body:

```json
{"upn":"employee@imespro.ai"}
```

The service accepts an exact UPN or mail value in the `imespro.ai` domain. The target's Microsoft UPN must also end in exactly `@imespro.ai` (case-insensitive). The service refuses non-matching, ambiguous, or out-of-domain results before changing an account.

Success (`200 OK`):

```json
{
  "success": true,
  "request_id": "8e8582dc-92f6-4d36-80f0-cd230f34970c",
  "upn": "employee@imespro.ai",
  "account_enabled": false,
  "already_disabled": false
}
```

Repeated calls are safe: the service reads `accountEnabled`; if already `false`, it returns success without sending a PATCH. No database or `Idempotency-Key` is required for this state-based idempotency.

## Error responses

Errors use this shape:

```json
{
  "error": {"code": "user_not_found", "message": "No matching account was found."},
  "request_id": "8e8582dc-92f6-4d36-80f0-cd230f34970c"
}
```

| HTTP | Code examples | Meaning |
|---|---|---|
| 401 | `missing_bearer_token`, `invalid_access_token` | Bearer token is absent, invalid, or expired |
| 403 | `client_not_allowed`, `client_role_missing`, `user_out_of_scope` | Caller or target is outside the approved scope |
| 404 | `user_not_found` | No exact user match |
| 409 | `ambiguous_user` | Identifier resolved to more than one Microsoft user |
| 413 | `request_body_too_large` | Body exceeds `MAX_REQUEST_BODY_BYTES` (default 16384 bytes) |
| 422 | `invalid_request`, `invalid_identifier` | Invalid JSON or UPN/email syntax |
| 502 | `graph_unavailable`, `graph_permission_denied` | Microsoft Graph operation failed |
| 503 | `keycloak_not_configured`, `microsoft_not_configured` | Required service integration is unavailable or missing configuration |

Every deactivation request receives an `X-Request-ID` header. The same request ID appears in the audit file.

## Audit log

The service writes one JSON Lines record per request to `AUDIT_LOG_PATH`. Records include timestamp, request ID, HTTP method/path, authenticated client identity when available, submitted identifier, resolved UPN and Microsoft user ID when uniquely resolved, authentication/lookup/domain-authorization/disable statuses, account state before/after, final outcome, HTTP status, error code, and duration in milliseconds.

Expected operation outcomes include `DISABLED`, `ALREADY_DISABLED`, `USER_NOT_FOUND`, `AMBIGUOUS_USER`, `USER_OUT_OF_SCOPE`, Graph error codes, `INVALID_REQUEST`, and `INTERNAL_ERROR`. Credentials, access tokens, and request/response authorization headers are not written. Values that do not look like an email/UPN are omitted from identifier fields. The rotating file requires a persistent volume in production.
