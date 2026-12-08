# Microsoft Entra App Registration guide

This guide prepares the application used by the service to call Microsoft Graph. Perform the setup in the IMES tenant with an authorized administrator. Do not send the client secret in chat or commit it to Bitbucket.

## 1. Register a single-tenant application

1. Open [Microsoft Entra admin center](https://entra.microsoft.com/).
2. Go to **Identity → Applications → App registrations → New registration**.
3. Give it a clear name, for example `IMES Account Deactivation Service`.
4. Select **Accounts in this organizational directory only** (single tenant).
5. No redirect URI is needed for this app-only client-credentials flow.
6. Record the **Directory (tenant) ID** and **Application (client) ID**.

## 2. Add Microsoft Graph application permissions

Under **API permissions → Add a permission → Microsoft Graph → Application permissions**, request:

| Permission | Purpose |
|---|---|
| `User.Read.All` | Look up an exact UPN/mail and read `accountEnabled` |
| `User.EnableDisableAccount.All` | Set `accountEnabled` to `false` |

Microsoft documents this pair as the least-privileged combination for updating `accountEnabled`; `User.Read.All` is the least-privileged application permission for listing users. The user update endpoint returns `204 No Content` on success. An administrator must grant tenant admin consent before the app can use these application permissions. See [List users](https://learn.microsoft.com/en-us/graph/api/user-list?view=graph-rest-1.0), [Update user](https://learn.microsoft.com/en-us/graph/api/user-update?view=graph-rest-1.0), and [Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference).

**Scope note:** the service enforces the `imespro.ai` domain before every update. Microsoft Graph application permissions themselves are not configured by this code to be domain-scoped. Protect the app credential as a tenant-wide privileged secret. Do not assign an Entra directory role or add more permissions automatically; if Microsoft rejects an operation on a protected account, stop and get the required role/scope explicitly approved.

## 3. Create a Client Secret

The current service implementation supports Microsoft app-only authentication with a client secret. Certificate-based authentication and managed identity are outside the current implementation scope.

1. Go to **Certificates & secrets → Client secrets → New client secret**.
2. Set an expiry consistent with IMES policy and record the secret value immediately.
3. Put the value directly into the IMES Cloud secret manager. It is shown only once.
4. Arrange ownership and rotation with the Microsoft tenant administrator.

Supply these values to the deployment through its secret/configuration mechanism:

```text
MICROSOFT_TENANT_ID=<Directory (tenant) ID>
MICROSOFT_CLIENT_ID=<Application (client) ID>
MICROSOFT_CLIENT_SECRET=<secret-manager reference/value>
```

## 4. Verify with an approved test account

Use a designated, non-production-risk test account in `imespro.ai`. Check that Graph app-only token acquisition succeeds, exact account lookup returns one user, and the PATCH operation changes only `accountEnabled`. Do not test by disabling an administrator or system account.
