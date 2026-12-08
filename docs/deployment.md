# Deployment notes

The service is designed for one production deployment. No database is required. Use local mock mode for development and tests; it is rejected in `APP_ENV=production`.

## Production configuration

- Set `APP_ENV=production`.
- Supply all Keycloak and Microsoft variables in the IMES Cloud secret manager.
- Keep `USE_MOCK_INTEGRATIONS=false`.
- Mount `AUDIT_LOG_PATH` on a persistent, access-controlled volume. Configure retention/collection according to IMES policy; the application rotates local files but does not upload them.
- Use HTTPS at the approved ingress/reverse proxy and restrict network egress to Keycloak, Microsoft identity, and Microsoft Graph endpoints.
- Configure health probes: `/health/live` for process liveness and `/health/ready` for configuration readiness.
- Grant no directory role to the service principal unless the tenant owner approves the exact requirement.

The app fails at startup in production if required settings are missing or mocks are enabled. When Keycloak or Graph cannot validate/complete a request, the API fails closed and does not report success.
