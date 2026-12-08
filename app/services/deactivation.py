from dataclasses import dataclass
from typing import Any

from app.auth.partner_authorization import authorize_partner_target, validate_target_identifier
from app.core.exceptions import ServiceError
from app.integrations.microsoft_graph import AccountDirectory


@dataclass(frozen=True)
class DeactivationResult:
    upn: str
    account_enabled: bool
    already_disabled: bool


async def deactivate_account(
    identifier: str,
    domain: str,
    graph: AccountDirectory,
    audit_context: dict[str, Any] | None = None,
) -> DeactivationResult:
    context = audit_context if audit_context is not None else {}
    context["target_identifier"] = identifier[:256]
    try:
        normalized = validate_target_identifier(identifier, domain)
    except ServiceError as exc:
        context["authorization_status"] = "rejected"
        context["outcome"] = exc.code.upper()
        raise

    context["lookup_status"] = "in_progress"
    try:
        users = await graph.find_users_by_identifier(normalized)
    except ServiceError as exc:
        context["lookup_status"] = "failed"
        context["outcome"] = exc.code.upper()
        raise
    if not users:
        context["lookup_status"] = "not_found"
        context["outcome"] = "USER_NOT_FOUND"
        raise ServiceError(404, "user_not_found", "No matching account was found.")
    if len(users) != 1:
        context["lookup_status"] = "ambiguous"
        context["outcome"] = "AMBIGUOUS_USER"
        raise ServiceError(409, "ambiguous_user", "The identifier matched multiple accounts.")

    user = users[0]
    context["lookup_status"] = "matched"
    context["target_upn"] = user.user_principal_name
    context["target_user_id"] = user.id
    context["account_enabled_before"] = user.account_enabled
    try:
        authorize_partner_target(user.user_principal_name, domain)
    except ServiceError as exc:
        context["authorization_status"] = "rejected"
        context["outcome"] = exc.code.upper()
        raise
    context["authorization_status"] = "allowed"

    matching_identifiers = {user.user_principal_name.casefold()}
    if user.mail:
        matching_identifiers.add(user.mail.casefold())
    if normalized not in matching_identifiers:
        context["lookup_status"] = "not_found"
        context["outcome"] = "USER_NOT_FOUND"
        raise ServiceError(404, "user_not_found", "No matching account was found.")

    if not user.account_enabled:
        context["disable_status"] = "already_disabled"
        context["account_enabled_after"] = False
        context["outcome"] = "ALREADY_DISABLED"
        return DeactivationResult(user.user_principal_name, False, True)

    context["disable_status"] = "in_progress"
    try:
        await graph.disable_user(user.id)
    except ServiceError as exc:
        context["disable_status"] = "failed"
        context["outcome"] = exc.code.upper()
        raise
    context["disable_status"] = "disabled"
    context["account_enabled_after"] = False
    context["outcome"] = "DISABLED"
    return DeactivationResult(user.user_principal_name, False, False)
