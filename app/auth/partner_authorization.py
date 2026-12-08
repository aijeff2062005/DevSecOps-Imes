from app.core.exceptions import ServiceError


def validate_target_identifier(identifier: str, allowed_domain: str) -> str:
    normalized = identifier.strip().casefold()
    if normalized.count("@") != 1:
        raise ServiceError(422, "invalid_identifier", "Provide a valid email address or UPN.")
    local_part, domain = normalized.rsplit("@", 1)
    if not local_part or not domain or any(character.isspace() for character in normalized):
        raise ServiceError(422, "invalid_identifier", "Provide a valid email address or UPN.")
    if domain != allowed_domain.casefold():
        raise ServiceError(403, "user_out_of_scope", "Only accounts in the approved domain may be deactivated.")
    return normalized


def authorize_partner_target(user_upn: str, allowed_domain: str) -> None:
    if not user_upn or user_upn.count("@") != 1 or user_upn.rsplit("@", 1)[1].casefold() != allowed_domain.casefold():
        raise ServiceError(403, "user_out_of_scope", "Only accounts in the approved domain may be deactivated.")
