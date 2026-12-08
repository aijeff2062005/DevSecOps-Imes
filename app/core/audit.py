import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from datetime import datetime, timezone
from typing import Any

from app.core.config import Settings


def _safe_identifier(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    if len(value) > 256 or value.count("@") != 1 or any(character.isspace() for character in value):
        return None
    local_part, domain = value.rsplit("@", 1)
    if not local_part or "." not in domain or domain.startswith(".") or domain.endswith("."):
        return None
    return value


class AuditLogger:
    def __init__(self, settings: Settings):
        path = Path(settings.audit_log_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.logger = logging.getLogger(f"imes.audit.{id(self)}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        self.handler = RotatingFileHandler(
            path, maxBytes=settings.audit_max_bytes,
            backupCount=settings.audit_backup_count, encoding="utf-8",
        )
        self.logger.addHandler(self.handler)
        self.handler.stream.flush()

    def record_request(
        self,
        *,
        request_id: str,
        method: str,
        path: str,
        client_identity: str | None,
        status_code: int,
        duration_ms: float,
        context: dict[str, Any],
        error_code: str | None = None,
    ) -> None:
        record = {
            "event": "account_deactivation_request",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "request_id": request_id,
            "action": context.get("action", "DEACTIVATE_USER"),
            "method": method,
            "path": path,
            "client_identity": client_identity,
            "target_identifier": _safe_identifier(context.get("target_identifier")),
            "target_upn": _safe_identifier(context.get("target_upn")),
            "target_user_id": context.get("target_user_id"),
            "authentication_status": context.get("authentication_status", "not_attempted"),
            "lookup_status": context.get("lookup_status", "not_attempted"),
            "authorization_status": context.get("authorization_status", "not_attempted"),
            "disable_status": context.get("disable_status", "not_attempted"),
            "account_enabled_before": context.get("account_enabled_before"),
            "account_enabled_after": context.get("account_enabled_after"),
            "outcome": context.get("outcome"),
            "result": "success" if 200 <= status_code < 300 else "rejected_or_failed",
            "http_status": status_code,
            "error_code": error_code,
            "duration_ms": round(duration_ms, 2),
        }
        self.logger.info(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
        self.handler.flush()

    def close(self) -> None:
        self.handler.flush()
        self.handler.close()
        self.logger.removeHandler(self.handler)
