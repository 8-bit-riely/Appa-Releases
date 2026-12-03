from __future__ import annotations
import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any, Mapping


ROUTE_PROFILE_SCHEMA = "jim-aios-network-route-profile-v1"

ROUTE_DECISION_SCHEMA = "jim-aios-network-route-decision-v1"

CONNECTION_RECEIPT_SCHEMA = "jim-aios-network-connection-receipt-v1"

ALLOWED_ROUTE_TYPES = {"direct", "socks5h", "socks5", "legacy_observed"}

REJECTED_FIRST_CLASS_ROUTE_TYPES = {"socks2", "socks4", "socks4a"}

SECRET_FIELD_NAMES = {
    "password",
    "passwd",
    "token",
    "secret",
    "credential",
    "credentials",
    "api_key",
    "apikey",
    "private_key",
    "private_key_pem",
}

DEFAULT_LIMITS = {
    "connect_timeout_ms": 5000,
    "read_timeout_ms": 15000,
    "max_response_bytes": 26214400,
}

DEFAULT_DESTINATION_POLICY = {
    "block_private_ranges": True,
    "block_loopback": True,
    "block_link_local": True,
    "allowlist": [],
    "denylist": [],
}

class SecureCommsRouteValidationError(ValueError):
    """Raised when an AIOS secure comms policy record is invalid."""

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)

def _sha256_json(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()

def _clean_str(value: Any, *, field: str, required: bool = True, max_len: int = 256) -> str:
    text = str(value or "").strip()
    text = re.sub(r"\s+", " ", text)
    if required and not text:
        raise SecureCommsRouteValidationError(f"{field} is required")
    if len(text) > max_len:
        raise SecureCommsRouteValidationError(f"{field} is too long")
    return text

def _clean_identifier(value: Any, *, field: str) -> str:
    text = _clean_str(value, field=field, max_len=160)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}", text):
        raise SecureCommsRouteValidationError(f"{field} contains unsupported characters")
    return text

def _as_bool(value: Any, *, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes", "on"}:
            return True
        if lowered in {"false", "0", "no", "off"}:
            return False
    raise SecureCommsRouteValidationError("boolean value is invalid")

def _as_int(value: Any, *, field: str, minimum: int = 0, maximum: int | None = None) -> int:
    if isinstance(value, bool):
        raise SecureCommsRouteValidationError(f"{field} must be an integer")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise SecureCommsRouteValidationError(f"{field} must be an integer") from exc
    if number < minimum:
        raise SecureCommsRouteValidationError(f"{field} is below minimum")
    if maximum is not None and number > maximum:
        raise SecureCommsRouteValidationError(f"{field} is above maximum")
    return number

def _as_string_list(value: Any, *, field: str, max_items: int = 128) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise SecureCommsRouteValidationError(f"{field} must be a list")
    if len(value) > max_items:
        raise SecureCommsRouteValidationError(f"{field} has too many entries")
    result: list[str] = []
    for index, item in enumerate(value):
        text = _clean_str(item, field=f"{field}[{index}]", max_len=256)
        result.append(text)
    return result

def _as_port_list(value: Any, *, field: str) -> list[int]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise SecureCommsRouteValidationError(f"{field} must be a list")
    if len(value) > 256:
        raise SecureCommsRouteValidationError(f"{field} has too many entries")
    return [_as_int(item, field=f"{field}[{index}]", minimum=1, maximum=65535) for index, item in enumerate(value)]

def _ensure_schema(value: Mapping[str, Any], schema: str) -> None:
    if value.get("schema") != schema:
        raise SecureCommsRouteValidationError(f"schema must be {schema}")

def _reject_inline_secrets(value: Any, *, path: str = "") -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            clean_key = str(key).strip().lower()
            child_path = f"{path}.{clean_key}" if path else clean_key
            if clean_key in SECRET_FIELD_NAMES and not clean_key.endswith("_ref"):
                raise SecureCommsRouteValidationError(f"inline secret field is not allowed: {child_path}")
            _reject_inline_secrets(item, path=child_path)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _reject_inline_secrets(item, path=f"{path}[{index}]")

def _normalize_host(value: Any, *, required: bool = True) -> str:
    host = _clean_str(value, field="host", required=required, max_len=253).strip("[]").lower()
    if host and any(char.isspace() for char in host):
        raise SecureCommsRouteValidationError("host must not contain whitespace")
    return host

def _normalize_limits(value: Any) -> dict[str, int]:
    raw = value if isinstance(value, Mapping) else {}
    limits = dict(DEFAULT_LIMITS)
    for key in DEFAULT_LIMITS:
        if key in raw:
            limits[key] = _as_int(raw[key], field=f"limits.{key}", minimum=1, maximum=1024 * 1024 * 1024)
    return limits

def _normalize_destination_policy(value: Any) -> dict[str, Any]:
    raw = value if isinstance(value, Mapping) else {}
    policy = dict(DEFAULT_DESTINATION_POLICY)
    for key in ("block_private_ranges", "block_loopback", "block_link_local"):
        if key in raw:
            policy[key] = _as_bool(raw[key], default=True)
    policy["allowlist"] = [item.lower() for item in _as_string_list(raw.get("allowlist"), field="destination_policy.allowlist")]
    policy["denylist"] = [item.lower() for item in _as_string_list(raw.get("denylist"), field="destination_policy.denylist")]
    return policy

def _normalize_observability(value: Any) -> dict[str, bool]:
    raw = value if isinstance(value, Mapping) else {}
    return {
        "record_connection_metadata": _as_bool(raw.get("record_connection_metadata"), default=True),
        "record_payload_hash": _as_bool(raw.get("record_payload_hash"), default=True),
        "record_payload_body": _as_bool(raw.get("record_payload_body"), default=False),
    }

def _normalize_consent(value: Any) -> dict[str, Any]:
    raw = value if isinstance(value, Mapping) else {}
    return {
        "required": _as_bool(raw.get("required"), default=False),
        "scope": _clean_str(raw.get("scope"), field="consent.scope", required=False, max_len=160),
        "expires_at": _clean_str(raw.get("expires_at"), field="consent.expires_at", required=False, max_len=64),
    }

def _secret_ref(value: Any, *, field: str, required: bool = False) -> str:
    text = _clean_str(value, field=field, required=required, max_len=260)
    if text and not text.startswith("secret://"):
        raise SecureCommsRouteValidationError(f"{field} must be an AIOS secret reference")
    return text

def _fingerprint(value: Any, *, field: str, required: bool = True) -> str:
    text = _clean_str(value, field=field, required=required, max_len=80).lower()
    if text and not re.fullmatch(r"sha256:[0-9a-f]{64}|sha256:\.\.\.", text):
        raise SecureCommsRouteValidationError(f"{field} must be a sha256 fingerprint")
    return text

def validate_route_profile(profile: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize a route profile without opening a network path."""

    if not isinstance(profile, Mapping):
        raise SecureCommsRouteValidationError("route profile must be an object")
    _ensure_schema(profile, ROUTE_PROFILE_SCHEMA)
    _reject_inline_secrets(profile)

    route_type = _clean_str(profile.get("type"), field="type").lower()
    if route_type in REJECTED_FIRST_CLASS_ROUTE_TYPES:
        raise SecureCommsRouteValidationError(f"{route_type} is not a first-class AIOS route profile")
    if route_type not in ALLOWED_ROUTE_TYPES:
        raise SecureCommsRouteValidationError("route type is unsupported")

    route_id = _clean_identifier(profile.get("route_id"), field="route_id")
    enabled = _as_bool(profile.get("enabled"), default=True)
    host = _normalize_host(profile.get("host"), required=route_type in {"socks5h", "socks5"})
    port = _as_int(profile.get("port"), field="port", minimum=1, maximum=65535) if host else 0
    auth_ref = _secret_ref(profile.get("auth_ref"), field="auth_ref", required=False)
    dns_resolution = _clean_str(profile.get("dns_resolution"), field="dns_resolution", required=False).lower()

    if route_type == "socks5h":
        if dns_resolution != "remote":
            raise SecureCommsRouteValidationError("socks5h requires remote DNS resolution")
    elif route_type == "socks5":
        if dns_resolution not in {"local", "remote"}:
            raise SecureCommsRouteValidationError("socks5 requires explicit local or remote DNS resolution")
    elif route_type == "direct":
        if dns_resolution not in {"", "none", "local"}:
            raise SecureCommsRouteValidationError("direct route DNS mode must be none or local")
        dns_resolution = "local"
    elif route_type == "legacy_observed":
        if dns_resolution not in {"", "none", "local", "remote"}:
            raise SecureCommsRouteValidationError("legacy observation DNS mode is invalid")
        enabled = False
        dns_resolution = dns_resolution or "none"

    allowed_apps = [item.lower() for item in _as_string_list(profile.get("allowed_apps"), field="allowed_apps")]
    allowed_schemes = [item.lower() for item in _as_string_list(profile.get("allowed_schemes"), field="allowed_schemes")]
    allowed_ports = _as_port_list(profile.get("allowed_ports"), field="allowed_ports")
    destination_policy = _normalize_destination_policy(profile.get("destination_policy"))

    return {
        "schema": ROUTE_PROFILE_SCHEMA,
        "route_id": route_id,
        "label": _clean_str(profile.get("label"), field="label", required=False, max_len=120) or route_id,
        "type": route_type,
        "enabled": enabled,
        "host": host,
        "port": port,
        "auth_ref": auth_ref,
        "dns_resolution": dns_resolution,
        "allowed_apps": allowed_apps,
        "allowed_schemes": allowed_schemes,
        "allowed_ports": allowed_ports,
        "destination_policy": destination_policy,
        "limits": _normalize_limits(profile.get("limits")),
        "consent": _normalize_consent(profile.get("consent")),
        "observability": _normalize_observability(profile.get("observability")),
        "allow_direct_fallback": _as_bool(profile.get("allow_direct_fallback"), default=False),
        "policy_hash": _sha256_json(
            {
                "route_id": route_id,
                "type": route_type,
                "host": host,
                "port": port,
                "dns_resolution": dns_resolution,
                "allowed_apps": allowed_apps,
                "allowed_schemes": allowed_schemes,
                "allowed_ports": allowed_ports,
                "destination_policy": destination_policy,
                "limits": _normalize_limits(profile.get("limits")),
            }
        ),
    }

def classify_destination(host: str) -> dict[str, Any]:
    clean_host = _normalize_host(host)
    try:
        ip = ipaddress.ip_address(clean_host)
    except ValueError:
        return {
            "host": clean_host,
            "kind": "domain",
            "is_ip": False,
            "is_private": False,
            "is_loopback": False,
            "is_link_local": False,
            "is_reserved": False,
            "is_multicast": False,
            "is_unspecified": False,
        }
    return {
        "host": clean_host,
        "kind": "ipv6" if ip.version == 6 else "ipv4",
        "is_ip": True,
        "is_private": bool(ip.is_private),
        "is_loopback": bool(ip.is_loopback),
        "is_link_local": bool(ip.is_link_local),
        "is_reserved": bool(ip.is_reserved),
        "is_multicast": bool(ip.is_multicast),
        "is_unspecified": bool(ip.is_unspecified),
    }

def decide_route(
    profile: Mapping[str, Any],
    *,
    app: str,
    operation: str,
    scheme: str,
    host: str,
    port: int,
) -> dict[str, Any]:
    """Return an AIOS route decision. This never performs the connection."""

    normalized = validate_route_profile(profile)
    clean_app = _clean_identifier(app, field="app").lower()
    clean_operation = _clean_identifier(operation, field="operation").lower()
    clean_scheme = _clean_identifier(scheme, field="scheme").lower()
    clean_host = _normalize_host(host)
    clean_port = _as_int(port, field="port", minimum=1, maximum=65535)
    destination = classify_destination(clean_host)
    reasons: list[str] = []
    blocked_reasons: list[str] = []

    if not normalized["enabled"]:
        blocked_reasons.append("route_disabled")
    if normalized["type"] == "legacy_observed":
        blocked_reasons.append("legacy_route_is_observation_only")
    if normalized["allowed_apps"] and clean_app not in normalized["allowed_apps"]:
        blocked_reasons.append("app_not_allowed")
    else:
        reasons.append("app_allowed")
    if normalized["allowed_schemes"] and clean_scheme not in normalized["allowed_schemes"]:
        blocked_reasons.append("scheme_not_allowed")
    else:
        reasons.append("scheme_allowed")
    if normalized["allowed_ports"] and clean_port not in normalized["allowed_ports"]:
        blocked_reasons.append("port_not_allowed")
    else:
        reasons.append("port_allowed")

    policy = normalized["destination_policy"]
    if policy["denylist"] and clean_host in policy["denylist"]:
        blocked_reasons.append("destination_denied")
    if policy["allowlist"] and clean_host not in policy["allowlist"]:
        blocked_reasons.append("destination_not_allowlisted")
    if policy["block_loopback"] and destination["is_loopback"]:
        blocked_reasons.append("loopback_blocked")
    if policy["block_private_ranges"] and destination["is_private"]:
        blocked_reasons.append("private_range_blocked")
    if policy["block_link_local"] and destination["is_link_local"]:
        blocked_reasons.append("link_local_blocked")
    if destination["is_reserved"] or destination["is_multicast"] or destination["is_unspecified"]:
        blocked_reasons.append("non_public_destination_blocked")

    request_core = {
        "app": clean_app,
        "operation": clean_operation,
        "scheme": clean_scheme,
        "host": clean_host,
        "port": clean_port,
        "route_id": normalized["route_id"],
        "policy_hash": normalized["policy_hash"],
    }
    decision = "blocked" if blocked_reasons else "allowed"
    return {
        "schema": ROUTE_DECISION_SCHEMA,
        "request_id": "route-" + hashlib.sha256(_canonical_json(request_core).encode("utf-8")).hexdigest()[:16],
        "app": clean_app,
        "operation": clean_operation,
        "destination": {
            "scheme": clean_scheme,
            "host": clean_host,
            "port": clean_port,
            "classification": destination,
        },
        "selected_route_id": normalized["route_id"],
        "selected_route_type": normalized["type"],
        "dns_resolution": normalized["dns_resolution"],
        "decision": decision,
        "reasons": reasons,
        "blocked_reasons": blocked_reasons,
        "user_safe_reason": "; ".join(blocked_reasons) if blocked_reasons else "",
        "policy_hash": normalized["policy_hash"],
        "allow_direct_fallback": False,
        "decided_at": _now(),
    }

def make_connection_receipt(
    decision: Mapping[str, Any],
    *,
    status: str,
    bytes_sent: int = 0,
    bytes_received: int = 0,
    payload_sha256: str = "",
    error: str = "",
) -> dict[str, Any]:
    if not isinstance(decision, Mapping):
        raise SecureCommsRouteValidationError("route decision must be an object")
    _ensure_schema(decision, ROUTE_DECISION_SCHEMA)
    destination = decision.get("destination")
    if not isinstance(destination, Mapping):
        raise SecureCommsRouteValidationError("route decision destination is missing")
    payload_hash = payload_sha256 or ""
    if payload_hash:
        _fingerprint(payload_hash, field="payload_sha256")
    now = _now()
    return {
        "schema": CONNECTION_RECEIPT_SCHEMA,
        "request_id": _clean_str(decision.get("request_id"), field="request_id"),
        "route_decision_hash": _sha256_json(dict(decision)),
        "route_id": _clean_str(decision.get("selected_route_id"), field="selected_route_id"),
        "route_type": _clean_str(decision.get("selected_route_type"), field="selected_route_type"),
        "destination_host": _normalize_host(destination.get("host")),
        "destination_port": _as_int(destination.get("port"), field="destination.port", minimum=1, maximum=65535),
        "dns_resolution": _clean_str(decision.get("dns_resolution"), field="dns_resolution"),
        "bytes_sent": _as_int(bytes_sent, field="bytes_sent", minimum=0),
        "bytes_received": _as_int(bytes_received, field="bytes_received", minimum=0),
        "payload_sha256": payload_hash,
        "status": _clean_identifier(status, field="status"),
        "error": _clean_str(error, field="error", required=False, max_len=500),
        "started_at": now,
        "finished_at": now,
    }
