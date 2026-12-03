from __future__ import annotations
import hashlib
import html
import ipaddress
import json
import re
import socket
from datetime import datetime, timezone
from email.message import Message
from typing import Any, Callable, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
from .route import ROUTE_PROFILE_SCHEMA, decide_route, make_connection_receipt
from .public import validate_url
from .threat_dns import require_unlisted
from .path_threats import require_clear
from .net_lists import is_ad, is_threat_ip, nat64_ipv4
from . import phish_hosts
from urllib.request import ProxyHandler


BANAPP_NETWORK_ENGINE = "guarded_http_v0"

BANAPP_HTTP_TIMEOUT_SECONDS = 4.0

BANAPP_MAX_REQUEST_TIMEOUT_SECONDS = 15.0

BANAPP_MAX_PAGE_BYTES = 2 * 1024 * 1024

BANAPP_MAX_DOWNLOAD_BYTES = 25 * 1024 * 1024

BANAPP_ALLOWED_SCHEMES = ("https", "http")

BANAPP_ALLOWED_PORTS = {80, 443}

BANAPP_USER_AGENT = "Appa/0.1 JIM-AIOS guarded_http_v0"

APPA_ROUTE_PROFILE_ID = "appa-guarded-direct-v0"

BANAPP_OBSERVABLE_RESPONSE_HEADERS = (
    "Cache-Control",
    "Content-Length",
    "Content-Security-Policy",
    "Content-Type",
    "Cross-Origin-Embedder-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "ETag",
    "Last-Modified",
    "Location",
    "Permissions-Policy",
    "Referrer-Policy",
    "Server",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
)

_APPA_DOCUMENT_MIME_TYPES = {
    "application/atom+xml",
    "application/json",
    "application/rss+xml",
    "application/xhtml+xml",
    "application/xml",
}

_RESEARCH_DOCUMENT_MIME_TYPES = _APPA_DOCUMENT_MIME_TYPES | {
    "application/pdf",
    "application/rdap+json",
    "application/x-pdf",
}

_RESEARCH_DOCUMENT_SUFFIXES = {
    ".csv",
    ".htm",
    ".html",
    ".json",
    ".md",
    ".pdf",
    ".txt",
    ".xml",
}

_SCRIPT_MIME_TYPES = {
    "application/ecmascript",
    "application/javascript",
    "text/ecmascript",
    "text/javascript",
}

class BanappPolicyError(Exception):
    """Raised when a URL violates Banapp's AIOS-side network policy."""

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _sha256_json(value: Any) -> str:
    return "sha256:" + hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")
    ).hexdigest()

def _compact(value: Any, limit: int = 240) -> str:
    text = re.sub(r"\s+", " ", str(value or "").strip())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)].rstrip() + "..."

def _title_for_url(url: str) -> str:
    clean = re.sub(r"^https?://", "", url)
    clean = clean.split("/", 1)[0]
    return clean or "Appa"

def _is_blocked_ip(address: str, scope_id: int = 0) -> bool:
    ip = ipaddress.ip_address(address.strip("[]"))
    translated = nat64_ipv4(ip)
    if translated is not None:
        return scope_id != 0 or ip.scope_id is not None or _is_blocked_ip(str(translated))
    if not ip.is_global:
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and _is_blocked_ip(str(ip.ipv4_mapped)):
            return True
        if ip.teredo is not None or ip.sixtofour is not None:
            return True
    return any(
        (
            ip.is_loopback,
            ip.is_private,
            ip.is_link_local,
            ip.is_multicast,
            ip.is_reserved,
            ip.is_unspecified,
        )
    )

def resolve_public_host(host: str, port: int, *,
                        temporary_dns_fallback: Callable[[str], tuple[str, ...]] | None = None,
                        desktop_local: bool = False) -> list[str]:
    """Resolve and validate peers. Only the desktop CONNECT proxy provides a fallback."""

    if phish_hosts.is_listed(host):
        raise BanappPolicyError(phish_hosts.MESSAGE)
    if is_ad(host):
        raise BanappPolicyError("Appa blocked an advertising or tracking host.")
    try:
        if _is_blocked_ip(host):
            raise BanappPolicyError("blocked private/local network address")
        require_unlisted(host, BanappPolicyError)
        return [ipaddress.ip_address(host.strip("[]")).compressed]
    except ValueError:
        pass

    used_fallback = False
    try:
        if desktop_local:
            # The system resolver can report a canonical alias. Apply local site
            # rules to that name as well as the visible hostname and every peer.
            records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, flags=socket.AI_CANONNAME)
            for _, _, _, canonical, _ in records:
                if canonical and (phish_hosts.is_listed(canonical) or is_ad(canonical)):
                    raise BanappPolicyError("Appa blocked the destination's DNS alias.")
        else:
            records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        if temporary_dns_fallback is None or exc.errno != socket.EAI_AGAIN:
            raise BanappPolicyError(f"DNS lookup failed: {exc}") from exc
        # An explicit negative system response remains final. Only a temporary
        # lookup failure may consult the desktop's filtered resolver.
        try:
            peers = temporary_dns_fallback(host)
        except ValueError as failure:
            raise BanappPolicyError("The protective resolver could not supply public addresses") from failure
        if not isinstance(peers, tuple) or any(not isinstance(peer, str) or "%" in peer for peer in peers):
            raise BanappPolicyError("The protective resolver returned an invalid address set")
        candidates = [(peer, 0) for peer in peers]
        used_fallback = True
    else:
        socket_addresses = (record[4] for record in records)
        candidates = [(peer[0], peer[3] if len(peer) > 3 else 0) for peer in socket_addresses]

    if not candidates:
        raise BanappPolicyError("DNS lookup returned no addresses")

    addresses: list[str] = []
    rejected_peer = False
    has_translated_peer = False
    for address, scope_id in candidates:
        try:
            if _is_blocked_ip(address, scope_id):
                raise BanappPolicyError("blocked private/local network address")
            peer = ipaddress.ip_address(address)
            has_translated_peer = has_translated_peer or nat64_ipv4(peer) is not None
            canonical = peer.compressed
        except ValueError as exc:
            raise BanappPolicyError("DNS lookup returned an invalid address") from exc
        if is_threat_ip(canonical):
            rejected_peer = True
            continue
        if canonical not in addresses:
            addresses.append(canonical)
    if rejected_peer and (used_fallback or has_translated_peer or not addresses):
        raise BanappPolicyError("Appa blocked the destination network address.")
    if not addresses:
        raise BanappPolicyError("DNS lookup returned no usable addresses")
    if desktop_local:
        require_unlisted(host, BanappPolicyError, desktop_local=True)
    else:
        require_unlisted(host, BanappPolicyError)
    return sorted(addresses, key=lambda item: (":" in item, item))

def _validate_host(host: str, port: int) -> None:
    resolve_public_host(host, port)

def appa_default_route_profile() -> dict[str, Any]:
    """Return Appa's current AIOS-owned route profile.

    This is intentionally a guarded direct route. SOCKS5h policy exists in the
    secure comms foundation, but Appa does not claim live SOCKS transport yet.
    """

    return {
        "schema": ROUTE_PROFILE_SCHEMA,
        "route_id": APPA_ROUTE_PROFILE_ID,
        "label": "Appa guarded direct",
        "type": "direct",
        "enabled": True,
        "dns_resolution": "local",
        "allowed_apps": ["appa"],
        "allowed_schemes": list(BANAPP_ALLOWED_SCHEMES),
        "allowed_ports": sorted(BANAPP_ALLOWED_PORTS),
        "destination_policy": {
            "block_private_ranges": True,
            "block_loopback": True,
            "block_link_local": True,
            "allowlist": [],
            "denylist": [],
        },
        "limits": {
            "connect_timeout_ms": int(BANAPP_MAX_REQUEST_TIMEOUT_SECONDS * 1000),
            "read_timeout_ms": int(BANAPP_MAX_REQUEST_TIMEOUT_SECONDS * 1000),
            "max_response_bytes": BANAPP_MAX_DOWNLOAD_BYTES,
        },
        "consent": {
            "required": False,
            "scope": "route:appa-guarded-direct-v0",
            "expires_at": "",
        },
        "observability": {
            "record_connection_metadata": True,
            "record_payload_hash": True,
            "record_payload_body": False,
        },
        "allow_direct_fallback": False,
    }

def _route_decision_for_url(
    url: str,
    *,
    operation: str,
    route_profile: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if not parsed.hostname:
        raise BanappPolicyError("URL is missing a host")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise BanappPolicyError("URL port is invalid") from exc
    profile = dict(route_profile or appa_default_route_profile())
    return decide_route(
        profile,
        app="appa",
        operation=operation,
        scheme=scheme,
        host=parsed.hostname,
        port=port,
    )

def _attach_route_evidence(
    result: dict[str, Any],
    *,
    route_decision: dict[str, Any] | None,
    connection_receipt: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if route_decision:
        result["route_decision"] = route_decision
        result["route_decision_hash"] = _sha256_json(route_decision)
    if connection_receipt:
        result["connection_receipt"] = connection_receipt
        result["connection_receipt_hash"] = _sha256_json(connection_receipt)
    return result

def _receipt_for_result(
    route_decision: dict[str, Any],
    result: dict[str, Any],
    *,
    bytes_sent: int = 0,
    error: str = "",
) -> dict[str, Any]:
    raw_hash = str(result.get("sha256") or "")
    payload_hash = "sha256:" + raw_hash if raw_hash and not raw_hash.startswith("sha256:") else raw_hash
    receipt = make_connection_receipt(
        route_decision,
        status=str(result.get("status") or "unknown"),
        bytes_sent=bytes_sent,
        bytes_received=int(result.get("content_bytes") or 0),
        payload_sha256=payload_hash,
        error=error or str(result.get("reason") or ""),
    )
    # Preserve the initial route decision; the final response URL is a separate
    # observation, not an attestation of the socket peer or TLS identity.
    receipt["destination_host_scope"] = "initial_route_decision"
    receipt["byte_count_scope"] = "application_response_body"
    if int(result.get("http_status") or 0) and result.get("url"):
        receipt["final_response_url"] = str(result["url"])
        receipt["final_response_host"] = urlparse(str(result["url"])).hostname or ""
    return receipt

def validate_public_http_url(url: str) -> str:
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in BANAPP_ALLOWED_SCHEMES:
        raise BanappPolicyError("only http and https URLs are allowed")
    if not parsed.hostname:
        raise BanappPolicyError("URL is missing a host")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise BanappPolicyError("URL port is invalid") from exc
    if port not in BANAPP_ALLOWED_PORTS:
        raise BanappPolicyError("non-standard ports are blocked")
    require_clear(url, BanappPolicyError)
    _validate_host(parsed.hostname, port)
    return parsed.geturl()

def _validate_public_http_url_for_profile(url: str, profile: Mapping[str, Any]) -> str:
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in BANAPP_ALLOWED_SCHEMES:
        raise BanappPolicyError("only http and https URLs are allowed")
    if not parsed.hostname:
        raise BanappPolicyError("URL is missing a host")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise BanappPolicyError("URL port is invalid") from exc
    if port not in BANAPP_ALLOWED_PORTS:
        raise BanappPolicyError("non-standard ports are blocked")
    require_clear(url, BanappPolicyError)
    if str(profile.get("type") or "") == "direct":
        _validate_host(parsed.hostname, port)
    return parsed.geturl()

class _BanappRedirectHandler(HTTPRedirectHandler):
    def __init__(self, allowed_redirect_urls: set[str] | None = None) -> None:
        super().__init__()
        self.allowed_redirect_urls = allowed_redirect_urls
        self.redirect_chain: list[dict[str, Any]] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urljoin(req.full_url, newurl)
        validate_url(target)
        canonical = validate_public_http_url(target)
        if self.allowed_redirect_urls is not None and canonical not in self.allowed_redirect_urls:
            raise BanappPolicyError(
                "redirect target is outside the approved exact security target scope"
            )
        self.redirect_chain.append(
            {
                "from": str(req.full_url),
                "to": canonical,
                "http_status": int(code or 0),
            }
        )
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def _read_response_body(response: Any, max_bytes: int) -> tuple[bytes, bool, int]:
    body = bytearray()
    while True:
        remaining = max_bytes + 1 - len(body)
        chunk = response.read(min(64 * 1024, max(1, remaining)))
        if not chunk:
            break
        body.extend(chunk)
        if len(body) > max_bytes:
            return bytes(body[:max_bytes]), True, len(body)
    return bytes(body), False, len(body)

def _header_value(headers: Any, name: str, default: str = "") -> str:
    try:
        value = headers.get(name, default)
    except AttributeError:
        value = default
    return str(value or default)

def _content_type(headers: Any) -> str:
    raw = _header_value(headers, "Content-Type", "application/octet-stream")
    return raw.split(";", 1)[0].strip().lower() or "application/octet-stream"

def _charset(headers: Any) -> str:
    raw = _header_value(headers, "Content-Type", "")
    match = re.search(r"charset=([A-Za-z0-9._-]+)", raw, flags=re.IGNORECASE)
    return match.group(1) if match else "utf-8"

def _response_filename(headers: Any) -> str:
    raw = _header_value(headers, "Content-Disposition", "")
    if not raw:
        return ""
    message = Message()
    message["Content-Disposition"] = raw
    return _compact(message.get_filename() or "", 180)

def _content_disposition(headers: Any) -> str:
    raw = _header_value(headers, "Content-Disposition", "")
    if not raw:
        return ""
    message = Message()
    message["Content-Disposition"] = raw
    return str(message.get_content_disposition() or "").lower()

def _observable_response_headers(headers: Any) -> dict[str, str]:
    selected: dict[str, str] = {}
    total_chars = 0
    for name in BANAPP_OBSERVABLE_RESPONSE_HEADERS:
        value = _compact(_header_value(headers, name, ""), 512)
        if not value:
            continue
        remaining = 8192 - total_chars
        if remaining <= 0:
            break
        value = value[:remaining]
        selected[name.lower()] = value
        total_chars += len(name) + len(value)
    get_all = getattr(headers, "get_all", None)
    cookie_count = len(get_all("Set-Cookie") or []) if callable(get_all) else 0
    if cookie_count:
        selected["set-cookie-count"] = str(min(cookie_count, 100))
    return selected

def _attach_http_observation(
    result: dict[str, Any],
    *,
    headers: Any,
    capture_response_headers: bool,
    redirect_chain: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if capture_response_headers:
        result["response_headers"] = _observable_response_headers(headers)
        result["redirect_chain"] = [dict(item) for item in (redirect_chain or [])[:10]]
    return result

def _is_document_mime(mime_type: str) -> bool:
    return mime_type.startswith("text/") or mime_type in _APPA_DOCUMENT_MIME_TYPES

def _is_research_document_response(url: str, headers: Any, mime_type: str) -> bool:
    if mime_type in _SCRIPT_MIME_TYPES:
        return False
    if mime_type.startswith("text/") or mime_type in _RESEARCH_DOCUMENT_MIME_TYPES:
        return True
    if mime_type != "application/octet-stream":
        return False
    filename = _response_filename(headers)
    candidate = filename or urlparse(url).path
    lowered = candidate.casefold()
    return any(lowered.endswith(suffix) for suffix in _RESEARCH_DOCUMENT_SUFFIXES)

def _blocked_research_content_result(
    url: str,
    *,
    headers: Any,
    mime_type: str,
    http_status: int,
    content_length: int,
) -> dict[str, Any]:
    return {
        "ok": False,
        "status": "blocked-content-type",
        "url": url,
        "title": _title_for_url(url),
        "preview": "Research workers accept bounded document content only.",
        "reason": f"research body blocked before read: {mime_type} is not an accepted document type",
        "mime_type": mime_type,
        "content_bytes": 0,
        "declared_content_bytes": max(0, int(content_length)),
        "http_status": int(http_status),
        "content_disposition": _header_value(headers, "Content-Disposition", ""),
        "suggested_filename": _response_filename(headers),
        "automatic_download_performed": False,
        "explicit_download_requested": False,
    }

def _download_offer_result(
    url: str,
    *,
    headers: Any,
    mime_type: str,
    http_status: int,
    content_length: int,
    reason: str,
) -> dict[str, Any]:
    filename = _response_filename(headers)
    return {
        "ok": False,
        "status": "download-offered",
        "url": url,
        "title": filename or _title_for_url(url),
        "preview": "This response was not downloaded. Use an explicit Appa download action if you want to save it.",
        "reason": reason,
        "mime_type": mime_type,
        "content_bytes": 0,
        "declared_content_bytes": max(0, int(content_length)),
        "http_status": int(http_status),
        "content_disposition": _header_value(headers, "Content-Disposition", ""),
        "suggested_filename": filename,
        "automatic_download_performed": False,
        "explicit_download_requested": False,
        "download_offer": {
            "schema": "jim-aios-appa-download-offer-v1",
            "url": url,
            "mime_type": mime_type,
            "suggested_filename": filename,
            "declared_bytes": max(0, int(content_length)),
            "requires_explicit_action": True,
            "automatic_download_performed": False,
        },
    }

def _navigation_download_offer(
    operation: str,
    *,
    url: str,
    headers: Any,
    mime_type: str,
    http_status: int,
    content_length: int,
) -> dict[str, Any] | None:
    if operation not in {"navigate", "subresource", "research"} or not (200 <= int(http_status) < 400):
        return None
    if operation == "research" and not _is_research_document_response(url, headers, mime_type):
        return _blocked_research_content_result(
            url,
            headers=headers,
            mime_type=mime_type,
            http_status=http_status,
            content_length=content_length,
        )
    if operation == "research":
        return None
    if _content_disposition(headers) == "attachment":
        return _download_offer_result(
            url,
            headers=headers,
            mime_type=mime_type,
            http_status=http_status,
            content_length=content_length,
            reason="server requested an attachment; explicit download action required",
        )
    if operation == "navigate" and not (_is_document_mime(mime_type) or mime_type.startswith("image/")):
        return _download_offer_result(
            url,
            headers=headers,
            mime_type=mime_type,
            http_status=http_status,
            content_length=content_length,
            reason=f"{mime_type} is not rendered as a page; explicit download action required",
        )
    if operation == "subresource" and not mime_type.startswith("image/"):
        return _download_offer_result(
            url,
            headers=headers,
            mime_type=mime_type,
            http_status=http_status,
            content_length=content_length,
            reason=f"non-image subresource {mime_type} was blocked",
        )
    return None

def _effective_timeout_seconds(profile: Mapping[str, Any], requested: float | None) -> float:
    requested_value = BANAPP_HTTP_TIMEOUT_SECONDS if requested is None else float(requested)
    if requested_value <= 0:
        raise BanappPolicyError("request timeout must be positive")
    limits = profile.get("limits") if isinstance(profile.get("limits"), Mapping) else {}
    profile_ms = int(limits.get("read_timeout_ms") or int(BANAPP_MAX_REQUEST_TIMEOUT_SECONDS * 1000))
    profile_limit = max(0.5, profile_ms / 1000.0)
    return min(requested_value, profile_limit, BANAPP_MAX_REQUEST_TIMEOUT_SECONDS)

def _decode_preview(body: bytes, mime_type: str, charset: str) -> str:
    if not (
        mime_type.startswith("text/")
        or mime_type in {"application/json", "application/xml", "application/xhtml+xml", "application/javascript"}
    ):
        return f"Binary content fetched safely ({mime_type}). Use download when you want to save the file."
    text = body.decode(charset, errors="replace")
    if "html" in mime_type:
        text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", text)
        text = re.sub(r"(?is)<!--.*?-->", " ", text)
        text = re.sub(r"(?is)<[^>]+>", " ", text)
        text = html.unescape(text)
    return _compact(text, 1400)

def _extract_html_title(body: bytes, charset: str, fallback: str) -> str:
    text = body.decode(charset, errors="replace")
    match = re.search(r"(?is)<title[^>]*>(.*?)</title>", text)
    if not match:
        return fallback
    return _compact(html.unescape(re.sub(r"\s+", " ", match.group(1))), 80) or fallback

def _blocked_fetch_result(url: str, reason: str) -> dict[str, Any]:
    return {
        "ok": False,
        "status": "blocked",
        "url": url,
        "title": _title_for_url(url),
        "preview": f"Appa blocked this request: {reason}.",
        "reason": reason,
        "mime_type": "text/x-banapp-policy",
        "content_bytes": 0,
        "http_status": 0,
    }

def _oversize_fetch_result(
    url: str, max_bytes: int, http_status: int = 0,
    mime_type: str = "application/octet-stream", *, bytes_received: int = 0,
) -> dict[str, Any]:
    return {
        "ok": False,
        "status": "oversize",
        "url": url,
        "title": _title_for_url(url),
        "preview": f"Appa rejected a response above its {max_bytes} byte limit; {bytes_received} body bytes were read.",
        "reason": "response exceeded byte cap",
        "mime_type": mime_type,
        "content_bytes": bytes_received,
        "response_limit_bytes": max_bytes,
        "http_status": http_status,
    }

def _truncate_at_tag_boundary(body: bytes) -> bytes:
    """Trim a truncated HTML body back to the last complete '>' so the parser never
    sees a half-written tag. Only trims a short tail; leaves non-HTML bodies alone."""
    cut = body.rfind(b">")
    if cut != -1 and len(body) - cut <= 4096:
        return body[: cut + 1]
    return body

def _network_error_fetch_result(url: str, reason: str) -> dict[str, Any]:
    return {
        "ok": False,
        "status": "network-error",
        "url": url,
        "title": _title_for_url(url),
        "preview": f"Appa could not reach this URL: {reason}.",
        "reason": reason,
        "mime_type": "text/x-banapp-network-error",
        "content_bytes": 0,
        "http_status": 0,
    }

def fetch_public_http(url: str, *, max_bytes: int = BANAPP_MAX_PAGE_BYTES) -> dict[str, Any]:
    """Execute one bounded HTTPS document read through Appa's guarded direct route."""
    validate_url(url)
    if not 0 < max_bytes <= BANAPP_MAX_PAGE_BYTES:
        raise ValueError("Response cap exceeds Appa research limits")
    include_body = True
    capture_response_headers = False
    allowed_redirect_urls = None
    operation = "research"
    user_agent = BANAPP_USER_AGENT
    allow_partial = False
    timeout_seconds = 10.0
    route_decision: dict[str, Any] | None = None
    try:
        active_profile = appa_default_route_profile()
        operation_name = str(operation or "fetch").strip().lower() or "fetch"
        effective_timeout = _effective_timeout_seconds(active_profile, timeout_seconds)
        route_decision = _route_decision_for_url(
            url,
            operation=operation_name,
            route_profile=active_profile,
        )
        if route_decision["decision"] != "allowed":
            reason = route_decision.get("user_safe_reason") or "route policy blocked this request"
            result = _blocked_fetch_result(url, str(reason))
            return _attach_route_evidence(
                result,
                route_decision=route_decision,
                connection_receipt=_receipt_for_result(route_decision, result, error=str(reason)),
            )

        guarded_url = _validate_public_http_url_for_profile(url, active_profile)
        if route_decision["selected_route_type"] != "direct":
            raise BanappPolicyError("Reader requires the Appa direct route")

        request = Request(
            guarded_url,
            headers={
                "User-Agent": user_agent or BANAPP_USER_AGENT,
                "Accept": "text/html,text/plain,application/json,application/octet-stream;q=0.8,*/*;q=0.5",
            },
        )
        redirect_handler = _BanappRedirectHandler(
            set(allowed_redirect_urls) if allowed_redirect_urls is not None else None
        )
        opener = build_opener(ProxyHandler({}), redirect_handler)
        response = opener.open(request, timeout=effective_timeout)
        with response:
            final_url = validate_public_http_url(response.geturl() or guarded_url)
            headers = response.headers
            mime_type = _content_type(headers)
            try:
                content_length = int(_header_value(headers, "Content-Length", "0"))
            except ValueError:
                content_length = 0
            offer = _navigation_download_offer(
                operation_name,
                url=final_url,
                headers=headers,
                mime_type=mime_type,
                http_status=int(response.getcode() or 0),
                content_length=content_length,
            )
            if offer is not None:
                offer = _attach_http_observation(
                    offer,
                    headers=headers,
                    capture_response_headers=capture_response_headers,
                    redirect_chain=redirect_handler.redirect_chain,
                )
                return _attach_route_evidence(
                    offer,
                    route_decision=route_decision,
                    connection_receipt=_receipt_for_result(route_decision, offer),
                )
            if content_length > max_bytes and not allow_partial:
                result = _oversize_fetch_result(final_url, max_bytes, int(response.getcode() or 0), mime_type)
                result = _attach_http_observation(
                    result,
                    headers=headers,
                    capture_response_headers=capture_response_headers,
                    redirect_chain=redirect_handler.redirect_chain,
                )
                return _attach_route_evidence(
                    result,
                    route_decision=route_decision,
                    connection_receipt=_receipt_for_result(route_decision, result),
                )

            body, oversize, bytes_received = _read_response_body(response, max_bytes)
            if oversize and not allow_partial:
                result = _oversize_fetch_result(
                    final_url, max_bytes, int(response.getcode() or 0), mime_type,
                    bytes_received=bytes_received,
                )
                result = _attach_http_observation(
                    result,
                    headers=headers,
                    capture_response_headers=capture_response_headers,
                    redirect_chain=redirect_handler.redirect_chain,
                )
                return _attach_route_evidence(
                    result,
                    route_decision=route_decision,
                    connection_receipt=_receipt_for_result(route_decision, result),
                )
            if oversize:
                body = _truncate_at_tag_boundary(body)

            charset = _charset(headers)
            title = _extract_html_title(body, charset, _title_for_url(final_url)) if "html" in mime_type else _title_for_url(final_url)
            result = {
                "ok": True,
                "truncated": bool(oversize),
                "status": "loaded-truncated" if oversize else "loaded",
                "url": final_url,
                "title": title,
                "preview": _decode_preview(body, mime_type, charset),
                "reason": "",
                "mime_type": mime_type,
                "charset": charset,
                "content_bytes": len(body),
                "http_status": int(response.getcode() or 0),
                "sha256": hashlib.sha256(body).hexdigest(),
                "fetched_at": _now(),
                "content_disposition": _header_value(headers, "Content-Disposition", ""),
                "suggested_filename": _response_filename(headers),
                "automatic_download_performed": False,
                "explicit_download_requested": operation_name == "download",
            }
            if include_body:
                result["_body"] = body
            result = _attach_http_observation(
                result,
                headers=headers,
                capture_response_headers=capture_response_headers,
                redirect_chain=redirect_handler.redirect_chain,
            )
            return _attach_route_evidence(
                result,
                route_decision=route_decision,
                connection_receipt=_receipt_for_result(route_decision, result),
            )
    except BanappPolicyError as exc:
        result = _blocked_fetch_result(url, str(exc))
        if route_decision:
            return _attach_route_evidence(
                result,
                route_decision=route_decision,
                connection_receipt=_receipt_for_result(route_decision, result, error=str(exc)),
            )
        return result
    except HTTPError as exc:
        mime_type = _content_type(exc.headers)
        body, oversize, bytes_received = _read_response_body(exc, max_bytes)
        if oversize:
            result = _oversize_fetch_result(
                exc.url or url, max_bytes, int(exc.code or 0), mime_type,
                bytes_received=bytes_received,
            )
            result = _attach_http_observation(
                result,
                headers=exc.headers,
                capture_response_headers=capture_response_headers,
            )
            return _attach_route_evidence(
                result,
                route_decision=route_decision,
                connection_receipt=_receipt_for_result(route_decision, result) if route_decision else None,
            )
        charset = _charset(exc.headers)
        result = {
            "ok": False,
            "status": "http-error",
            "url": exc.url or url,
            "title": _title_for_url(exc.url or url),
            "preview": _decode_preview(body, mime_type, charset) or f"HTTP error {exc.code}.",
            "reason": f"HTTP {exc.code}",
            "mime_type": mime_type,
            "charset": charset,
            "content_bytes": len(body),
            "http_status": int(exc.code or 0),
            "sha256": hashlib.sha256(body).hexdigest(),
            "fetched_at": _now(),
        }
        if include_body:
            result["_body"] = body
        result = _attach_http_observation(
            result,
            headers=exc.headers,
            capture_response_headers=capture_response_headers,
        )
        return _attach_route_evidence(
            result,
            route_decision=route_decision,
            connection_receipt=_receipt_for_result(route_decision, result) if route_decision else None,
        )
    except (TimeoutError, socket.timeout, URLError, OSError) as exc:
        result = _network_error_fetch_result(url, _compact(exc, 160))
        return _attach_route_evidence(
            result,
            route_decision=route_decision,
            connection_receipt=_receipt_for_result(route_decision, result, error=_compact(exc, 160)) if route_decision else None,
        )
