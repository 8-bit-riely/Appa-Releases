"""Explicit operator configuration; never sent to the phone."""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import unicodedata
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent

# Choosing a wider set is explicit. The selection ceiling is independent of
# both the ordinary automatic answer and simultaneous network activity.
MAX_ANSWER_SOURCES = 12
AUTO_ANSWER_SOURCES = 3
ANSWER_READERS = 4
DISCOVERY_RESULTS = 24
JOB_SECONDS = 70  # Three 12-second batches plus optional 20-second synthesis.


def env_assignment(raw: str, number: int) -> tuple[str, str] | None:
    """Parse one configuration line, retaining the loader's quoting and whitespace rules."""
    line = raw.strip()
    if not line or line.startswith("#"):
        return None
    if "=" not in line:
        raise ValueError(f"Configuration line {number} needs NAME=value")
    key, value = (part.strip() for part in line.split("=", 1))
    if not key.startswith("APPA_") or not key.replace("_", "").isalnum():
        raise ValueError(f"Configuration line {number} has an unsupported name")
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return key, value


def load_env(path: Path | None = None) -> None:
    """Load an optional local .env without shell evaluation or overwriting env."""
    path = path or Path(os.environ.get("APPA_CONFIG_FILE") or ROOT / ".env")
    if not path.exists():
        return
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        assignment = env_assignment(raw, number)
        if assignment is not None:
            os.environ.setdefault(*assignment)


def bounded_int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be a whole number") from exc
    if not low <= value <= high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return value


def local_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def canonical_origin_host(value: str) -> str:
    """Use one browser-facing authority spelling without compatibility aliases."""
    if (not value or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value)
            or any(c in value for c in "%/\\?#@[]")):
        raise ValueError("Public and allowed hosts must use plain hostnames or IP addresses")
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        if ":" in value:
            raise ValueError("Public and allowed IPv6 hosts must be valid IP addresses") from None
    normalized = unicodedata.normalize("NFC", value.lower())
    try:
        encoded = normalized.encode("idna").decode("ascii").lower()
        # stdlib IDNA uses compatibility mappings that differ from current
        # browser IDNA for characters such as sharp s. Require explicit ASCII
        # A-labels for those cases instead of silently choosing another host.
        if not normalized.isascii() and encoded.encode("ascii").decode("idna") != normalized:
            raise ValueError("Use the ASCII IDNA hostname for this public host")
    except UnicodeError as exc:
        raise ValueError("Public and allowed hosts need a valid ASCII or IDNA hostname") from exc
    if len(encoded) > 253 or any(not re.fullmatch(r"[a-z0-9_-]{1,63}", label)
                                 for label in encoded.rstrip(".").split(".")):
        raise ValueError("Public and allowed hosts need a valid ASCII or IDNA hostname")
    return encoded


def canonical_public_origin(value: str) -> str:
    if not value:
        return ""
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value) or "\\" in value:
        raise ValueError("APPA_PUBLIC_ORIGIN must not contain whitespace or control characters")
    try:
        parsed = urlsplit(value)
        port = parsed.port
        if port == 0 or parsed.netloc.endswith(":"):
            raise ValueError()
    except ValueError as exc:
        raise ValueError("APPA_PUBLIC_ORIGIN needs a valid HTTPS port and authority") from exc
    if (parsed.scheme != "https" or not parsed.hostname or parsed.path not in ("", "/")
            or "?" in value or "#" in value
            or parsed.username is not None or parsed.password is not None):
        raise ValueError("APPA_PUBLIC_ORIGIN must be a single HTTPS origin")
    host = canonical_origin_host(parsed.hostname)
    authority = "[" + host + "]" if ":" in host else host
    return "https://" + authority + (":" + str(port) if port not in (None, 443) else "")


class EndpointTransportError(ValueError):
    """A saved endpoint is syntactically valid but cannot safely send data."""


def model_base_url(value: str) -> str:
    try:
        p = urlsplit(value)
    except ValueError as exc:
        raise ValueError("Model URL needs a valid HTTP(S) server address") from exc
    try:
        if p.port == 0:
            raise ValueError()
    except ValueError as exc:
        raise ValueError("Model URL port must be between 1 and 65535") from exc
    if not p.hostname or p.username is not None or p.password is not None or p.query or p.fragment:
        raise ValueError("APPA_AI_BASE_URL needs an HTTP(S) server URL without credentials, query or fragment")
    if any(ord(c) <= 32 or ord(c) == 127 for c in value):
        raise ValueError("Model URL contains whitespace or control characters")
    if p.scheme not in ("http", "https"):
        raise ValueError("Model URL must use HTTP or HTTPS")
    # Loopback is routing, not service authentication. A local listener can capture
    # credentials and private evidence; all configured recipients require TLS.
    if p.scheme != "https":
        raise EndpointTransportError("Use verified HTTPS for every model or private search service")
    return value.rstrip("/")


def stored_endpoint_url(value: str) -> str:
    """Retain old plaintext settings for repair, without authorizing a request.

    Optional connection settings must not prevent startup or ordinary search.
    Each network sink revalidates with model_base_url before attaching data.
    Other malformed URLs remain configuration errors.
    """
    try:
        return model_base_url(value)
    except EndpointTransportError:
        return value.rstrip("/")


def private_roots(value: str) -> tuple[tuple[str, str], ...]:
    """Resolve only roots deliberately named by the operator; never enumerate home."""
    try:
        roots = json.loads(value or "{}")
    except (ValueError, TypeError) as exc:
        raise ValueError("APPA_PRIVATE_ROOTS must be a JSON object mapping names to folders") from exc
    if not isinstance(roots, dict) or len(roots) > 12:
        raise ValueError("Configure at most 12 named private folders")
    result = []
    for alias, raw in roots.items():
        if not isinstance(alias, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", alias):
            raise ValueError("Private folder names need lowercase letters, digits, hyphens or underscores")
        if not isinstance(raw, str) or not raw.strip() or len(raw) > 4096:
            raise ValueError("Each private folder needs an absolute path")
        path = Path(raw).expanduser()
        if not path.is_absolute():
            raise ValueError("Private folder paths must be absolute")
        try:
            path = path.resolve(strict=True)
        except OSError as exc:
            raise ValueError("A configured private folder is unavailable") from exc
        if not path.is_dir():
            raise ValueError("Each configured private resource must be a folder")
        result.append((alias, str(path)))
    return tuple(result)


def trusted_proxy_addresses(value: str) -> tuple[str, ...]:
    """Parse explicit immediate-proxy peers; forwarding is trusted only from these sockets."""
    raw = [item.strip() for item in value.split(",") if item.strip()]
    if len(raw) > 16:
        raise ValueError("Configure at most 16 trusted reverse-proxy addresses")
    result = set()
    for item in raw:
        if "%" in item:
            raise ValueError("Trusted proxy addresses must not contain IPv6 scope identifiers")
        try:
            address = ipaddress.ip_address(item)
        except ValueError as exc:
            raise ValueError("APPA_TRUSTED_PROXY_ADDRESSES must contain literal IP addresses") from exc
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        if address.is_unspecified or address.is_multicast:
            raise ValueError("Trusted proxy addresses must be specific unicast addresses")
        result.add(address.compressed)
    return tuple(sorted(result))

def state_directory() -> str:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData/Local")
    else:
        base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local/state")
    return str(Path(base).expanduser() / "Appa")


@dataclass(frozen=True)
class Config:
    host: str = "127.0.0.1"
    port: int = 8765
    provider: str = "public"
    brave_key: str = ""
    mojeek_key: str = ""
    searx_url: str = ""
    ai_provider: str = "none"
    ai_url: str = "https://127.0.0.1:11434"
    ai_model: str = ""
    ai_key: str = ""
    ai_ca_file: str = ""
    ai_ca_sha256: str = ""
    ai_key_ca_sha256: str = ""
    access_token: str = ""
    allowed_hosts: tuple[str, ...] = ("localhost", "127.0.0.1", "::1")
    public_origin: str = ""
    trusted_proxy_addresses: tuple[str, ...] = ()
    trusted_proxy_token: str = ""
    job_timeout: int = JOB_SECONDS
    max_jobs: int = 3
    read_timeout: int = 12
    ai_timeout: int = 20
    max_sources: int = MAX_ANSWER_SOURCES
    state_dir: str = ""
    session_ttl: int = 28800
    private_roots: tuple[tuple[str, str], ...] = ()
    trusted_searx_url: str = ""
    trusted_searx_ca_file: str = ""
    trusted_searx_ca_sha256: str = ""
    snapshot_ttl: int = 600
    max_snapshots: int = 64

    # Preserve the owner's selection across worker serialization and configuration copies.
    private_root_identities: tuple[tuple[str, str, str], ...] = ()

    def __post_init__(self):
        if not self.private_roots:
            object.__setattr__(self, "private_root_identities", ())
            return
        from .folder_identity import capture
        known = {(alias, path): identity for alias, path, identity in self.private_root_identities}
        bindings = tuple((alias, path, known[(alias, path)] if (alias, path) in known else capture(path))
                         for alias, path in self.private_roots)
        object.__setattr__(self, "private_root_identities", bindings)

    def connection_warnings(self) -> list[str]:
        from .service_tls import ServiceTLSError, model_key, validate_settings
        warnings = []
        for label, service, value in (("AI", "model", self.ai_url), ("private search", "private_search", self.trusted_searx_url)):
            if not value:
                continue
            try:
                model_base_url(value)
            except EndpointTransportError:
                warnings.append(f"Saved {label} connection is paused: use verified HTTPS, including for a service on this device. Public search and source excerpts remain available.")
                continue
            try:
                validate_settings(self, service)
                if service == "model":
                    model_key(self)
            except ServiceTLSError as exc:
                warnings.append(f"Saved {label} connection is paused: {exc}. Public search and source excerpts remain available.")
        return warnings

    @classmethod
    def from_env(cls, *, host: str | None = None, port: int | None = None,
                 require_provider_credentials: bool = True, access_token: str | None = None) -> "Config":
        load_env()
        host = host or os.environ.get("APPA_HOST", "127.0.0.1")
        port = port if port is not None else bounded_int("APPA_PORT", 8765, 1, 65535)
        provider = os.environ.get("APPA_SEARCH_PROVIDER", "public").lower()
        ai = os.environ.get("APPA_AI_PROVIDER", "none").lower()
        if provider not in ("public", "wikipedia", "brave", "mojeek", "searxng"):
            raise ValueError("APPA_SEARCH_PROVIDER must be public, wikipedia, brave, mojeek or searxng")
        if ai not in ("none", "ollama", "openai-compatible"):
            raise ValueError("APPA_AI_PROVIDER must be none, ollama or openai-compatible")
        brave = os.environ.get("APPA_BRAVE_API_KEY", "")
        mojeek = os.environ.get("APPA_MOJEEK_API_KEY", "")
        searx = os.environ.get("APPA_SEARXNG_URL", "").rstrip("/")
        if require_provider_credentials and provider == "brave" and not brave:
            raise ValueError("Brave search needs APPA_BRAVE_API_KEY on the server")
        if require_provider_credentials and provider == "mojeek" and not mojeek:
            raise ValueError("Mojeek search needs APPA_MOJEEK_API_KEY in your configuration")
        if provider == "searxng":
            from .appa.public import validate_url
            validate_url(searx)
            if urlsplit(searx).query or urlsplit(searx).fragment:
                raise ValueError("SearXNG base URL must not contain a query or fragment")
        token = os.environ.get("APPA_ACCESS_TOKEN", "") if access_token is None else access_token
        if not token:
            raise ValueError("APPA_ACCESS_TOKEN is required even for loopback service access; generate a high-entropy owner secret")
        if len(token) < 43:
            raise ValueError("APPA_ACCESS_TOKEN must be at least 43 characters (32 random bytes); generate it with: python -c \"import secrets; print(secrets.token_urlsafe(32))\"")
        hosts = tuple(canonical_origin_host(x.strip().strip("[]")) for x in os.environ.get("APPA_ALLOWED_HOSTS", "localhost,127.0.0.1,::1").split(",") if x.strip())
        if not local_host(host):
            if not token:
                raise ValueError("LAN binding requires APPA_ACCESS_TOKEN (generate with python -c \"import secrets; print(secrets.token_urlsafe(32))\")")
            if all(local_host(h) for h in hosts):
                raise ValueError("LAN binding requires APPA_ALLOWED_HOSTS with your server's LAN address or hostname")
        origin = canonical_public_origin(os.environ.get("APPA_PUBLIC_ORIGIN", ""))
        trusted_proxies = trusted_proxy_addresses(os.environ.get("APPA_TRUSTED_PROXY_ADDRESSES", ""))
        if trusted_proxies and (not origin or not local_host(host)):
            raise ValueError("Trusted reverse proxies require APPA_PUBLIC_ORIGIN and a loopback-only Appa backend")
        proxy_token = os.environ.get("APPA_TRUSTED_PROXY_TOKEN", "")
        if trusted_proxies and (not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", proxy_token)
                                or proxy_token == token):
            raise ValueError("Trusted reverse proxies require a distinct random APPA_TRUSTED_PROXY_TOKEN of at least 43 characters")

        if origin:
            p = urlsplit(origin)
            if p.hostname.lower() not in hosts:
                raise ValueError("APPA_PUBLIC_ORIGIN host must also be in APPA_ALLOWED_HOSTS")
            if not local_host(p.hostname) and not token:
                raise ValueError("A nonlocal APPA_PUBLIC_ORIGIN requires APPA_ACCESS_TOKEN, including behind a loopback proxy")
        model = os.environ.get("APPA_AI_MODEL", "")
        if ai != "none" and not model:
            raise ValueError("Choose an installed model with APPA_AI_MODEL before enabling AI")
        trusted_searx = os.environ.get("APPA_TRUSTED_SEARXNG_URL", "").strip()
        if trusted_searx:
            trusted_searx = stored_endpoint_url(trusted_searx)
        state_dir = os.environ.get("APPA_STATE_DIR", state_directory()).strip()
        if state_dir:
            state_path = Path(state_dir).expanduser()
            if not state_path.is_absolute():
                raise ValueError("APPA_STATE_DIR must be an absolute folder path, or empty for memory-only state")
            state_dir = str(state_path)
        return cls(host=host, port=port, provider=provider, brave_key=brave, mojeek_key=mojeek, searx_url=searx,
                   ai_provider=ai, ai_url=stored_endpoint_url(os.environ.get("APPA_AI_BASE_URL", "https://127.0.0.1:11434")),
                   ai_model=model, ai_key=os.environ.get("APPA_AI_API_KEY", ""), access_token=token,
                   ai_ca_file=os.environ.get("APPA_AI_CA_FILE", ""),
                   ai_ca_sha256=os.environ.get("APPA_AI_CA_SHA256", ""),
                   ai_key_ca_sha256=os.environ.get("APPA_AI_KEY_CA_SHA256", ""),
                   allowed_hosts=hosts, public_origin=origin, trusted_proxy_addresses=trusted_proxies,
                   trusted_proxy_token=proxy_token,
                   job_timeout=bounded_int("APPA_JOB_TIMEOUT", JOB_SECONDS, 10, 90),
                   max_jobs=bounded_int("APPA_MAX_JOBS", 3, 2, 8),
                   read_timeout=bounded_int("APPA_READ_TIMEOUT", 12, 2, 20),
                   ai_timeout=bounded_int("APPA_AI_TIMEOUT", 20, 2, 60),
                   max_sources=bounded_int("APPA_MAX_SOURCES", MAX_ANSWER_SOURCES, 1, MAX_ANSWER_SOURCES),
                   state_dir=state_dir, session_ttl=bounded_int("APPA_SESSION_TTL", 28800, 300, 604800),
                   private_roots=private_roots(os.environ.get("APPA_PRIVATE_ROOTS", "{}")),
                   trusted_searx_url=trusted_searx,
                   trusted_searx_ca_file=os.environ.get("APPA_TRUSTED_SEARXNG_CA_FILE", ""),
                   trusted_searx_ca_sha256=os.environ.get("APPA_TRUSTED_SEARXNG_CA_SHA256", ""),
                   snapshot_ttl=bounded_int("APPA_SNAPSHOT_TTL", 600, 30, 3600),
                   max_snapshots=bounded_int("APPA_MAX_SNAPSHOTS", 64, 4, 256))
