"""Certificate authority trust scoped to one owner-configured service origin.

The PEM file is bounded, read through one descriptor and matched against the
owner's configured digest before its bytes enter a fresh SSLContext. Replacing
the file cannot change an existing permission or a saved credential's recipient.
No global trust store, public-reader opener, proxy or redirect is changed here.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import ssl
import stat
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler

MAX_CA_BYTES = 256 * 1024
_SHA256 = re.compile(r"[0-9a-fA-F]{64}\Z")
_BEGIN = b"-----BEGIN CERTIFICATE-----"
_END = b"-----END CERTIFICATE-----"


class ServiceTLSError(ValueError):
    """A repairable optional-service setting; never include private path/data."""


def _fields(config, service):
    prefix = {"model": "ai", "private_search": "trusted_searx"}.get(service)
    if prefix is None:
        raise ServiceTLSError("Choose a configured private service")
    return (getattr(config, prefix + "_url", ""),
            getattr(config, prefix + "_ca_file", ""),
            getattr(config, prefix + "_ca_sha256", ""))


def trust_revision(config, service="model") -> str:
    """No file I/O: include malformed edits in permission invalidation too."""
    _url, path, digest = _fields(config, service)
    if not path and not digest:
        return ""
    if isinstance(path, str) and path and isinstance(digest, str) and _SHA256.fullmatch(digest):
        return digest.lower()
    raw = json.dumps([path, digest], ensure_ascii=True, separators=(",", ":"))
    return "invalid:" + hashlib.sha256(raw.encode()).hexdigest()


def model_binding(config):
    binding = [config.ai_provider, config.ai_url]
    revision = trust_revision(config)
    return binding + [revision] if revision else binding


def saved_model_binding(values):
    """Use the key's explicit trust acknowledgment, not a newly edited CA."""
    binding = [values.get("APPA_AI_PROVIDER", "none"), values.get("APPA_AI_BASE_URL", "")]
    digest = values.get("APPA_AI_KEY_CA_SHA256", "")
    if digest:
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise ServiceTLSError("Re-enter the model key after choosing its certificate authority")
        binding.append(digest.lower())
    return binding


def model_key(config) -> str:
    key = getattr(config, "ai_key", "")
    if key:
        acknowledgment = getattr(config, "ai_key_ca_sha256", "")
        expected = trust_revision(config)
        if not isinstance(acknowledgment, str) or acknowledgment.lower() != expected:
            raise ServiceTLSError("Re-enter the model API key for the selected certificate authority before sending a request")
    return key


def validate_settings(config, service):
    """Validate configuration shape only; startup never opens the CA file."""
    url, path, digest = _fields(config, service)
    if not path and not digest:
        return
    if (not isinstance(path, str) or not path or len(path) > 4096
            or any(ord(c) < 32 or ord(c) == 127 for c in path)
            or not Path(path).is_absolute() or path.startswith(("\\\\", "//"))
            or not isinstance(digest, str) or not _SHA256.fullmatch(digest)):
        raise ServiceTLSError("Choose a local absolute PEM CA file and its complete SHA-256 digest")
    try:
        if urlsplit(url).scheme != "https":
            raise ValueError()
    except ValueError as exc:
        raise ServiceTLSError("A custom certificate authority requires an HTTPS service address") from exc


def _ca_bytes(path, digest):
    descriptor = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= MAX_CA_BYTES:
            raise ServiceTLSError("The selected CA file must be a regular PEM file of at most 256 KiB")
        chunks, remaining = [], MAX_CA_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if not data or len(data) > MAX_CA_BYTES:
            raise ServiceTLSError("The selected CA file exceeded its 256 KiB limit")
        if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), digest.lower()):
            raise ServiceTLSError("The selected CA file changed; review it and save its new SHA-256 digest")
        return _pem_certificates(data)
    except (OSError, UnicodeError, ValueError) as exc:
        if isinstance(exc, ServiceTLSError):
            raise
        raise ServiceTLSError("The selected CA file could not be read; repair this optional connection") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _pem_certificates(data):
    # A single bounded scan avoids ambiguous whitespace regexes and quadratic
    # backtracking on a large, incomplete PEM block. SSL parses the DER later.
    certificates, encoded = [], None
    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        if encoded is None:
            if line != _BEGIN or len(certificates) >= 16:
                raise ServiceTLSError("The selected CA file must contain only 1 to 16 PEM certificates")
            encoded = []
        elif line == _END:
            body = b"".join(encoded)
            try:
                if not body:
                    raise ValueError()
                base64.b64decode(body, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise ServiceTLSError("The selected CA file contains an invalid PEM certificate") from exc
            certificates.append(_BEGIN + b"\n" + b"\n".join(encoded) + b"\n" + _END + b"\n")
            encoded = None
        else:
            encoded.append(line)
    if encoded is not None or not certificates:
        raise ServiceTLSError("The selected CA file must contain complete PEM certificates")
    return b"".join(certificates).decode("ascii")


def _origin(url):
    try:
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.password is not None:
            raise ValueError()
        return parts.scheme, parts.hostname.lower(), parts.port or 443
    except ValueError as exc:
        raise ServiceTLSError("The private service needs a valid HTTPS origin") from exc


class ScopedHTTPSHandler(HTTPSHandler):
    def __init__(self, origin, context):
        super().__init__(context=context)
        self.origin = origin

    def https_open(self, request):
        if _origin(request.full_url) != self.origin or getattr(request, "_tunnel_host", None):
            raise ServiceTLSError("The configured certificate authority cannot be used for another service or proxy")
        return super().https_open(request)


def https_handler(config, service):
    validate_settings(config, service)
    url, path, digest = _fields(config, service)
    if urlsplit(url).scheme != "https":
        # The separate loopback HTTP handler is the only allowed plaintext path.
        return ScopedHTTPSHandler(None, None)
    try:
        # Supplying cadata makes this context trust only the reviewed CA bundle;
        # it does not append that CA to system or other endpoint trust stores.
        context = ssl.create_default_context(cadata=_ca_bytes(path, digest)) if path else ssl.create_default_context()
        context.minimum_version = max(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.set_alpn_protocols(["http/1.1"])
        if hasattr(context, "keylog_filename"):
            context.keylog_filename = None
    except (OSError, ValueError, ssl.SSLError) as exc:
        if isinstance(exc, ServiceTLSError):
            raise
        raise ServiceTLSError("The selected certificate authority could not be loaded; repair this optional connection") from exc
    return ScopedHTTPSHandler(_origin(url), context)
