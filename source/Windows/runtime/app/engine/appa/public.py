"""Policy shared by the portable Appa command and redirect handler."""
import ipaddress
import sys
from urllib.parse import urlsplit


def require_public(address, scope_id=0):
    # The audit hook runs at the actual numeric socket connection, after any
    # urllib DNS lookup. Keep the same transition/mapped-address policy as
    # preflight so rebinding cannot change that boundary between the two.
    # Local import avoids the module-level network -> public dependency cycle.
    from .network import _is_blocked_ip
    from .net_lists import is_threat_ip
    if is_threat_ip(address):
        raise ValueError("Appa blocked the destination network address.")
    if _is_blocked_ip(address, scope_id):
        raise ValueError("Appa requires a public internet address")


def validate_url(url):
    if not url or any(ord(c) <= 32 or ord(c) == 127 for c in url):
        raise ValueError("Use a complete public HTTPS URL")
    parts = urlsplit(url)
    if (parts.scheme != "https" or not parts.hostname or parts.port not in (443, None)
            or parts.username is not None or parts.password is not None or "%" in parts.hostname
            or parts.hostname.rstrip(".").lower().split(".")[-1] in ("localhost", "local", "internal")):
        raise ValueError("Appa requires public HTTPS on port 443, without credentials")
    from .net_lists import is_ad
    from . import phish_hosts
    if phish_hosts.is_listed(parts.hostname):
        raise ValueError(phish_hosts.MESSAGE)
    if is_ad(parts.hostname):
        raise ValueError("Appa blocked an advertising or tracking host.")
    try:
        ipaddress.ip_address(parts.hostname)
    except ValueError:
        return
    require_public(parts.hostname)


def guard(event, args):
    if event == "urllib.Request":
        validate_url(args[0])
        if args[3] != "GET":
            raise ValueError("Appa research admits GET requests only")
    elif event == "socket.connect":
        dest = args[1]
        if not isinstance(dest, tuple) or len(dest) < 2 or dest[1] != 443:
            raise ValueError("Appa research connects only to HTTPS peers on port 443")
        scope_id = dest[3] if len(dest) > 3 else 0
        require_public(dest[0], scope_id)


def enable_network_guard():
    sys.addaudithook(guard)
