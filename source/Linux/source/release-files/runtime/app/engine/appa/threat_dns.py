"""Domain-only threat checks using Cloudflare's malware-only DNS over HTTPS resolver."""
from collections import OrderedDict
from concurrent.futures import Future, TimeoutError
import http.client
import ipaddress
import json
import re
import ssl
import threading
from urllib.parse import urlsplit
from urllib.request import getproxies, proxy_bypass
from .net_lists import is_ad, is_threat_ip, nat64_ipv4
from . import phish_hosts
import time


PROVIDER = "security.cloudflare-dns.com"
MAX_BODY = 48 * 1024
MAX_CACHE = 1024
MAX_PENDING = 32
TIMEOUT = 2.5
PROXY_TIMEOUT = 6.0
LOOKUP_WAIT = TIMEOUT + 2 * PROXY_TIMEOUT + 2
DIRECT_RETRY = 30.0
_labels = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_internal = ("localhost", "local", "internal", "intranet", "corp", "home", "lan",
             "test", "invalid", "example", "onion", "arpa")
_mutex = threading.Lock()
_cache = OrderedDict()
_pending = {}
_direct_retry_at = 0.0
_desktop_proxy_enabled = False


def domain(value):
    if not isinstance(value, str) or not value or len(value) > 254:
        return None
    try:
        name = value.removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    parts = name.split(".")
    if (len(name) > 253 or len(parts) < 2 or parts[-1] in _internal or parts[-1].isdigit()
            or not all(_labels.fullmatch(part) for part in parts)):
        return None
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    return None


def _proxy_connection(context):
    # Only this fixed, authenticated TLS origin can be reached through the proxy.
    # No proxy credentials or fallback to a weaker TLS configuration are used.
    try:
        url = getproxies().get("https")
        if not url or proxy_bypass(PROVIDER):
            return None
        route = urlsplit(url)
        if (route.scheme != "http" or not route.hostname or route.username is not None
                or route.password is not None or route.path not in ("", "/")
                or route.query or route.fragment or route.port == 0):
            return None
        connection = http.client.HTTPSConnection(route.hostname, route.port or 80,
                                                timeout=PROXY_TIMEOUT, context=context)
        connection.set_tunnel(PROVIDER, 443, headers={"Host": PROVIDER + ":443"})
        return connection
    except (OSError, ValueError):
        return None


def enable_desktop_proxy_fallback():
    """Enable the resolver-only fallback in the desktop launcher service."""
    global _desktop_proxy_enabled
    _desktop_proxy_enabled = True


def _resolver_connection():
    global _direct_retry_at
    context = ssl.create_default_context()
    if not _desktop_proxy_enabled:
        # Guarded Reader workers and standalone callers keep their direct route.
        return http.client.HTTPSConnection(PROVIDER, timeout=TIMEOUT, context=context)
    with _mutex:
        recent_failure = time.monotonic() < _direct_retry_at
    if recent_failure:
        proxy = _proxy_connection(context)
        if proxy is not None:
            return proxy
    direct = http.client.HTTPSConnection(PROVIDER, timeout=TIMEOUT, context=context)
    try:
        direct.connect()
    except ssl.SSLError:
        direct.close()
        raise
    except OSError:
        direct.close()
        proxy = _proxy_connection(context)
        if proxy is None:
            raise
        try:
            proxy.connect()
        except (OSError, http.client.HTTPException):
            proxy.close()
            raise
        # One verified CONNECT/TLS session establishes this fixed route. Probe
        # direct again shortly. Other site checks can avoid its earlier timeout.
        with _mutex:
            _direct_retry_at = time.monotonic() + DIRECT_RETRY
        return proxy
    return direct


def _wire(name, qtype):
    # No redirects, cookies, visit paths, or referrers enter this fixed-origin request.
    conn = _resolver_connection()
    try:
        conn.request("GET", f"/dns-query?name={name}&type={qtype}",
                     headers={"Accept": "application/dns-json"})
        res = conn.getresponse()
        if res.status != 200 or res.getheader("Content-Type", "").partition(";")[0].strip() != "application/dns-json":
            raise ValueError("Invalid DNS response")
        data = res.read(MAX_BODY + 1)
        if len(data) > MAX_BODY:
            raise ValueError("DNS response limit")
        return json.loads(data)
    finally:
        conn.close()


def _answer(name, kind, data):
    # A positive answer is evidence of an unlisted domain only when its owner
    # is the question or a member of the authenticated answer's CNAME chain.
    if not isinstance(data, dict) or data.get("TC") is not False:
        raise ValueError("Incomplete DNS response")
    question = data.get("Question")
    if (not isinstance(question, list) or len(question) != 1 or not isinstance(question[0], dict)
            or question[0].get("type") != kind or domain(question[0].get("name")) != name):
        raise ValueError("Mismatched DNS question")
    comments = data.get("Comment", [])
    if isinstance(comments, list) and any(isinstance(s, str) and
            re.match(r"^EDE\((?:15|16|17|18)\):", s) for s in comments):
        return "listed", 60
    if type(data.get("Status")) is not int:
        raise ValueError("Missing DNS status")
    if data["Status"] == 3:
        return "unknown", 10
    if data["Status"] != 0:
        return "unavailable", 3
    answers = data.get("Answer", [])
    if not isinstance(answers, list) or len(answers) > 128:
        raise ValueError("Invalid DNS answer set")
    aliases, routes, ttl = {}, {}, 180
    for item in answers:
        if not isinstance(item, dict):
            raise ValueError("Invalid DNS record")
        record_type = item.get("type")
        if record_type not in (5, kind):
            continue
        owner = domain(item.get("name"))
        record_ttl = item.get("TTL")
        if not owner or type(record_ttl) is not int or record_ttl < 0:
            raise ValueError("Invalid DNS owner or TTL")
        ttl = min(ttl, record_ttl)
        if record_type == 5:
            target = domain(item.get("data"))
            if not target or owner in aliases:
                raise ValueError("Invalid DNS alias")
            aliases[owner] = target
        else:
            address = ipaddress.ip_address(item.get("data"))
            if address.version != (4 if kind == 1 else 6):
                raise ValueError("Invalid DNS address family")
            if address.is_unspecified:
                return "listed", min(ttl, 60)
            translated = nat64_ipv4(address)
            if translated is not None and (address.scope_id is not None or not translated.is_global
                                           or translated.is_multicast or translated.is_reserved):
                return "unclassified", min(ttl, 30)
            if not address.is_global or address.is_multicast:
                return "unclassified", min(ttl, 30)
            routes.setdefault(owner, []).append(address)
    seen = set()
    owner = name
    while owner in aliases:
        if phish_hosts.is_listed(owner):
            return "phish-host", 0
        if is_ad(owner):
            return 'ad', min(ttl, 180)
        if owner in seen or owner in routes:
            raise ValueError("Ambiguous DNS alias")
        seen.add(owner)
        owner = aliases[owner]
    if phish_hosts.is_listed(owner):
        return "phish-host", 0
    if is_ad(owner):
        return "ad", min(ttl, 180)
    if owner not in routes:
        return "no_data", ttl
    peers = routes[owner]
    listed_count = sum(is_threat_ip(peer) for peer in peers)
    if listed_count and (listed_count == len(peers) or any(nat64_ipv4(peer) is not None for peer in peers)):
        return "ip-listed", min(ttl, 60)
    return "unlisted", ttl


def _lookup(name):
    try:
        result, ttl = _answer(name, 1, _wire(name, "A"))
        if result == "no_data":
            result, ttl = _answer(name, 28, _wire(name, "AAAA"))
        return ("unknown", 10) if result == "no_data" else (result, ttl)
    except (ValueError, TypeError, RecursionError, OSError, http.client.HTTPException):
        return "unavailable", 3


def verdict(value):
    name = domain(value)
    if not name:
        return "unclassified"
    if phish_hosts.is_listed(name):
        return "phish-host"
    if is_ad(name):
        return "ad"
    with _mutex:
        entry = _cache.get(name)
        if entry and entry[0] > time.monotonic():
            _cache.move_to_end(name)
            return entry[1]
        pending = _pending.get(name)
        owner = pending is None
        if owner:
            if len(_pending) >= MAX_PENDING:
                return "unavailable"
            pending = _pending[name] = Future()
    if not owner:
        try:
            return pending.result(timeout=LOOKUP_WAIT if _desktop_proxy_enabled else TIMEOUT * 2 + 1)
        except TimeoutError:
            return "unavailable"
    try:
        result, ttl = _lookup(name)
    except Exception:
        # Always release waiters, including on an unexpected provider format.
        result, ttl = "unavailable", 3
    with _mutex:
        _cache[name] = (time.monotonic() + ttl, result)
        _cache.move_to_end(name)
        if len(_cache) > MAX_CACHE:
            _cache.popitem(last=False)
        pending.set_result(result)
        del _pending[name]
    return result


def require_unlisted(host, error_type):
    result = verdict(host)
    if result != "unlisted":
        message = {
            "phish-host": phish_hosts.MESSAGE,
            "listed": "Site blocked by the phishing or malware domain service.",
            "ad": "Appa blocked an advertising or tracking host.",
            "ip-listed": "Appa blocked a network address on its threat list.",
            "unknown": "The protective resolver did not find this domain.",
            "unclassified": "This destination has no checkable public domain name.",
            "unavailable": "Website protection is temporarily unavailable.",
        }[result]
        raise error_type(message)


def verdict_record(value):
    result = verdict(value)
    name = domain(value)
    if result == "ad" and name and is_ad(name):
        return {"verdict": result, "max_age": 180}
    with _mutex:
        entry = _cache.get(name)
        remaining = max(0, int(entry[0] - time.monotonic())) if entry and entry[1] == result else 0
    return {"verdict": result, "max_age": remaining}
