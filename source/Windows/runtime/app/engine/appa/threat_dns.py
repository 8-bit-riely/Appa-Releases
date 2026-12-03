"""Domain-only threat checks using Cloudflare's malware-only DNS over HTTPS resolver."""
from collections import OrderedDict
from concurrent.futures import Future, TimeoutError
from contextvars import ContextVar
import errno
import http.client
import socket
import ipaddress
import json
import os
import re
import ssl
import threading
from typing import NamedTuple
from urllib.parse import urlsplit
from urllib.request import getproxies, proxy_bypass
from .net_lists import is_ad, is_threat_ip, nat64_ipv4
from . import phish_hosts
from .public import require_public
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
_windows_https_until = 0.0
_lookup_deadline = ContextVar("appa_lookup_deadline", default=None)
_desktop_proxy_enabled = False
_process_proxy = None
_process_bypass = ""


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


def _resolver_excluded(value, destination=PROVIDER):
    if len(value) > 4096 or not value.isascii() or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Invalid resolver proxy exclusions")
    for item in value.lower().split(","):
        item = item.strip()
        if not item:
            continue
        if item == "*":
            return True
        # Numeric entries match literal destinations. The resolver always has
        # a fixed DNS name, and checking an exclusion must not make a DNS query.
        try:
            ipaddress.ip_network(item, strict=False)
            if "%" in item:
                raise ValueError("Scoped proxy exclusion")
            continue
        except ValueError:
            pass
        if item.startswith("["):
            host = urlsplit("http://" + item)
            if (not re.fullmatch(r"\[[0-9a-f:.]+\](?::\d{1,5})?", item, re.ASCII)
                    or host.port == 0):
                raise ValueError("Invalid resolver proxy exclusion")
            ipaddress.IPv6Address(host.hostname)
            continue
        if item.startswith("*."):
            item = item[2:]
        else:
            item = item.removeprefix(".")
        suffix, colon, port = item.partition(":")
        suffix = suffix.removesuffix(".")
        if (len(suffix) > 253 or not all(_labels.fullmatch(label) for label in suffix.split("."))
                or (colon and (not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535))):
            raise ValueError("Invalid resolver proxy exclusion")
        if (not colon or int(port) == 443) and (destination == suffix or destination.endswith("." + suffix)):
            return True
    return False


def _proxy_endpoint(destination):
    # Only the protective DNS provider and the two fixed feed origins use this route.
    # No proxy credentials or fallback to a weaker TLS configuration are used.
    if destination not in (PROVIDER, "data.phishtank.com", "cdn.phishtank.com"):
        raise ValueError("Unsupported protection data origin")
    try:
        if _resolver_excluded(_process_bypass, destination) or proxy_bypass(destination):
            return None
        url = _process_proxy if _process_proxy is not None else getproxies().get("https")
        if (not isinstance(url, str) or len(url) > 4096 or
                not re.fullmatch(r"http://(?:\[[a-f0-9:.]+\]|[a-z0-9.-]+)(?::[0-9]{1,5})?/?",
                                 url, re.ASCII | re.IGNORECASE)):
            return None
        route = urlsplit(url)
        host = route.hostname
        if not host or route.port == 0:
            return None
        if ":" in host:
            ipaddress.IPv6Address(host)
        elif len(host) > 253 or not all(_labels.fullmatch(label) for label in host.removesuffix(".").split(".")):
            return None
        elif host.removesuffix(".").split(".")[-1].isdigit():
            ipaddress.IPv4Address(host.removesuffix("."))
        return host, route.port or 80
    except (OSError, ValueError):
        return None


def _proxy_connection(context, destination=PROVIDER, timeout=PROXY_TIMEOUT):
    endpoint = _proxy_endpoint(destination)
    if endpoint is None:
        return None
    connection = http.client.HTTPSConnection(*endpoint, timeout=timeout, context=context)
    connection.set_tunnel(destination, 443, headers={"Host": destination + ":443"})
    return connection


def desktop_feed_proxy(destination, context, timeout):
    if not _desktop_proxy_enabled:
        return None
    return _proxy_connection(context, destination, timeout)


def enable_desktop_proxy_fallback():
    """Enable the resolver-only fallback in the desktop launcher service."""
    global _desktop_proxy_enabled, _process_proxy, _process_bypass
    _process_proxy = os.environ.pop("APPA_RESOLVER_PROXY", None)
    _process_bypass = os.environ.pop("APPA_RESOLVER_BYPASS", "")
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


def _decode_dns_response(status, media, data):
    if status in (429, 502, 503, 504):
        raise ResolverOutage("Protective DNS provider is temporarily unavailable")
    if status != 200 or media.partition(";")[0].strip().lower() != "application/dns-json":
        raise ValueError("Invalid DNS response")
    if len(data) > MAX_BODY:
        raise ValueError("DNS response limit")
    return json.loads(data)


def _openssl_wire(name, qtype):
    conn = _resolver_connection()
    try:
        conn.request("GET", f"/dns-query?name={name}&type={qtype}",
                     headers={"Accept": "application/dns-json"})
        res = conn.getresponse()
        data = res.read(MAX_BODY + 1) if res.status == 200 else b""
        return _decode_dns_response(res.status, res.getheader("Content-Type", ""), data)
    finally:
        conn.close()


def _windows_tls_available():
    return os.name == "nt" and _desktop_proxy_enabled


def _windows_wire(name, qtype):
    global _windows_https_until
    from . import win_resolver
    deadline = _lookup_deadline.get()
    timeout = min(6.0, deadline - time.monotonic()) if deadline is not None else 6.0
    try:
        try:
            result = win_resolver.query(name, qtype, proxy=_proxy_endpoint(PROVIDER), timeout=timeout)
        except win_resolver.WinResolverError:
            raise
        except OSError as exc:
            # A backend startup/transport error cannot authorize local mode:
            # this fallback was entered after the original TLS verification failed.
            raise win_resolver.WinResolverError(getattr(exc, "winerror", None) or 0) from exc
        data = _decode_dns_response(*result)
    except Exception:
        with _mutex:
            _windows_https_until = 0.0
        raise
    # This preference only selects an authenticated HTTPS transport; DNS answers
    # must still go through all domain, alias, address and TTL checks each time.
    with _mutex:
        _windows_https_until = time.monotonic() + DIRECT_RETRY
    return data


def _wire(name, qtype):
    if _windows_tls_available():
        with _mutex:
            preferred = time.monotonic() < _windows_https_until
        if preferred:
            return _windows_wire(name, qtype)
    try:
        return _openssl_wire(name, qtype)
    except ssl.SSLError:
        if not _windows_tls_available():
            raise
    return _windows_wire(name, qtype)


class _DnsAnswer(NamedTuple):
    verdict: str
    ttl: int
    terminal: str = ""
    addresses: tuple[str, ...] = ()


def _classify(name, kind, data, *, for_connection=False):
    # A positive answer is evidence of an unlisted domain only when its owner
    # is the question or a member of the authenticated answer's CNAME chain.
    if not isinstance(data, dict) or data.get("TC") is not False:
        raise ValueError("Incomplete DNS response")
    question = data.get("Question")
    if (not isinstance(question, list) or len(question) != 1 or not isinstance(question[0], dict)
            or type(question[0].get("type")) is not int or question[0]["type"] != kind
            or domain(question[0].get("name")) != name):
        raise ValueError("Mismatched DNS question")
    comments = data.get("Comment", [])
    if isinstance(comments, list) and any(isinstance(s, str) and
            re.match(r"^EDE\((?:15|16|17|18)\):", s) for s in comments):
        return _DnsAnswer("listed", 60)
    if for_connection and (not isinstance(comments, list) or comments):
        # A provider diagnostic may describe filtering, synthesis, or a stale
        # answer. An ambiguous response cannot supply an actual connection IP.
        raise ValueError("Protective DNS returned a diagnostic")
    if type(data.get("Status")) is not int:
        raise ValueError("Missing DNS status")
    if data["Status"] == 3:
        return _DnsAnswer("unknown", 10)
    if data["Status"] != 0:
        return _DnsAnswer("unavailable", 3)
    answers = data.get("Answer", [])
    if not isinstance(answers, list) or len(answers) > 128:
        raise ValueError("Invalid DNS answer set")
    aliases, routes, ttl = {}, {}, 180
    for item in answers:
        if not isinstance(item, dict):
            raise ValueError("Invalid DNS record")
        record_type = item.get("type")
        if for_connection and (type(record_type) is not int or record_type not in (5, kind)):
            raise ValueError("Unexpected address record type")
        if record_type not in (5, kind):
            continue
        owner = domain(item.get("name"))
        record_ttl = item.get("TTL")
        if (not owner or type(record_ttl) is not int or record_ttl < 0
                or (for_connection and record_ttl > 2**31 - 1)):
            raise ValueError("Invalid DNS owner or TTL")
        ttl = min(ttl, record_ttl)
        if record_type == 5:
            target = domain(item.get("data"))
            if not target or owner in aliases:
                raise ValueError("Invalid DNS alias")
            aliases[owner] = target
        else:
            raw_address = item.get("data")
            if for_connection and (not isinstance(raw_address, str) or "%" in raw_address):
                raise ValueError("Invalid address record")
            address = ipaddress.ip_address(raw_address)
            if address.version != (4 if kind == 1 else 6):
                raise ValueError("Invalid DNS address family")
            if address.is_unspecified:
                return _DnsAnswer("listed", min(ttl, 60))
            translated = nat64_ipv4(address)
            if translated is not None and (address.scope_id is not None or not translated.is_global
                                           or translated.is_multicast or translated.is_reserved):
                return _DnsAnswer("unclassified", min(ttl, 30))
            if not address.is_global or address.is_multicast:
                return _DnsAnswer("unclassified", min(ttl, 30))
            if for_connection:
                require_public(address.compressed)
            routes.setdefault(owner, []).append(address)
    seen = set()
    owner = name
    while owner in aliases:
        if phish_hosts.is_listed(owner):
            return _DnsAnswer("phish-host", 0)
        if is_ad(owner):
            return _DnsAnswer("ad", min(ttl, 180))
        if owner in seen or owner in routes:
            raise ValueError("Ambiguous DNS alias")
        seen.add(owner)
        owner = aliases[owner]
    if phish_hosts.is_listed(owner):
        return _DnsAnswer("phish-host", 0)
    if is_ad(owner):
        return _DnsAnswer("ad", min(ttl, 180))
    if for_connection and (set(aliases) != seen or set(routes) - {owner}):
        raise ValueError("Unrelated records in the protective DNS answer")
    if owner not in routes:
        return _DnsAnswer("no_data", ttl, owner)
    peers = routes[owner]
    listed_count = sum(is_threat_ip(peer) for peer in peers)
    if listed_count and (for_connection or listed_count == len(peers)
                         or any(nat64_ipv4(peer) is not None for peer in peers)):
        return _DnsAnswer("ip-listed", min(ttl, 60))
    addresses = tuple(dict.fromkeys(peer.compressed for peer in peers)) if for_connection else ()
    return _DnsAnswer("unlisted", ttl, owner, addresses)


def _answer(name, kind, data):
    answer = _classify(name, kind, data)
    return answer.verdict, answer.ttl


def desktop_public_addresses(host):
    """One-shot numeric peers from the desktop's authenticated protective resolver."""
    name = domain(host)
    if not _desktop_proxy_enabled or not name or is_ad(name) or phish_hosts.is_listed(name):
        raise ValueError("Protective DNS cannot supply this destination")

    addresses = []
    terminal = None
    try:
        for kind, label in ((1, "A"), (28, "AAAA")):
            answer = _classify(name, kind, _wire(name, label), for_connection=True)
            if answer.verdict not in ("unlisted", "no_data"):
                raise ValueError("Protective DNS denied the destination")
            if terminal is not None and terminal != answer.terminal:
                raise ValueError("Inconsistent protective DNS aliases")
            terminal = answer.terminal
            addresses.extend(answer.addresses)
    except (OSError, http.client.HTTPException, TypeError, RecursionError) as exc:
        raise ValueError("Protective DNS could not verify both address families") from exc
    if not addresses:
        raise ValueError("Protective DNS returned no public addresses")
    return tuple(addresses)


class ResolverOutage(OSError):
    pass


def is_transport_outage(exc):
    # Certificate/protocol failures, malformed HTTP, proxy authentication errors
    # and error responses other than the explicit temporary statuses stay denied.
    if isinstance(exc, (ssl.SSLError, http.client.HTTPException)):
        return False
    if isinstance(exc, (ResolverOutage, socket.gaierror, TimeoutError, ConnectionError)):
        return True
    return isinstance(exc, OSError) and exc.errno in {
        errno.ENETDOWN, errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ETIMEDOUT,
        10050, 10051, 10060, 10065
    }


def _lookup(name, *, desktop=False):
    deadline = _lookup_deadline.set(time.monotonic() + 16.0)
    try:
        result, ttl = _answer(name, 1, _wire(name, "A"))
        if result == "no_data":
            result, ttl = _answer(name, 28, _wire(name, "AAAA"))
        if desktop and result == "unavailable":
            return "resolver-invalid", 3
        return ("unknown", 10) if result == "no_data" else (result, ttl)
    except (ValueError, TypeError, RecursionError, OSError, http.client.HTTPException) as exc:
        if not desktop:
            return "unavailable", 3
        if _windows_tls_available():
            from .win_resolver import WinResolverError
            if isinstance(exc, WinResolverError):
                return exc.verdict, 3
        if isinstance(exc, ssl.SSLError):
            return "resolver-tls", 3
        if is_transport_outage(exc):
            return "resolver-offline", 3
        return "resolver-invalid", 3
    finally:
        _lookup_deadline.reset(deadline)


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
        result, ttl = _lookup(name, desktop=_desktop_proxy_enabled)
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


def _desktop_verdict(host, local_protection):
    result = verdict(host)
    if result != "resolver-offline" or not local_protection:
        return result
    # Recheck the active local generations for each offline decision. The Chromium
    # controller checks the full URL, and CONNECT separately validates numeric peers.
    from . import net_lists, path_threats
    if (path_threats.current() is None or not phish_hosts.active_rules()
            or not net_lists.active_peer_rules()):
        return "path-unavailable"
    if phish_hosts.is_listed(host):
        return "phish-host"
    if is_ad(host):
        return "ad"
    return "local-only"


def require_unlisted(host, error_type, *, desktop_local=False):
    result = _desktop_verdict(host, desktop_local)
    if result != "unlisted" and not (desktop_local and result == "local-only"):
        message = {
            "phish-host": phish_hosts.MESSAGE,
            "listed": "Site blocked by the phishing or malware domain service.",
            "ad": "Appa blocked an advertising or tracking host.",
            "ip-listed": "Appa blocked a network address on its threat list.",
            "unknown": "The protective resolver did not find this domain.",
            "unclassified": "This destination has no checkable public domain name.",
            "unavailable": "Website protection is temporarily unavailable.",
            "resolver-offline": "Website protection is temporarily unavailable.",
            "resolver-tls": "The secure connection to the site protection service could not be verified.",
            "resolver-invalid": "The site protection service did not provide a usable DNS response.",
            "path-unavailable": "Appa could not refresh local site protection.",
        }.get(result, "Windows could not establish a verified connection to the site protection service.")
        raise error_type(message)


def verdict_record(value, *, local_protection=False):
    result = _desktop_verdict(value, local_protection)
    if result in ("local-only", "path-unavailable"):
        return {"verdict": result, "max_age": 0}
    name = domain(value)
    if result == "ad" and name and is_ad(name):
        return {"verdict": result, "max_age": 180}
    with _mutex:
        entry = _cache.get(name)
        remaining = max(0, int(entry[0] - time.monotonic())) if entry and entry[1] == result else 0
    return {"verdict": result, "max_age": remaining}
