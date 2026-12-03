"""Bounded public-network CONNECT transport for native desktop web engines.

TLS remains end to end: this proxy never terminates it or installs certificates.
Only explicit HTTP CONNECT requests reach validated, numerically pinned public
addresses. Browser configuration/coverage is a separate platform acceptance gate.
"""
from __future__ import annotations

import ipaddress
import base64
import hmac
from itertools import zip_longest
import select
import socket
import socketserver
import secrets
import threading
import time

from .appa import threat_dns
from .appa.network import BanappPolicyError, resolve_public_host
from .connection_admission import AdmissionError, ExclusiveWindowsListener, ConnectionAdmission, http_head

MAX_HEADER = 16384
MAX_TUNNEL_BYTES = 512 * 1024 * 1024
MAX_TUNNEL_SECONDS = 900
IDLE_SECONDS = 90


class ProxyPolicyError(ValueError):
    pass


def connect_target(value: str) -> tuple[str, int]:
    if not isinstance(value, str) or not value or len(value) > 512:
        raise ProxyPolicyError("Invalid CONNECT destination")
    if any(ord(c) <= 32 or ord(c) >= 127 for c in value) or any(c in value for c in "/\\?#@%"):
        raise ProxyPolicyError("Invalid CONNECT destination")
    if value.startswith("["):
        end = value.find("]")
        if end < 0 or value[end + 1:end + 2] != ":":
            raise ProxyPolicyError("An explicit port is required")
        host, raw_port = value[1:end], value[end + 2:]
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ProxyPolicyError("Invalid IPv6 destination") from exc
    else:
        if value.count(":") != 1:
            raise ProxyPolicyError("An explicit destination port is required")
        host, raw_port = value.rsplit(":", 1)
        if not host or len(host) > 253 or host.startswith(".") or ".." in host:
            raise ProxyPolicyError("Invalid destination host")
        if any(not (c.isalnum() or c in ".-") for c in host):
            raise ProxyPolicyError("Invalid destination host")
    if not raw_port.isdigit() or not 1 <= int(raw_port) <= 65535:
        raise ProxyPolicyError("Invalid destination port")
    # Preserve useful custom HTTPS ports; the renderer still verifies TLS and
    # decides supported URL schemes. Every address must be globally routable.
    return host.lower().rstrip("."), int(raw_port)


def public_addresses(host: str, port: int, *, desktop_local=False) -> list[str]:
    addresses = resolve_public_host(host, port, temporary_dns_fallback=threat_dns.desktop_public_addresses,
                                    desktop_local=desktop_local)
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global or ip.is_multicast:
            raise ProxyPolicyError("Destination is not public")
        if getattr(ip, "ipv4_mapped", None) is not None:
            mapped = ip.ipv4_mapped
            if not mapped.is_global or mapped.is_multicast:
                raise ProxyPolicyError("Mapped destination is not public")
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.teredo is not None or ip.sixtofour is not None:
                raise ProxyPolicyError("Transition address is not a direct public route")
            if ip in ipaddress.ip_network("64:ff9b::/96"):
                mapped = ipaddress.IPv4Address(int(ip) & 0xffffffff)
                if not mapped.is_global or mapped.is_multicast:
                    raise ProxyPolicyError("Translated destination is not public")
    return addresses


def dial_public(host: str, port: int, *, timeout: float = 8.0, desktop_local=False):
    addresses = public_addresses(host, port, desktop_local=True) if desktop_local else public_addresses(host, port)
    # A long DNS answer must not fill every slot with one address family.
    v4 = [address for address in addresses if ":" not in address]
    v6 = [address for address in addresses if ":" in address]
    families = (v6, v4) if addresses and ":" in addresses[0] else (v4, v6)
    candidates = [ip for pair in zip_longest(*families) for ip in pair if ip is not None][:8]
    last = None
    deadline = time.monotonic() + timeout
    for index, address in enumerate(candidates):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        stream = None
        try:
            stream = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM)
            # A stalled first address must leave time to try the other approved peers.
            stream.settimeout(remaining / (len(candidates) - index))
            # Numeric address: no second DNS resolution occurs at connection.
            stream.connect((address, port))
            actual = ipaddress.ip_address(stream.getpeername()[0])
            if actual != ipaddress.ip_address(address):
                raise ProxyPolicyError("Connected peer did not match the approved address")
            stream.settimeout(timeout)
            return stream
        except (OSError, ProxyPolicyError) as exc:
            last = exc
            if stream is not None:
                stream.close()
    raise ProxyPolicyError("Public destination could not be connected") from last


class _Server(ExclusiveWindowsListener, socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = False
    block_on_close = False

    def __init__(self, owner):
        self.owner = owner
        self.prefaces = {}
        super().__init__(("127.0.0.1", 0), _Handler)
        self.admission = ConnectionAdmission(self.inspect_request, self.authenticated_request,
            byte_limit=MAX_HEADER + 2048, timeout=1.0, per_peer=8)

    def process_request(self, request, address):
        self.admission.submit(request, address)

    def inspect_request(self, data, _address):
        head = http_head(data, maximum=MAX_HEADER)
        if head is None:
            return None
        if head.method != "CONNECT":
            raise AdmissionError(403, "connect_required", "Only CONNECT is supported")
        if head.one("Content-Length") or head.one("Transfer-Encoding") or head.one("Expect"):
            raise AdmissionError(403, "invalid_request", "CONNECT cannot carry an HTTP body")
        credential = head.one("Proxy-Authorization")
        if not hmac.compare_digest(credential, self.owner.authorization):
            raise AdmissionError(407, "proxy_authentication_required", "Browser proxy authentication is required",
                headers=(("Proxy-Authenticate", 'Basic realm="Appa local browser", charset="UTF-8"'),))
        # No DNS lookup, target connection, or tunnel slot occurs before this
        # per-engine credential has been validated.
        return connect_target(head.target), head.end

    def authenticated_request(self, request, address, data, context):
        if not self.owner.slots.acquire(blocking=False):
            request.close()
            return
        self.prefaces[request] = (data, context)
        try:
            super().process_request(request, address)
        except BaseException:
            self.prefaces.pop(request, None)
            self.owner.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.prefaces.pop(request, None)
            self.owner.slots.release()

    def server_close(self):
        self.admission.close()
        super().server_close()

    def handle_error(self, request, client_address):
        # Never write visited hostnames, URLs, or TLS bytes to process logs.
        pass


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        owner = self.server.owner
        client = self.request
        remote = None
        committed = False
        owner.track(client)
        try:
            client.settimeout(8)
            data, ((host, port), end) = self.server.prefaces.pop(client)
            remainder = data[end:]
            if owner.local_protection.is_set():
                remote = dial_public(host, port, desktop_local=True)
            else:
                remote = dial_public(host, port)
            owner.track(remote)
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            committed = True
            if remainder:
                remote.sendall(remainder)
            count = len(remainder)
            started = active = time.monotonic()
            while not owner.stopped.is_set():
                now = time.monotonic()
                if now - started > MAX_TUNNEL_SECONDS or now - active > IDLE_SECONDS:
                    break
                ready, _, _ = select.select([client, remote], [], [], 1)
                for current in ready:
                    data = current.recv(65536)
                    if not data:
                        return
                    count += len(data)
                    if count > MAX_TUNNEL_BYTES:
                        return
                    target = remote if current is client else client
                    target.sendall(data)
                    active = time.monotonic()
        except (OSError, ValueError, UnicodeError, BanappPolicyError):
            if not committed:
                try:
                    client.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                except OSError:
                    pass
        finally:
            for stream in (client, remote):
                if stream is not None:
                    owner.untrack(stream)
                    stream.close()


class BrowserProxy:
    def __init__(self):
        self.stopped = threading.Event()
        self.local_protection = threading.Event()
        self.username = "appa"
        self.password = secrets.token_urlsafe(32)
        self.authorization = "Basic " + base64.b64encode((self.username + ":" + self.password).encode("ascii")).decode("ascii")
        self.slots = threading.BoundedSemaphore(48)
        self.lock = threading.Lock()
        self.connections = set()
        self.server = _Server(self)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .1}, daemon=True)
        self.thread.start()

    def track(self, stream):
        with self.lock:
            if self.stopped.is_set():
                stream.close()
                raise OSError("Proxy closed")
            self.connections.add(stream)

    def untrack(self, stream):
        with self.lock:
            self.connections.discard(stream)

    def info(self):
        return {"enabled": not self.stopped.is_set(),
                "proxy_url": f"http://127.0.0.1:{self.server.server_address[1]}",
                "proxy_username": self.username, "proxy_password": self.password,
                "mode": "public_https", "tls_interception": False,
                "dns_pinned_per_connection": True,
                "limits": {"connections": 48, "tunnel_bytes": MAX_TUNNEL_BYTES,
                           "tunnel_seconds": MAX_TUNNEL_SECONDS},
                "coverage": "HTTP CONNECT traffic routed by the configured native browser engine; engine bypass prevention requires platform verification"}

    def close(self):
        if self.stopped.is_set():
            return
        self.stopped.set()
        with self.lock:
            for stream in tuple(self.connections):
                try:
                    stream.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                stream.close()
            self.connections.clear()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.password = self.authorization = ""
