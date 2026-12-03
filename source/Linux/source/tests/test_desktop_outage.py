"""Paired desktop service, navigation callbacks and CONNECT with local transport fixtures.

Run with Python -IB test_desktop_outage.py /path/to/runtime/app.
No connection leaves loopback. Google and YouTube are inputs, not live test sites.
"""
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
import http.client
import ipaddress
from pathlib import Path
import queue
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch

APP = Path(sys.argv.pop(1)).resolve(strict=True)
sys.path.insert(0, str(APP))
if sys.argv[1:2] == ["--controller-dir"]:
    del sys.argv[1]
    sys.path.insert(0, str(Path(sys.argv.pop(1)).resolve(strict=True)))
from desktop_browser import Browser
from desktop_policy import WebGuard
from engine import browser_proxy
from engine.appa import net_lists, path_threats, phish_hosts, threat_dns
from engine.config import Config
from server import AppaServer

SITES = ("www.google.com", "www.youtube.com")
PEER = "8.8.8.8"
BAD_PEER = "8.8.4.4"
BAD_ORIGIN = "reported.example.org"
BAD_PATH = "https://www.google.com/reported-fixture"
AD = "securepubads.g.doubleclick.net"


class Outage(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        enter = self.stack.enter_context
        state = Path(enter(tempfile.TemporaryDirectory()))
        owner = secrets.token_urlsafe(48)
        service = AppaServer(("127.0.0.1", 0), Config(host="127.0.0.1", port=0,
            allowed_hosts=("127.0.0.1",), state_dir=str(state), access_token=owner), serve_static=False)
        self.stack.callback(service.server_close)
        self.proxy = service.browser_proxy = browser_proxy.BrowserProxy()
        session = service.authority.pair(owner, owner, "Appa desktop outage test", "search")
        service.native_browser_session_id = session["session"]["session_id"]
        thread = threading.Thread(target=service.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
        thread.start()
        self.stack.callback(thread.join, 2)
        self.stack.callback(service.shutdown)
        settings = {"origin": f"http://127.0.0.1:{service.server_port}",
                    "session_token": session["token"], "csrf_token": session["csrf_token"], "site_profile": ""}
        self.guard = WebGuard(settings)
        self.browser = Browser.__new__(Browser)
        self.browser.init_tabs()
        self.browser.s = settings
        self.browser.guard = self.guard
        self.browser.foreground = self.browser.resources = enter(ThreadPoolExecutor(2))
        self.browser.pending = 0
        self.browser.events = queue.Queue()
        self.browser.cef_started = True
        self.browser.last_state = None
        self.sent = []
        self.browser.send = lambda kind, **payload: self.sent.append((kind, payload))

        stamp = int(time.time())
        hashes = {sha256(str(i).encode()).digest() for i in range(100)}
        hashes.add(path_threats.url_key(BAD_PATH))
        snapshot = path_threats.Snapshot(stamp, b"".join(sorted(hashes)))
        store = path_threats.PathProtection()
        store.snapshot = snapshot
        enter(patch.object(path_threats, "_store", store))
        enter(patch.object(path_threats, "_writer", False))
        enter(patch.object(phish_hosts, "_active", (stamp, {sha256(BAD_ORIGIN.encode()).digest()})))
        enter(patch.object(net_lists, "_peers", (stamp, {ipaddress.ip_address(BAD_PEER)})))
        enter(patch.object(threat_dns, "_cache", OrderedDict()))
        enter(patch.object(threat_dns, "_pending", {}))
        enter(patch.object(threat_dns, "_desktop_proxy_enabled", True))
        enter(patch.object(threat_dns, "_proxy_connection", return_value=None))
        self.wire = enter(patch.object(http.client.HTTPSConnection, "connect",
                                      side_effect=TimeoutError("protective resolver offline")))
        self.records = {name: PEER for name in SITES}
        self.records.update({"blocked-peer.example.org": BAD_PEER, "local-peer.example.org": "127.0.0.1"})
        real_dns = socket.getaddrinfo
        def fixture_dns(host, port, *args, **kwargs):
            if host == "127.0.0.1":
                return real_dns(host, port, *args, **kwargs)
            if host not in self.records or port != 443:
                raise socket.gaierror(socket.EAI_NONAME, "no fixture record")
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (self.records[host], port))]
        enter(patch.object(socket, "getaddrinfo", side_effect=fixture_dns))
        self.remote_attempts = []
        self.socket_pairs = []
        pairs, attempts = self.socket_pairs, self.remote_attempts
        fixture = self
        class OriginSocket(socket.socket):
            def connect(self, target):
                attempts.append(target)
                if target != (PEER, 443):
                    raise AssertionError("Unexpected numeric destination: " + str(target))
                self.approved = target
                # Fixture replaces only the OS destination of this test socket.
                super().connect(fixture.listener.getsockname())
                peer, _ = fixture.listener.accept()
                peer.settimeout(4)
                pairs.append(peer)
                fixture.stack.callback(peer.close)

            def getpeername(self):
                return self.approved

        self.listener = enter(socket.socket())
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.listener.settimeout(4)
        enter(patch.object(browser_proxy, "socket", types.SimpleNamespace(
            AF_INET=socket.AF_INET, AF_INET6=socket.AF_INET6, SOCK_STREAM=socket.SOCK_STREAM,
            SHUT_RDWR=socket.SHUT_RDWR, socket=OriginSocket)))
        self.directory = state

    def decide(self, message):
        self.browser.handle(message)
        self.browser.handle(self.browser.events.get(timeout=5))

    def set_protection(self, enabled):
        self.assertEqual(self.guard.local("/api/live-web-local-protection", {"enabled": enabled}, 1024, 3),
                         {"enabled": enabled})

    def protection_button(self, enable):
        action = self.browser.state()["protectionAction"]
        self.assertEqual(action["enable"], enable)
        return dict(type="uiAction", action="go", url=action["url"], tab=self.browser.active.id)

    def connect(self, host, auth=True):
        client = self.stack.enter_context(socket.create_connection(self.proxy.server.server_address, timeout=4))
        lines = [f"CONNECT {host}:443 HTTP/1.1", f"Host: {host}:443"]
        if auth:
            lines.append("Proxy-Authorization: " + self.proxy.authorization)
        client.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        response = b""
        while b"\r\n\r\n" not in response and len(response) < 8192:
            chunk = client.recv(1024)
            if not chunk:
                break
            response += chunk
        return int(response.split(b" ", 2)[1]), client

    def test_google_and_youtube_pass_paired_preflight_resource_callback_and_proxy(self):
        self.decide(dict(type="uiAction", action="go", url="https://www.google.com/", tab=1))
        self.assertEqual(self.browser.active.blocked["verdict"], "resolver-offline")
        self.assertEqual(self.connect(SITES[0])[0], 403)
        self.assertFalse(self.remote_attempts)
        for ident, host in enumerate(SITES, start=1):
            with self.subTest(host=host):
                url = "https://" + host + "/"
                self.sent.clear()
                if ident == 1:
                    self.decide(self.protection_button(True))
                else:
                    self.decide(dict(type="uiAction", action="go", url=url, tab=1))
                self.assertTrue(any(k == "navigate" and m["url"] == url for k, m in self.sent))
                self.decide(dict(type="request", resourceType="mainFrame", url=url, tab=1, id=ident))
                self.assertIn(("decision", {"tab": 1, "id": ident, "allow": True}), self.sent)
                status, client = self.connect(host)
                self.assertEqual(status, 200)
                peer = self.socket_pairs[-1]
                client.sendall(b"fixture")
                self.assertEqual(peer.recv(7), b"fixture")
                peer.sendall(b"ok")
                self.assertEqual(client.recv(2), b"ok")
                navigation = next(m for k, m in self.sent if k == "navigate" and m["url"] == url)
                self.browser.handle(dict(type="finished", tab=1, id=navigation["id"], ok=True, url=url))
                self.assertEqual(self.browser.active.last_opened, url)
                self.assertIsNone(self.browser.active.blocked)
        self.assertGreaterEqual(self.wire.call_count, 1)
        self.assertEqual(self.remote_attempts, [(PEER, 443)] * 2)
        self.browser.handle(dict(type="uiAction", action="tools", tab=1))
        self.browser.handle(self.protection_button(False))
        self.assertEqual(self.connect(SITES[-1])[0], 403)

    def test_protection_button_is_bound_to_the_visible_tab_and_consumed(self):
        self.decide(dict(type="uiAction", action="go", url="https://www.google.com/", tab=1))
        original = self.protection_button(True)
        self.browser.handle(dict(type="uiAction", action="new-tab", tab=1))
        self.browser.handle(original)
        self.assertFalse(self.proxy.local_protection.is_set())
        self.browser.handle(dict(type="uiAction", action="select-tab", tab=1))
        self.browser.handle(original)
        self.assertFalse(self.proxy.local_protection.is_set())
        fresh = self.protection_button(True)
        self.assertNotEqual(fresh["url"], original["url"])
        self.decide(fresh)
        self.assertTrue(self.proxy.local_protection.is_set())
        self.browser.handle(dict(type="uiAction", action="tools", tab=1))
        restore = self.protection_button(False)
        self.browser.handle(restore)
        self.assertFalse(self.proxy.local_protection.is_set())
        self.browser.handle(fresh)
        self.assertFalse(self.proxy.local_protection.is_set())
        self.assertFalse(self.remote_attempts)

    def test_bad_url_hosts_and_numeric_peers_stay_blocked(self):
        self.set_protection(True)
        for url in (BAD_PATH, "https://" + BAD_ORIGIN + "/", "https://" + AD + "/"):
            with self.subTest(url=url):
                self.sent.clear()
                self.decide(dict(type="uiAction", action="go", url=url, tab=1))
                self.assertIsNotNone(self.browser.active.blocked)
                self.assertFalse(any(kind == "navigate" for kind, _ in self.sent))
        for host in (BAD_ORIGIN, AD, "blocked-peer.example.org", "local-peer.example.org", "unknown.example.org"):
            with self.subTest(host=host):
                status, _ = self.connect(host)
                self.assertEqual(status, 403)
        self.assertEqual(self.connect(SITES[0], auth=False)[0], 407)
        self.assertEqual(self.remote_attempts, [])

    def test_unreachable_local_policy_service_stays_blocked(self):
        # The actual local server rejects unauthenticated policy responses.
        self.set_protection(True)
        self.guard.headers["Cookie"] = "appa_session=invalid"
        self.decide(dict(type="uiAction", action="go", url="https://" + SITES[0] + "/", tab=1))
        self.assertIsNotNone(self.browser.active.blocked)
        self.assertFalse(any(kind == "navigate" for kind, _ in self.sent))
        self.assertEqual(self.remote_attempts, [])

    def test_session_opt_in_cannot_authorize_a_guarded_reader(self):
        from engine.appa.network import BanappPolicyError, resolve_public_host
        self.set_protection(True)
        with self.assertRaises(BanappPolicyError):
            resolve_public_host("www.youtube.com", 443)
        self.assertEqual(self.remote_attempts, [])

    def test_stale_url_snapshot_blocks_after_opt_in(self):
        self.set_protection(True)
        snap = path_threats._store.snapshot
        path_threats._store.snapshot = path_threats.Snapshot(
            int(time.time()) - path_threats.MAX_AGE - 1, snap.packed)
        self.decide(dict(type="uiAction", action="go", url="https://www.youtube.com/", tab=1))
        self.assertEqual(self.browser.active.blocked["verdict"], "path-unavailable")
        self.assertEqual(self.connect("www.youtube.com")[0], 403)
        self.assertEqual(self.remote_attempts, [])

    def test_opt_in_never_substitutes_for_tls_or_an_authoritative_dns_response(self):
        self.set_protection(True)
        self.wire.side_effect = ssl.SSLCertVerificationError("untrusted test resolver")
        self.decide(dict(type="uiAction", action="go", url="https://www.google.com/", tab=1))
        self.assertIsNotNone(self.browser.active.blocked)
        self.assertNotEqual(self.browser.active.blocked["verdict"], "resolver-offline")
        self.assertEqual(self.connect("www.google.com")[0], 403)
        for suffix, status, records in (("absent", 3, []), ("reported", 0, ["0.0.0.0"])):
            host = suffix + ".example.org"
            self.records[host] = PEER
            packet = {"TC": False, "Status": status, "Question": [{"name": host, "type": 1}],
                      "Answer": [{"type": 1, "name": host, "data": ip, "TTL": 60} for ip in records]}
            with self.subTest(host=host), patch.object(threat_dns, "_wire", return_value=packet):
                self.decide(dict(type="uiAction", action="go", url="https://" + host + "/", tab=1))
                self.assertIsNotNone(self.browser.active.blocked)
                self.assertEqual(self.connect(host)[0], 403)
        self.assertEqual(self.remote_attempts, [])

    @unittest.skipUnless(shutil.which("openssl"), "Local TLS fixture needs OpenSSL")
    def test_browser_keeps_tls_hostname_validation_through_outage_tunnel(self):
        self.set_protection(True)
        cert, key = self.directory / "fixture.pem", self.directory / "fixture.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=Appa offline fixture", "-addext", "subjectAltName=DNS:fixture.example.org",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert, key)
        trust = ssl.create_default_context(cafile=str(cert))
        self.records["fixture.example.org"] = PEER
        for expected_name in ("fixture.example.org", "wrong.example.org"):
            status, client = self.connect("fixture.example.org")
            self.assertEqual(status, 200)
            origin = self.socket_pairs[-1]
            def reply():
                try:
                    with server.wrap_socket(origin, server_side=True) as tls:
                        if tls.recv(4) == b"ping":
                            tls.sendall(b"pong")
                except ssl.SSLError:
                    pass
            with ThreadPoolExecutor(1) as worker:
                task = worker.submit(reply)
                if expected_name == "fixture.example.org":
                    with trust.wrap_socket(client, server_hostname=expected_name) as tls:
                        tls.sendall(b"ping")
                        self.assertEqual(tls.recv(4), b"pong")
                else:
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        trust.wrap_socket(client, server_hostname=expected_name)
                task.result(timeout=5)


if __name__ == "__main__":
    unittest.main()
