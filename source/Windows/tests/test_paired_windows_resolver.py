"""Exercise the packaged Appa HTTP service and WebGuard with controlled TLS/DNS outcomes.

Run python -IB test_paired_windows_resolver.py /path/to/runtime/app [-v].
An optional --baseline runs just the pre-fix screenshot control against the .5 archive.
"""
from collections import OrderedDict
from contextlib import ExitStack
from hashlib import sha256
import http.client
import importlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

APP = Path(sys.argv.pop(1)).resolve(strict=True)
BASELINE = "--baseline" in sys.argv
if BASELINE:
    sys.argv.remove("--baseline")
sys.path.insert(0, str(APP))
from desktop_policy import WebGuard
from engine import browser_proxy
from engine.appa import net_lists, network, path_threats, phish_hosts, threat_dns
from engine.config import Config
from engine.connection_admission import ExclusiveWindowsListener
from server import AppaServer


SITES = ("google.com", "www.youtube.com")
BAD_HOST = "phish.fixture.example.org"
BAD_PAGE = "https://google.com/reported-fixture"
BAD_IP = "1.1.1.1"
FRESH_IP = "8.8.8.8"


def dns_reply(name, qtype, address=FRESH_IP):
    kind = {"A": 1, "AAAA": 28}[qtype]
    data = {"TC": False, "Status": 0, "Question": [{"name": name, "type": kind}],
            "Answer": [{"name": name, "type": kind, "TTL": 45, "data": address}]}
    return 200, "application/dns-json", json.dumps(data).encode()


class PairedWindowsResolver(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        enter = self.stack.enter_context
        if os.name != "nt":
            # The shipped Winsock-only socket option has no Unix equivalent;
            # use a private ephemeral loopback port with the actual HTTP server.
            def bind(server):
                server.allow_reuse_address = server.allow_reuse_port = False
                return super(ExclusiveWindowsListener, server).server_bind()
            enter(patch.object(ExclusiveWindowsListener, "server_bind", bind))
        state = enter(tempfile.TemporaryDirectory())
        owner = secrets.token_urlsafe(48)
        service = AppaServer(("127.0.0.1", 0), Config(host="127.0.0.1", port=0,
            allowed_hosts=("127.0.0.1",), state_dir=state, access_token=owner), serve_static=False)
        self.stack.callback(service.server_close)
        service.browser_proxy = browser_proxy.BrowserProxy()
        paired = service.authority.pair(owner, owner, "Appa transport fixture", "search")
        service.native_browser_session_id = paired["session"]["session_id"]
        thread = threading.Thread(target=service.serve_forever, kwargs={"poll_interval":0.02}, daemon=True)
        thread.start()
        self.stack.callback(thread.join, 2)
        self.stack.callback(service.shutdown)
        settings = {"origin":f"http://127.0.0.1:{service.server_port}", "session_token":paired["token"],
                    "csrf_token":paired["csrf_token"], "site_profile":""}
        self.guard = WebGuard(settings)
        stamp = int(time.time())
        keys = {sha256(str(n).encode()).digest() for n in range(100)}
        keys.add(path_threats.url_key(BAD_PAGE))
        store = path_threats.PathProtection()
        store.snapshot = path_threats.Snapshot(stamp, b"".join(sorted(keys)))
        enter(patch.object(path_threats, "_store", store))
        enter(patch.object(path_threats, "_writer", False))
        enter(patch.object(phish_hosts, "_active", (stamp,{sha256(BAD_HOST.encode()).digest()})))
        enter(patch.object(net_lists, "_peers", (stamp, {ipaddress.ip_address(BAD_IP)})))
        enter(patch.object(threat_dns, "_cache", OrderedDict()))
        enter(patch.object(threat_dns, "_desktop_proxy_enabled", True))
        enter(patch.object(threat_dns, "_direct_retry_at", 0))
        if not BASELINE:
            enter(patch.object(threat_dns, "_windows_https_until", 0))
        self.python_tls = enter(patch.object(http.client.HTTPSConnection, "connect",
            side_effect=ssl.SSLCertVerificationError("simulated Windows Python certificate failure")))
        self.proxy = enter(patch.object(threat_dns, "_proxy_connection", return_value=None))
        enter(patch.object(threat_dns, "getproxies", return_value={}))
        enter(patch.object(threat_dns, "proxy_bypass", return_value=False))
        original_dns = socket.getaddrinfo
        def only_loopback(name, *args, **kw):
            if name != "127.0.0.1":
                raise AssertionError(f"External lookup attempted: {name}")
            return original_dns(name, *args, **kw)
        enter(patch.object(socket, "getaddrinfo", side_effect=only_loopback))

    def install_native(self):
        mod = importlib.import_module("engine.appa.win_resolver")
        enabled = self.stack.enter_context(patch.object(threat_dns, "_windows_tls_available", return_value=True))
        native = self.stack.enter_context(patch.object(mod, "query", side_effect=lambda name, kind, *args, **kw: dns_reply(name, kind)))
        return mod, enabled, native

    def check(self, host):
        return self.guard.check(f"https://{host}/", "mainFrame")

    def reset_caches(self):
        self.guard.hosts.clear()
        threat_dns._cache.clear()

    @unittest.skipUnless(BASELINE, "pre-fix control only")
    def test_baseline_reproduces_resolver_tls_for_both_origins(self):
        for site in SITES:
            self.assertEqual(self.check(site), "resolver-tls")
        self.assertEqual(self.python_tls.call_count, len(SITES))

    @unittest.skipIf(BASELINE, "requires fixed Windows transport")
    def test_verified_native_response_recovers_each_paired_main_frame(self):
        _, _, native = self.install_native()
        self.assertFalse(self.guard.local_protection)
        for site in SITES:
            with self.subTest(site=site):
                self.assertEqual(self.check(site), "unlisted")
                self.assertEqual(self.guard.local("/api/site-verdict", {"host":site}, 1024, 3)["verdict"], "unlisted")
        self.assertEqual([call.args[:2] for call in native.call_args_list], [(s, "A") for s in SITES])
        self.assertEqual(self.python_tls.call_count, 1)  # A verified native path is briefly reused.

    @unittest.skipIf(BASELINE, "requires fixed Windows transport")
    def test_local_blocks_run_before_native_and_native_answers_remain_filtered(self):
        _, _, native = self.install_native()
        self.assertEqual(self.guard.check(BAD_PAGE, "mainFrame"), "url-listed")
        self.assertEqual(self.check(BAD_HOST), "phish-host")
        self.assertEqual(self.check("securepubads.g.doubleclick.net"), "ad")
        native.assert_not_called()
        for site, answer, verdict in ((SITES[0],"0.0.0.0","listed"),(SITES[1],BAD_IP,"ip-listed"),
                                      ("private.fixture.example.org","127.0.0.1","unclassified")):
            with self.subTest(site=site):
                native.side_effect = lambda host, kind, *a, **kw: dns_reply(host, kind, answer)
                self.assertEqual(self.check(site), verdict)

    @unittest.skipIf(BASELINE, "requires fixed Windows transport")
    def test_python_authoritative_denial_never_retries_through_windows(self):
        _, _, native = self.install_native()
        from unittest.mock import Mock
        response = Mock()
        response.status = 200
        response.getheader.return_value = "application/dns-json"
        response.read.return_value = dns_reply(SITES[0], "A", "0.0.0.0")[2]
        with patch.object(threat_dns, "_resolver_connection") as resolver:
            resolver.return_value.getresponse.return_value = response
            self.assertEqual(self.check(SITES[0]), "listed")
        native.assert_not_called()

    @unittest.skipIf(BASELINE, "requires fixed Windows transport")
    def test_failed_native_tls_and_malformed_answers_stay_closed_with_local_mode(self):
        mod, _, native = self.install_native()
        self.assertEqual(self.guard.local("/api/live-web-local-protection", {"enabled":True}, 1024, 3), {"enabled":True})
        for site,code,flags,wanted in ((SITES[0],12175,0,"resolver-win-tls"),
                                       (SITES[1],12175,0x10,"resolver-win-cert-name"),
                                       ("trust.fixture.example.org",12045,0,"resolver-win-cert-authority"),
                                       ("network.fixture.example.org",12029,0,"resolver-win-connect")):
            with self.subTest(site=site, code=code, flags=flags):
                native.side_effect = mod.WinResolverError(code, flags)
                self.assertEqual(self.check(site), wanted)
                self.assertEqual(self.guard.local("/api/site-verdict", {"host":site},1024,3)["verdict"], wanted)
        self.reset_caches()
        native.side_effect = lambda *a, **kw: (200, "application/dns-json", b"not JSON")
        self.assertEqual(self.check(SITES[0]), "resolver-invalid")
        self.reset_caches()
        native.side_effect = lambda *a, **kw: dns_reply("unrelated.fixture.example.org", "A")
        self.assertEqual(self.check(SITES[1]), "resolver-invalid")

    @unittest.skipIf(BASELINE, "requires fixed Windows transport")
    def test_non_windows_and_standalone_readers_do_not_use_native_transport(self):
        mod = importlib.import_module("engine.appa.win_resolver")
        with patch.object(mod,"query",side_effect=AssertionError("Native trust used outside the desktop")) as query:
            if os.name != "nt":
                self.assertFalse(threat_dns._windows_tls_available())
                self.assertEqual(self.check(SITES[0]),"resolver-tls")
            with patch.object(threat_dns, "_desktop_proxy_enabled", False):
                self.assertFalse(threat_dns._windows_tls_available())
                self.assertEqual(threat_dns._lookup(SITES[1]),("unavailable",3))
                with self.assertRaises(network.BanappPolicyError):
                    threat_dns.require_unlisted(SITES[1], network.BanappPolicyError)
            query.assert_not_called()


if __name__ == "__main__":
    unittest.main()
