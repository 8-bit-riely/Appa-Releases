"""Exercise Appa's domain checks, CONNECT gate and authenticated local endpoint."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import socket
import sys
import threading
from unittest.mock import patch
import unittest


cli = argparse.ArgumentParser(description=__doc__)
cli.add_argument("app", type=Path, help="Appa directory containing runtime/app")
cli.add_argument("--live", action="store_true", help="Query harmless provider test domains and public sites")
options = cli.parse_args()
sys.path.insert(0, str((options.app / "runtime/app").resolve(strict=True)))
from engine.appa import network, threat_dns
from engine.browser_proxy import BrowserProxy
from engine.config import Config
from server import AppaServer


def record(host, kind, address, ttl=60):
    return {"name": host, "type": kind, "TTL": ttl, "data": address}


def answer(host, kind, records=(), status=0):
    return {"Status": status, "TC": False, "Question": [{"name": host, "type": kind}],
            "Answer": list(records)}


class DomainTests(unittest.TestCase):
    def setUp(self):
        with threat_dns._mutex:
            threat_dns._cache.clear()

    def test_authenticated_positive_alias_and_ttl(self):
        host = "news.example.com"
        fixture = answer(host, 1, [record(host, 5, "cdn.example.com", 21),
                                   record("cdn.example.com", 1, "93.184.215.14", 12)])
        with patch.object(threat_dns, "_wire", return_value=fixture) as wire:
            result = threat_dns.verdict_record("News.Example.Com.")
            self.assertEqual(result["verdict"], "unlisted")
            self.assertIn(result["max_age"], (11, 12))
            self.assertEqual(threat_dns.verdict(host), "unlisted")
            wire.assert_called_once_with(host, "A")

    def test_filtered_addresses_and_ipv6_only(self):
        host = "ip6.example.com"
        with patch.object(threat_dns, "_wire", side_effect=[
            answer(host, 1), answer(host, 28, [record(host, 28, "2606:4700:4700::1111")])]) as wire:
            self.assertEqual(threat_dns.verdict(host), "unlisted")
            self.assertEqual(wire.call_count, 2)
        self.assertEqual(threat_dns._answer(host, 1, answer(host, 1, [record(host, 1, "0.0.0.0")]))[0], "listed")
        self.assertEqual(threat_dns._answer(host, 28, answer(host, 28, [record(host, 28, "::")]))[0], "listed")
        self.assertEqual(threat_dns._answer(host, 1, answer(host, 1, [record(host, 1, "10.0.0.1")]))[0], "unclassified")
        self.assertEqual(threat_dns._answer(host, 1, {**answer(host, 1, status=3),
                                                       "Comment": ["EDE(16): Censored"]})[0], "listed")

    def test_missing_negative_malformed_and_outage(self):
        host = "noanswer.example.com"
        cases = [(answer(host, 1, status=3), "unknown"), (answer(host, 1, status=2), "unavailable"),
                 (answer("other.example.com", 1), "unavailable"), ({}, "unavailable"),
                 ({**answer(host, 1), "TC": True}, "unavailable")]
        for packet, expected in cases:
            with self.subTest(packet=packet), patch.object(threat_dns, "_wire", return_value=packet):
                self.assertEqual(threat_dns._lookup(host)[0], expected)
        with patch.object(threat_dns, "_wire", side_effect=socket.timeout):
            self.assertEqual(threat_dns.verdict(host), "unavailable")
            with self.assertRaisesRegex(network.BanappPolicyError, "temporarily unavailable"):
                threat_dns.require_unlisted(host, network.BanappPolicyError)
        with patch.object(threat_dns, "_wire", side_effect=[
            answer(host, 1, [record("other.example.com", 1, "1.1.1.1")]), answer(host, 28)]):
            self.assertEqual(threat_dns._lookup(host)[0], "unknown")

    def test_invalid_names_do_not_leave_process(self):
        with patch.object(threat_dns, "_wire") as wire:
            for value in ["", "https://example.com/?private", "a/b.example.com", "printer.local",
                          "service.home.arpa", "127.0.0.1", "1.1.1.1", "[2606:4700::1111]"]:
                self.assertEqual(threat_dns.verdict(value), "unclassified")
            wire.assert_not_called()

    def test_concurrent_lookups_share_result(self):
        host = "fixture.example.com"
        started, release = threading.Event(), threading.Event()

        def lookup(_host, _kind):
            started.set()
            self.assertTrue(release.wait(2))
            return answer(host, 1, [record(host, 1, "1.1.1.1")])

        with patch.object(threat_dns, "_wire", side_effect=lookup) as wire, ThreadPoolExecutor(8) as pool:
            results = [pool.submit(threat_dns.verdict, host) for _ in range(8)]
            self.assertTrue(started.wait(2))
            release.set()
            self.assertTrue(all(future.result(3) == "unlisted" for future in results))
            wire.assert_called_once()

    def test_only_new_tunnels_to_unlisted_names_go_ahead(self):
        proxy = BrowserProxy()
        try:
            with patch.object(threat_dns, "_wire", return_value=answer(
                    "demo.example.com", 1, [record("demo.example.com", 1, "0.0.0.0")])), patch.object(
                    network.socket, "getaddrinfo", wraps=socket.getaddrinfo) as resolver:
                # The helper's ordinary system resolution sees a public fixture.
                original = resolver._mock_wraps
                resolver.side_effect = lambda h, p, *a, **kw: original(
                    "1.1.1.1" if h == "demo.example.com" else h, p, *a, **kw)
                request = (f"CONNECT demo.example.com:443 HTTP/1.1\r\nHost: demo.example.com:443\r\n"
                           f"Proxy-Authorization: {proxy.authorization}\r\n\r\n").encode("ascii")
                with socket.create_connection(proxy.server.server_address, timeout=3) as client:
                    client.sendall(request)
                    self.assertTrue(client.recv(256).startswith(b"HTTP/1.1 403 "))
        finally:
            proxy.close()

    def test_endpoint_requires_credentials_and_only_takes_host(self):
        owner = "release-fixture-owner"
        config = Config(host="127.0.0.1", port=0, allowed_hosts=("127.0.0.1",), state_dir="", access_token=owner)
        with AppaServer(("127.0.0.1", 0), config, serve_static=False) as service:
            paired = service.authority.pair(owner, owner, "Appa desktop", "search")
            loop = threading.Thread(target=service.serve_forever, kwargs={"poll_interval": 0.05})
            loop.start()

            def post(body, auth):
                conn = http.client.HTTPConnection("127.0.0.1", service.server_port, timeout=3)
                try:
                    headers = {"Content-Type": "application/json"}
                    if auth:
                        headers.update({"Cookie": "appa_session="+paired["token"], "X-Appa-CSRF": paired["csrf_token"]})
                    conn.request("POST", "/api/site-verdict", body=json.dumps(body).encode(), headers=headers)
                    r = conn.getresponse()
                    return r.status, json.loads(r.read())
                finally:
                    conn.close()

            try:
                with patch.object(threat_dns, "_wire", return_value=answer(
                        "demo.example.com", 1, [record("demo.example.com", 1, "0.0.0.0")])) as wire:
                    self.assertIn(post({"host": "demo.example.com"}, False)[0], (401, 403))
                    self.assertEqual(post({"url": "https://example.com"}, True)[0], 400)
                    wire.assert_not_called()
                    status, value = post({"host": "demo.example.com"}, True)
                    self.assertEqual(status, 200)
                    self.assertEqual(value["verdict"], "listed")
            finally:
                service.shutdown()
                loop.join()

    @unittest.skipUnless(options.live, "Enable --live to contact harmless live fixtures")
    def test_live_threat_domains_and_reader(self):
        for host, expected in (("example.com", "unlisted"), ("phishing.testcategory.com", "listed"),
                               ("malware.testcategory.com", "listed")):
            with self.subTest(host=host):
                self.assertEqual(threat_dns.verdict(host), expected)
        for host in ("phishing.testcategory.com", "malware.testcategory.com"):
            result = network.fetch_public_http(f"https://{host}/")
            self.assertFalse(result["ok"])
            self.assertIn("blocked", result["reason"].lower())
            self.assertEqual(result["http_status"], 0)
        self.assertTrue(network.fetch_public_http("https://www.iana.org/")["ok"])


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
