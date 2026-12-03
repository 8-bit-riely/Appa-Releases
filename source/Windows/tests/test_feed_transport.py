"""Offline regression checks for the desktop exact-URL feed's authenticated route."""
import gzip
from email.utils import formatdate
import http.client
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

project = Path(__file__).resolve().parents[1]
runtime = next((path for path in (project / "runtime/app", project / "release-files/runtime/app", project / "service")
                if path.is_dir()), None)
if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
    runtime = Path(sys.argv.pop(1)).resolve()
if runtime is None:
    raise SystemExit("Pass the Appa service directory as the first argument.")
sys.path.insert(0, str(runtime))
from engine.appa import path_threats as feeds, threat_dns as dns


class TunneledFeed(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(3)
        opener = self.rfile.readline().decode("ascii").strip()
        self.server.requests.append(opener)
        while self.rfile.readline().strip():
            pass
        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.wfile.flush()
        try:
            with self.server.tls.wrap_socket(self.connection, server_side=True) as transport:
                with transport.makefile("rb") as request:
                    first = request.readline().decode("ascii").strip()
                    self.server.requests.append(first)
                    while request.readline().strip():
                        pass
                if self.server.redirect and feeds.FEED_PATH in first:
                    target = self.server.redirect
                    transport.sendall(f"HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\n\r\n".encode("ascii"))
                else:
                    data = self.server.feed
                    date = formatdate(self.server.stamp, usegmt=True)
                    transport.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(data)}\r\nLast-Modified: {date}\r\n\r\n".encode("ascii") + data)
        except ssl.SSLError:
            pass


class FeedTransport(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(dns, "_desktop_proxy_enabled", True))
        self.os_bypass = self.enterContext(patch.object(dns, "proxy_bypass", return_value=False))
        self.proxy = self.enterContext(patch.object(dns, "getproxies", return_value={}))
        if hasattr(dns, "_process_proxy"):
            self.enterContext(patch.object(dns, "_process_proxy", None))
            self.enterContext(patch.object(dns, "_process_bypass", ""))
        fixture = self.enterContext(tempfile.TemporaryDirectory())
        cert, key = (str(Path(fixture) / name) for name in ("cert.pem","key.pem"))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=Data feed test", "-addext", "subjectAltName=DNS:data.phishtank.com,DNS:cdn.phishtank.com",
                        "-keyout", key, "-out", cert], capture_output=True, check=True)
        self.tls = ssl.create_default_context(cafile=cert)
        self.enterContext(patch.object(ssl, "create_default_context", return_value=self.tls))
        server = self.server = self.enterContext(socketserver.TCPServer(("127.0.0.1", 0), TunneledFeed))
        server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.tls.load_cert_chain(cert, key)
        server.requests = []
        server.redirect = None
        server.stamp = int(time.time())
        server.feed = gzip.compress(("phish_id,url,verified,online\n" + "".join(
            f"{i},https://fixture.example/{i},yes,yes\n" for i in range(100))).encode("ascii"))
        self.proxy.return_value = {"https": "http://127.0.0.1:" + str(server.server_address[1])}
        thread = threading.Thread(target=server.serve_forever,kwargs={"poll_interval":0.02},daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        original = http.client.HTTPSConnection.connect
        def route(conn):
            if conn.host in (feeds.FEED_HOST, feeds.CDN_HOST):
                raise socket.gaierror("Simulated failed direct lookup")
            return original(conn)
        self.enterContext(patch.object(http.client.HTTPSConnection, "connect", route))

    def test_validated_redirect_feeds_fresh_local_matches(self):
        self.server.redirect = "https://"+feeds.CDN_HOST+feeds.CDN_PATH
        snapshot = feeds.fetch_feed()
        self.assertTrue(snapshot.matches("https://fixture.example/1"))
        self.assertFalse(snapshot.matches("https://www.google.com/"))
        self.assertEqual(len(self.server.requests), 4)
        self.assertTrue(self.server.requests[0].startswith("CONNECT data.phishtank.com:443 "))
        self.assertTrue(self.server.requests[2].startswith("CONNECT cdn.phishtank.com:443 "))
        self.assertNotIn("fixture.example", "".join(self.server.requests))

    def test_unexpected_redirect_not_contacted(self):
        self.server.redirect = "https://unrelated.example/list"
        with self.assertRaisesRegex(ValueError,"Unexpected feed redirect"):
            feeds.fetch_feed()
        self.assertEqual(len(self.server.requests), 2)

    def test_bad_certificate_denies_and_worker_ignores_proxy(self):
        with patch.object(ssl,"create_default_context", return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)):
            with self.assertRaises(ssl.SSLCertVerificationError):
                feeds.fetch_feed()
        self.assertEqual(len(self.server.requests), 1)
        self.proxy.reset_mock()
        with patch.object(dns,"_desktop_proxy_enabled",False):
            with self.assertRaises(socket.gaierror):
                feeds.fetch_feed()
        self.proxy.assert_not_called()

    def test_bypassed_host_and_stale_generation_remain_denied(self):
        self.os_bypass.return_value = True
        with self.assertRaises(socket.gaierror):
            feeds.fetch_feed()
        self.assertFalse(self.server.requests)
        self.os_bypass.return_value = False
        self.server.stamp -= 3*feeds.DAY
        with self.assertRaisesRegex(ValueError, "Feed date out of range"):
            feeds.fetch_feed()

    def test_arbitrary_origin_and_direct_certificate_error_are_never_retried(self):
        with self.assertRaises(ValueError):
            feeds._feed_connection("unrelated.example", time.monotonic()+10)
        with patch.object(http.client.HTTPSConnection, "connect", side_effect=ssl.SSLCertVerificationError("fixture")):
            with self.assertRaises(ssl.SSLCertVerificationError):
                feeds.fetch_feed()
        self.proxy.assert_not_called()


if __name__ == "__main__":
    unittest.main()
