"""Offline tests for the Windows launcher's resolver-only proxy configuration."""
import os
from pathlib import Path
import ssl
import sys
import unittest
from unittest.mock import patch

project = Path(__file__).resolve().parents[1]
service = (Path(sys.argv.pop(1)) if len(sys.argv) > 1 and not sys.argv[1].startswith("-")
           else project / "runtime" / "app")
sys.path.insert(0, str(service.resolve()))
from engine.appa import threat_dns as dns


class WindowsResolverProxy(unittest.TestCase):
    def setUp(self):
        self.context = ssl.create_default_context()
        self.environment = self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.registry = self.enterContext(patch.object(dns, "getproxies", return_value={"https": "http://registry:8080"}))
        self.os_bypass = self.enterContext(patch.object(dns, "proxy_bypass", return_value=False))
        self.enterContext(patch.object(dns, "_desktop_proxy_enabled", False))
        self.enterContext(patch.object(dns, "_process_proxy", None))
        self.enterContext(patch.object(dns, "_process_bypass", ""))

    def connection(self, url=None, bypass=None):
        if url is not None:
            os.environ["APPA_RESOLVER_PROXY"] = url
        if bypass is not None:
            os.environ["APPA_RESOLVER_BYPASS"] = bypass
        dns.enable_desktop_proxy_fallback()
        self.assertNotIn("APPA_RESOLVER_PROXY", os.environ)
        self.assertNotIn("APPA_RESOLVER_BYPASS", os.environ)
        return dns._proxy_connection(self.context)

    def test_process_override_is_one_origin_and_removed_before_workers(self):
        for url, target in (("http://desktop-proxy:8181", ("desktop-proxy", 8181)),
                            ("http://[::1]:8888/", ("::1", 8888))):
            with self.subTest(url=url):
                conn = self.connection(url, "127.0.0.1,::1,10.0.0.0/8,.internal")
                self.assertEqual((conn.host, conn.port), target)
                self.assertEqual((conn._tunnel_host, conn._tunnel_port), (dns.PROVIDER, 443))
                self.assertIs(conn._context, self.context)
                self.assertNotIn("Proxy-Authorization", conn._tunnel_headers)
                self.assertFalse({"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} & os.environ.keys())
        self.registry.assert_not_called()

    def test_registry_is_retained_without_override(self):
        conn = self.connection(bypass="elsewhere.example")
        self.assertEqual((conn.host, conn.port), ("registry", 8080))
        self.registry.assert_called_once()
        self.os_bypass.return_value = True
        self.assertIsNone(self.connection("http://desktop-proxy"))

    def test_exclusions_cover_both_override_and_registry(self):
        for bypass in ("*", "localhost,.cloudflare-dns.com", "*.cloudflare-dns.com:443",
                       "security.cloudflare-dns.com:443"):
            for url in (None, "http://desktop-proxy"):
                with self.subTest(url=url, bypass=bypass):
                    self.assertIsNone(self.connection(url, bypass))
        for bypass in ("security.cloudflare-dns.com:444", "different-cloudflare-dns.com", "localhost"):
            self.assertEqual(self.connection("http://desktop-proxy", bypass).host, "desktop-proxy")

    def test_invalid_process_override_cannot_select_registry_or_send_credentials(self):
        for value in ("", "!", "sockS5://proxy", "https://proxy", "http://user:pass@proxy",
                      "http://proxy:0", "http://999.0.0.1", "http://a..b", "http://proxy?q",
                      "http://proxy#", "http://proxy/a", "http://proxy\r\n", "http://[::1]:65536"):
            with self.subTest(value=value):
                self.assertIsNone(self.connection(value))
        self.registry.assert_not_called()

    def test_invalid_exclusion_disables_fallback(self):
        for value in ("!", "a;example.org", "*.bad..name", "[::1]:65536", "a:bogus", "hello\nworld"):
            with self.subTest(value=value):
                self.assertIsNone(self.connection("http://desktop-proxy", value))
        self.registry.assert_not_called()


if __name__ == "__main__":
    unittest.main()
