"""Offline regression tests for the well-known NAT64 prefix."""
import ipaddress
from pathlib import Path
import random
import socket
import sys
import time
import unittest
from unittest.mock import patch

runtime = (Path(sys.argv.pop(1)).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith('-')
           else Path(__file__).resolve().parents[1] / 'release-files/runtime/app')
sys.path.insert(0, str(runtime))
from engine.appa import net_lists, network, public, threat_dns
from engine import browser_proxy


PREFIX = ipaddress.ip_network("64:ff9b::/96")
HOST = "nat64.example.org"


def nat64(value):
    return str(ipaddress.IPv6Address(int(PREFIX.network_address) | int(ipaddress.IPv4Address(value))))


def records(*addresses):
    return [(socket.AF_INET6 if ":" in peer else socket.AF_INET, socket.SOCK_STREAM, 6, "", (peer, 443)) for peer in addresses]


class Nat64(unittest.TestCase):
    def test_classification_matches_native_ipv4(self):
        special = [
            "0.0.0.0", "8.8.8.8", "10.0.0.1", "100.64.0.1", "127.0.0.1",
            "169.254.1.1", "172.16.1.1", "192.0.2.7", "192.168.1.1",
            "198.18.1.1", "198.51.100.7", "203.0.113.9", "224.0.0.1", "255.255.255.255",
        ]
        rng = random.Random(6052)
        for value in special + [str(ipaddress.IPv4Address(rng.getrandbits(32))) for _ in range(4096)]:
            self.assertEqual(network._is_blocked_ip(nat64(value)), network._is_blocked_ip(value), value)
        self.assertFalse(network._is_blocked_ip(nat64("8.8.8.8")))
        self.assertTrue(network._is_blocked_ip(nat64("8.8.8.8") + "%eth0"))
        for prefix in ("64:ff9b:1::", "64:ff9b::1:0:0", "2001:db8::"):
            self.assertIsNone(net_lists.nat64_ipv4(ipaddress.ip_address(prefix)))

    def test_pinned_addresses_and_connect_guard(self):
        clean = nat64("8.8.8.8")
        other = nat64("1.1.1.1")
        with (patch.object(network, "require_unlisted"),
              patch.object(socket, "getaddrinfo") as dns,
              patch.object(socket, "socket") as dial):
            with patch.object(net_lists, "_peers", (int(time.time()), set())):
                dns.return_value = records(clean, other)
                self.assertCountEqual(browser_proxy.public_addresses(HOST, 443), (clean, other))
                public.guard("socket.connect", (None, (clean, 443)))
                for private in ("10.0.0.1", "127.0.0.1", "224.0.0.1", "203.0.113.11"):
                    dns.return_value = records(clean, nat64(private))
                    with self.assertRaises(network.BanappPolicyError):
                        browser_proxy.public_addresses(HOST, 443)
                    with self.assertRaises(ValueError):
                        public.guard("socket.connect", (None, (nat64(private), 443)))
            for listed, blocked in ((other, other), ("1.1.1.1", other), ("1.1.1.1", "1.1.1.1")):
                with patch.object(net_lists, "_peers", (int(time.time()), {ipaddress.ip_address(listed)})):
                    for answers in ((clean, blocked), (blocked, clean), (blocked,)):
                        dns.return_value = records(*answers)
                        with self.assertRaises(network.BanappPolicyError):
                            browser_proxy.public_addresses(HOST, 443)
                    with self.assertRaises(ValueError):
                        public.guard("socket.connect", (None, (blocked, 443)))
            dial.assert_not_called()

    def test_protective_dns_classifies_synthesized_answers(self):
        clean, bad = nat64("8.8.8.8"), nat64("1.1.1.1")
        def verdict(*addresses):
            data = {"TC": False, "Status": 0, "Question": [{"name": HOST, "type": 28}],
                    "Answer": [{"name": HOST, "type": 28, "TTL": 30, "data": peer} for peer in addresses]}
            return threat_dns._answer(HOST, 28, data)[0]
        for listed in (bad, "1.1.1.1"):
            with patch.object(net_lists, "_peers", (int(time.time()), {ipaddress.ip_address(listed)})):
                self.assertEqual(verdict(clean), "unlisted")
                self.assertEqual(verdict(clean, bad), "ip-listed")
                self.assertEqual(verdict(bad, clean), "ip-listed")
                self.assertEqual(verdict(clean, nat64("127.0.0.1")), "unclassified")

    def test_ipv6_sockaddr_scope_during_resolution(self):
        translated = nat64("8.8.8.8")
        native = "2606:4700:4700::1111"
        def record(address, scope):
            return (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (address, 443, 17, scope))
        with (patch.object(socket, "getaddrinfo") as dns,
              patch.object(network, "require_unlisted"),
              patch.object(net_lists, "_peers", (int(time.time()), set()))):
            dns.return_value = [record(translated, 0), record(native, 4)]
            self.assertCountEqual(browser_proxy.public_addresses(HOST, 443), [translated, native])
            for answers in ([record(native, 0), record(translated, 4)],
                            [record(translated, 4), record(native, 0)]):
                dns.return_value = answers
                with self.assertRaises(network.BanappPolicyError):
                    browser_proxy.public_addresses(HOST, 443)

    def test_ipv6_sockaddr_scope_at_connect(self):
        translated = nat64("8.8.8.8")
        with patch.object(net_lists, "_peers", (int(time.time()), set())):
            public.guard("socket.connect", (None, (translated, 443, 17, 0)))
            public.guard("socket.connect", (None, ("2606:4700:4700::1111", 443, 17, 4)))
            with self.assertRaises(ValueError):
                public.guard("socket.connect", (None, (translated, 443, 0, 4)))


if __name__ == "__main__":
    unittest.main()
