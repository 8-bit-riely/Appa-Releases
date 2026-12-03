"""Verify desktop fallback DNS address selection with offline resolver fixtures."""
import ipaddress
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import patch

runtime = (Path(sys.argv.pop(1)).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith("-")
           else Path(__file__).resolve().parents[1] / "release-files/runtime/app")
sys.path.insert(0, str(runtime))
from engine.appa import threat_dns as dns
from engine.appa import net_lists


HOST = "www.example.org"
ALIAS = "edge.example.org"
IP4 = "1.1.1.1"
IP6 = "2606:4700:4700::1111"


def record(owner, kind, value, ttl=60):
    return {"name": owner, "type": kind, "TTL": ttl, "data": value}


def packet(kind, *records, **fields):
    return {"TC": False, "Status": 0, "Question": [{"name": HOST, "type": kind}],
            "Answer": list(records), **fields}


def resolve(a, aaaa):
    with patch.object(dns, "_wire", side_effect=[a, aaaa]) as wire:
        result = dns.desktop_public_addresses(HOST)
        assert [call.args for call in wire.call_args_list] == [(HOST, "A"), (HOST, "AAAA")]
        return result


class DesktopAddressTests(unittest.TestCase):
    def setUp(self):
        for context in (patch.object(dns, "_desktop_proxy_enabled", True),
                        patch.object(net_lists, "_peers", (int(time.time()), set()))):
            context.start()
            self.addCleanup(context.stop)

    def test_verified_chain_and_both_families(self):
        cname = record(HOST, 5, ALIAS)
        address = record(ALIAS, 1, IP4, 0)
        self.assertEqual(resolve(packet(1, cname, address, address),
                                 packet(28, cname, record(ALIAS, 28, IP6))), (IP4, IP6))
        self.assertEqual(resolve(packet(1), packet(28, record(HOST, 28, IP6))), (IP6,))
        self.assertEqual(resolve(packet(1, record(HOST, 1, IP4)), packet(28)), (IP4,))

    def test_unavailable_or_negative_family_denies_transaction(self):
        good = packet(1, record(HOST, 1, IP4))
        for bad in (packet(28, Status=3), packet(28, Status=2), packet(28, TC=True),
                    packet(28, Comment=["EDE(16): Censored"]), packet(28, Comment=["EDE(3): stale"]),
                    packet(28, record(HOST, 28, "::")), TimeoutError(), OSError("outage")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                resolve(good, bad)
        with self.assertRaises(ValueError):
            resolve(packet(1), packet(28))

    def test_unrelated_records_or_different_canonical_target_are_rejected(self):
        valid_a = packet(1, record(HOST, 5, ALIAS), record(ALIAS, 1, IP4))
        for invalid in (packet(1, record("other.example.org", 1, IP4)),
                        packet(1, record(HOST, 5, ALIAS), record("orphan.example.org", 1, IP4)),
                        packet(1, record(HOST, 5, ALIAS), record(ALIAS, 5, HOST)),
                        packet(1, record(HOST, 5, ALIAS), record(HOST, 1, IP4)),
                        packet(1, record(HOST, 5, ALIAS), record(HOST, 5, ALIAS))):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                resolve(invalid, packet(28))
        with self.assertRaises(ValueError):
            resolve(valid_a, packet(28, record(HOST, 28, IP6)))

    def test_malformed_question_or_records_are_rejected(self):
        for invalid in (packet(1, record(HOST, 28, IP6)),
                        packet(1, record(HOST, 1, IP4), Question=[{"name": ALIAS, "type": 1}]),
                        packet(1, record(HOST, 1, IP4), Question=[{"name": HOST, "type": True}]),
                        packet(1, record(HOST, 1, 16843009)), packet(1, record(HOST, 1, IP6)),
                        packet(1, record(HOST, 1, IP4, -1)), packet(1, record(HOST, 1, IP4, 2**32)),
                        packet(1, record(HOST, True, IP4)), packet(1, Answer="invalid"),
                        packet(1, Status=False)):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                resolve(invalid, packet(28))

    def test_unsafe_or_listed_peer_denies_whole_set(self):
        for addr in ("::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:0808:0808::1",
                     "ff02::1", IP6 + "%eth0"):
            with self.subTest(addr=addr), self.assertRaises(ValueError):
                resolve(packet(1, record(HOST, 1, IP4)), packet(28, record(HOST, 28, addr)))
        with patch.object(net_lists, "_peers", (int(time.time()), {ipaddress.ip_address(IP4)})):
            with self.assertRaises(ValueError):
                resolve(packet(1, record(HOST, 1, "8.8.8.8"), record(HOST, 1, IP4)), packet(28))

    def test_listed_intermediate_alias_rejects(self):
        with patch.object(dns.phish_hosts, "is_listed", side_effect=lambda h: h == ALIAS):
            with self.assertRaises(ValueError):
                resolve(packet(1, record(HOST, 5, ALIAS), record(ALIAS, 1, IP4)), packet(28))

    def test_no_query_from_worker_or_for_disallowed_destination(self):
        with patch.object(dns, "_wire", side_effect=AssertionError("Unexpected external query")):
            with patch.object(dns, "_desktop_proxy_enabled", False), self.assertRaises(ValueError):
                dns.desktop_public_addresses(HOST)
            for bad in ("127.0.0.1", "test.local", "invalid", "https://www.example.org/"):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    dns.desktop_public_addresses(bad)
            with patch.object(dns, "is_ad", return_value=True), self.assertRaises(ValueError):
                dns.desktop_public_addresses(HOST)


if __name__ == "__main__":
    unittest.main()
