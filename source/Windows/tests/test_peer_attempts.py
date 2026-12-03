"""Offline regression checks for Appa's direct desktop CONNECT path."""
from pathlib import Path
import socket
import sys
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
from engine import browser_proxy


class PeerAttempts(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.attempts = []
        self.streams = []
        self.behavior = {}
        self.missing = set()
        self.clock = patch.object(browser_proxy.time, "monotonic", side_effect=lambda: self.now)
        self.factory = patch.object(browser_proxy.socket, "socket", side_effect=self.open_socket)
        self.clock.start()
        self.factory.start()
        self.addCleanup(self.clock.stop)
        self.addCleanup(self.factory.stop)

    def open_socket(self, family, kind):
        self.assertEqual(kind, socket.SOCK_STREAM)
        if family in self.missing:
            raise OSError("Unavailable address family")
        scenario = self

        class Stream:
            closed = False

            def settimeout(self, value):
                self.timeout = value

            def connect(self, destination):
                host, port = destination
                scenario.assertEqual(port, 443)
                scenario.assertEqual(family, socket.AF_INET6 if ":" in host else socket.AF_INET)
                scenario.attempts.append((host, self.timeout))
                if scenario.behavior.get(host) == "timeout":
                    scenario.now += self.timeout
                    raise TimeoutError("Fixture lost the SYN")
                self.peer = scenario.behavior.get(host, host)

            def getpeername(self):
                return self.peer, 443

            def close(self):
                self.closed = True

        stream = Stream()
        self.streams.append(stream)
        return stream

    def dial(self, candidates):
        with patch.object(browser_proxy, "public_addresses", return_value=candidates) as guard:
            try:
                return browser_proxy.dial_public("www.example.org", 443, timeout=8)
            finally:
                guard.assert_called_once_with("www.example.org", 443)

    def test_unresponsive_ipv4_leaves_budget_for_ipv6_even_after_long_a_set(self):
        v4 = [f"8.8.8.{last}" for last in range(1, 11)]
        v6 = "2606:4700:4700::1111"
        self.behavior[v4[0]] = "timeout"
        winner = self.dial(v4 + [v6])
        self.assertEqual([addr for addr, _ in self.attempts], [v4[0], v6])
        self.assertAlmostEqual(self.attempts[0][1], 1)
        self.assertEqual(winner.timeout, 8)
        self.assertTrue(self.streams[0].closed)

    def test_single_family_timeout_yields_to_another_approved_address(self):
        self.behavior["1.1.1.1"] = "timeout"
        winner = self.dial(["1.1.1.1", "1.0.0.1"])
        self.assertEqual(self.attempts, [("1.1.1.1", 4), ("1.0.0.1", 4)])
        self.assertEqual(winner.getpeername()[0], "1.0.0.1")

    def test_failed_family_and_mismatched_peer_never_win(self):
        self.missing.add(socket.AF_INET6)
        self.behavior["1.1.1.1"] = "8.8.8.8"
        winner = self.dial(["2606:4700:4700::1111", "1.1.1.1", "1.0.0.1"])
        self.assertTrue(self.streams[0].closed)
        self.assertEqual(winner.getpeername(), ("1.0.0.1", 443))

    def test_eight_stalls_exhaust_one_deadline(self):
        candidates = [f"8.8.8.{last}" for last in range(1, 13)]
        self.behavior = dict.fromkeys(candidates, "timeout")
        with self.assertRaises(browser_proxy.ProxyPolicyError):
            self.dial(candidates)
        self.assertEqual(len(self.attempts), 8)
        self.assertAlmostEqual(self.now, 108)
        self.assertTrue(all(stream.closed for stream in self.streams))


if __name__ == "__main__":
    unittest.main()
