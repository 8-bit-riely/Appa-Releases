"""Exercise exact-URL protection with reserved benign names and a simulated future clock."""
from concurrent.futures import ThreadPoolExecutor
import csv
import gzip
import http.client
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.request import Request

project = Path(__file__).resolve().parents[1]
source = project / "release-files/runtime/app"
sys.path.insert(0, str(source))
from engine.appa import network, path_threats as rules


EPOCH = 1796250108
LATER = EPOCH + 7 * rules.DAY
BAD = "https://shared.example/document?tenant=reported"
GOOD = "https://shared.example/document?tenant=ordinary"


def fixture(version, bad):
    keys = {rules.url_key(f"https://filler.example/{i}") for i in range(100)}
    keys.add(rules.url_key(bad))
    return rules.Snapshot(version, b"".join(sorted(keys)))


class ProtectionTests(unittest.TestCase):
    def test_url_generation_has_one_ordered_identity_across_restarts(self):
        original=fixture(EPOCH,BAD)
        packed=original.packed
        for invalid in (packed[:32]+packed[:-32],packed[32:]+packed[:32]):
            with self.assertRaises(ValueError):
                rules.Snapshot(EPOCH,invalid)
        with tempfile.TemporaryDirectory() as tmp:
            seed,cache=Path(tmp)/"seed",Path(tmp)/"cache"
            seed.write_bytes(original.encode())
            other=fixture(EPOCH,GOOD)
            cache.write_bytes(other.encode())
            store=rules.PathProtection(cache,seed=seed,now=lambda:EPOCH+rules.DAY,fetch=lambda:other)
            self.assertTrue(store.snapshot.matches(BAD))
            store._refresh()
            self.assertTrue(store.snapshot.matches(BAD))
            self.assertFalse(store.snapshot.matches(GOOD))

    def test_old_but_valid_provider_reply_does_not_delay_the_next_check_a_day(self):
        with tempfile.TemporaryDirectory() as tmp:
            seed=Path(tmp)/"seed"
            original=fixture(EPOCH,BAD)
            seed.write_bytes(original.encode())
            now=EPOCH+rules.DAY
            store=rules.PathProtection(seed=seed,now=lambda:now,fetch=lambda:original)
            store._refresh()
            self.assertEqual(store.next_attempt,now+3600)
            self.assertEqual(store.snapshot.version,EPOCH)

    def test_local_protection_details_observe_expiry_without_refresh(self):
        import server
        from engine.appa import phish_hosts, net_lists
        from types import SimpleNamespace
        store = SimpleNamespace(snapshot=fixture(EPOCH, BAD))
        with (patch.object(rules, "_store", store),
              patch.object(phish_hosts, "_active", (EPOCH, {"sample"})),
              patch.object(net_lists, "_peers", (EPOCH, {"sample"})),
              patch.object(rules, "current", side_effect=AssertionError("Unexpected refresh")),
              patch("time.time", return_value=EPOCH) as clock):
            report = server.protection_details()
            for key in ("pages", "hosts", "peers"):
                self.assertEqual(report[key], {"stamp": EPOCH, "available": True})
            self.assertEqual(report["ads"]["count"], len(net_lists.AD_HOSTS))
            self.assertNotIn(BAD, json.dumps(report))
            clock.return_value += 3 * rules.DAY
            report = server.protection_details()
            self.assertFalse(report["pages"]["available"])
            self.assertFalse(report["hosts"]["available"])
            self.assertTrue(report["peers"]["available"])
            clock.return_value += 5 * rules.DAY
            self.assertFalse(server.protection_details()["peers"]["available"])

    def test_abrupt_feed_changes_and_recovery(self):
        from engine.appa.feed_cache import check_change
        for packed in (False, True):
            def data(values):
                keys = {i.to_bytes(32, "big") for i in values}
                return b"".join(sorted(keys)) if packed else keys
            old = data(range(100))
            check_change(EPOCH, old, EPOCH+1, data(range(50,150)), packed=packed)
            for values in (range(49), range(151), range(100,200)):
                with self.assertRaises(ValueError):
                    check_change(EPOCH, old, EPOCH+rules.DAY, data(values), packed=packed)
            check_change(EPOCH, old, LATER, data(range(100,200)), packed=packed)
            with self.assertRaises(ValueError):
                check_change(EPOCH, old, EPOCH-1, old, packed=packed)

    def test_suspicious_refresh_keeps_last_good_memory_and_disk_until_normal_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            seed, cache = Path(tmp)/"seed", Path(tmp)/"cache"
            original = fixture(EPOCH, BAD)
            seed.write_bytes(original.encode())
            cache.write_bytes(original.encode())
            now = EPOCH + rules.DAY + 1
            replacement = rules.Snapshot(now, b"".join(i.to_bytes(32,"big") for i in range(101)))
            store = rules.PathProtection(cache, seed=seed, now=lambda:now, fetch=lambda:replacement)
            store._refresh()
            self.assertEqual(cache.read_bytes(), original.encode())
            self.assertTrue(store.snapshot.matches(BAD))
            self.assertGreater(store.next_attempt, now)
            now = store.next_attempt
            replacement = fixture(now, GOOD)
            store._refresh()
            self.assertTrue(store.snapshot.matches(GOOD))
            self.assertEqual(cache.read_bytes(), replacement.encode())

    def test_after_original_expiry_refresh_is_shared_persisted_and_fails_closed_during_outage(self):
        with tempfile.TemporaryDirectory() as tmp:
            seed, saved = Path(tmp) / "seed", Path(tmp) / "cache"
            seed.write_bytes(fixture(EPOCH, GOOD).encode())
            started, done = threading.Event(), threading.Event()
            calls = []

            def fetch():
                calls.append(1)
                started.set()
                self.assertTrue(done.wait(2))
                return fixture(LATER, BAD)

            store = rules.PathProtection(saved, fetch=fetch, seed=seed, now=lambda:LATER)
            with ThreadPoolExecutor(5) as jobs:
                results = [jobs.submit(store.current) for _ in range(5)]
                self.assertTrue(started.wait(2))
                done.set()
                self.assertTrue(all(f.result(3).contains(rules.url_key(BAD)) for f in results))
            self.assertEqual(len(calls), 1)
            self.assertFalse(store.current().contains(rules.url_key(GOOD)))
            future = [LATER + rules.DAY + 2]
            def offline():
                raise OSError("test service outage")
            # A fresh process uses the latest saved generation, with no query disclosure.
            again = rules.PathProtection(saved, fetch=offline, seed=seed, now=lambda:future[0])
            self.assertTrue(again.current().contains(rules.url_key(BAD)))
            again.ready.wait(2)
            future[0] = LATER + rules.MAX_AGE + 1
            self.assertIsNone(again.current())
            self.assertEqual(rules.Snapshot.load(saved).version, LATER)
            self.assertNotIn(b"shared.example", saved.read_bytes())

    def test_bad_gzip_missing_columns_and_verified_filter(self):
        text = io.StringIO(newline="")
        writer = csv.writer(text)
        writer.writerow(["phish_id","url","verified","online"])
        for i in range(100):
            writer.writerow([i, f"https://shared.example/{i}", "yes", "yes"])
        writer.writerows([[101, BAD, "yes", "yes"], [102, GOOD, "no", "yes"],
                          [103, GOOD, "yes", "no"], [104, GOOD + "#fake", "yes", "yes"]])
        compressed = gzip.compress(text.getvalue().encode())
        data = rules.parse_feed(LATER, compressed)
        self.assertTrue(data.contains(rules.url_key(BAD)))
        self.assertFalse(data.contains(rules.url_key(GOOD)))
        self.assertTrue(data.matches(BAD + "#ordinary-anchor"))
        self.assertTrue(data.matches(GOOD + "#fake"))
        self.assertFalse(data.matches(GOOD))
        self.assertFalse(data.matches(GOOD + "#other"))
        with patch.object(rules, "current", return_value=data):
            with self.assertRaisesRegex(ValueError, "verified phishing"):
                rules.require_clear(GOOD + "#fake", ValueError)
            rules.require_clear(GOOD + "#other", ValueError)
        for damaged in [compressed[:-5], compressed + b"trailing", gzip.compress(b"bad\n")]:
            with self.assertRaises(ValueError):
                rules.parse_feed(LATER, damaged)

    def test_transient_outage_retries_after_one_minute_then_recovers_without_an_application_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            seed = Path(tmp) / "seed"
            seed.write_bytes(fixture(EPOCH, GOOD).encode())
            clock, calls = [LATER], []
            def sometimes_offline():
                calls.append(1)
                if len(calls) == 1:
                    raise OSError("temporary outage")
                return fixture(LATER, BAD)
            store = rules.PathProtection(seed=seed, fetch=sometimes_offline, now=lambda:clock[0])
            self.assertIsNone(store.current())
            clock[0] += 59
            self.assertIsNone(store.current())
            self.assertEqual(len(calls), 1)
            clock[0] += 1
            self.assertTrue(store.current().contains(rules.url_key(BAD)))
            self.assertEqual(len(calls), 2)

    def test_explicit_rate_limit_survives_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            seed, cache = Path(tmp)/"seed", Path(tmp)/"saved.bin"
            seed.write_bytes(fixture(EPOCH, GOOD).encode())
            def limited():
                raise rules.ProviderDelay(3600)
            first = rules.PathProtection(cache, seed=seed, fetch=limited, now=lambda:LATER)
            self.assertIsNone(first.current())
            calls = []
            def available():
                calls.append(1)
                return fixture(LATER, BAD)
            clock = [LATER + 3599]
            second = rules.PathProtection(cache, seed=seed, fetch=available, now=lambda:clock[0])
            self.assertIsNone(second.current())
            self.assertEqual(calls, [])
            clock[0] += 1
            self.assertTrue(second.current().contains(rules.url_key(BAD)))
            self.assertEqual(rules.retry_delay(429, None, LATER), rules.DAY//2)
            self.assertEqual(rules.retry_delay(503, "120", LATER), 120)
            self.assertIsNone(rules.retry_delay(503, None, LATER))

    def test_paired_service_exposes_only_generation_and_hashes(self):
        from engine.config import Config
        from server import AppaServer
        owner = "fixture-path-service"
        cfg = Config(host="127.0.0.1", port=0, allowed_hosts=("127.0.0.1",), state_dir="", access_token=owner)
        with AppaServer(("127.0.0.1", 0), cfg, serve_static=False) as server:
            paired = server.authority.pair(owner, owner, "Appa desktop", "search")
            loop = threading.Thread(target=server.serve_forever, kwargs={"poll_interval":0.05})
            loop.start()
            def query(payload, authorized=True):
                conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                headers = {"Content-Type":"application/json"}
                if authorized:
                    headers.update({"Cookie":"appa_session=" + paired["token"], "X-Appa-CSRF":paired["csrf_token"]})
                try:
                    conn.request("POST", "/api/phishing-hashes", json.dumps(payload), headers)
                    result = conn.getresponse()
                    return result.status, json.loads(result.read())
                finally:
                    conn.close()
            try:
                data = fixture(LATER, BAD)
                with patch.object(rules, "current", return_value=data):
                    self.assertIn(query({"version":0}, False)[0], (401,403))
                    self.assertEqual(query({"url":GOOD})[0], 400)
                    self.assertEqual(query({"version":0}), (200, {"version":LATER, "hashes":data.text}))
                    self.assertEqual(query({"version":LATER}), (200, {"version":LATER}))
                with patch.object(rules, "current", return_value=None):
                    self.assertEqual(query({"version":0})[0], 503)
            finally:
                server.shutdown()
                loop.join()

    def test_reader_blocks_exact_url_and_redirect_before_dns_and_keeps_clean_sibling(self):
        with patch.object(rules, "current", return_value=fixture(LATER, BAD)), patch.object(network, "_validate_host") as resolve:
            with self.assertRaisesRegex(network.BanappPolicyError, "verified phishing"):
                network._validate_public_http_url_for_profile(BAD, {"type":"direct"})
            with self.assertRaisesRegex(network.BanappPolicyError, "verified phishing"):
                network._BanappRedirectHandler().redirect_request(Request(GOOD), None, 302, "", {}, BAD)
            resolve.assert_not_called()
            self.assertEqual(network.validate_public_http_url(GOOD), GOOD)
            resolve.assert_called_once()
        with patch.object(rules, "current", return_value=None), patch.object(network, "_validate_host") as resolve:
            with self.assertRaisesRegex(network.BanappPolicyError, "could not refresh"):
                network.validate_public_http_url(GOOD)
            resolve.assert_not_called()

    def test_cache_integrity_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            seed, saved = Path(tmp) / "seed", Path(tmp) / "cache"
            seed.write_bytes(fixture(EPOCH, GOOD).encode())
            saved.write_bytes(fixture(LATER, BAD).encode())
            def rollback():
                return fixture(EPOCH, GOOD)
            store = rules.PathProtection(saved, fetch=rollback, seed=seed, now=lambda:LATER + 2 * rules.DAY)
            self.assertEqual(store.current().version, LATER)
            self.assertTrue(store.ready.wait(2))
            self.assertEqual(rules.Snapshot.load(saved).version, LATER)
            broken = bytearray(saved.read_bytes())
            broken[-1] ^= 1
            saved.write_bytes(broken)
            with self.assertRaises(ValueError):
                rules.Snapshot.load(saved)

    def test_canonicalization_and_tenant_boundaries(self):
        canonical = "https://shared.example/document?tenant=A"
        alternate = "https://SHARED.EXAMPLE:443/old/%2E%2E/document?tenant=A#section"
        self.assertEqual(rules.url_key(canonical), rules.url_key(alternate))
        self.assertNotEqual(rules.url_key(canonical), rules.url_key(canonical + "B"))
        self.assertNotEqual(rules.url_key(canonical), rules.url_key(canonical.replace("A", "a")))
        self.assertEqual(rules.url_key("https://shared.example/a b"), rules.url_key("https://shared.example/a%20b"))
        self.assertEqual(rules.url_key("https://faß.example./a"), rules.url_key("https://xn--fa-hia.example/a"))
        self.assertNotEqual(rules.url_key("https://faß.example/a"), rules.url_key("https://fass.example/a"))
        self.assertEqual(rules.url_key("https://shared.example/a#résumé", include_fragment=True),
                         rules.url_key("https://shared.example/a#r%C3%A9sum%C3%A9", include_fragment=True))
        self.assertIsNone(rules.url_key("https://user@shared.example/"))


if __name__ == "__main__":
    unittest.main()
