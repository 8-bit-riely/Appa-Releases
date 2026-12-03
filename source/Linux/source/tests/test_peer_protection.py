"""Exercise app-local ad and peer controls with benign or synthetic inputs."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("runtime_app", type=Path, help="Path to the directory containing engine")
parser.add_argument("--live", action="store_true", help="Fetch the public upstream data, without connecting to listed peers")
options = parser.parse_args()
sys.path.insert(0, str(options.runtime_app.resolve(strict=True)))
from engine.appa import net_lists, network, phish_hosts, public, threat_dns
from engine import browser_proxy


class PhishingHosts(unittest.TestCase):
    def setUp(self):
        self.stamp = int(time.time())
        self.host = "reported.example.org"
        self.fillers = [f"fixture-{i}.example.org" for i in range(100)]
        self.hashes = frozenset(map(phish_hosts._key, [self.host, *self.fillers]))

    def test_exclusions_exact_scope_and_no_dns_or_connection(self):
        raw = "\n".join([self.host, *self.fillers, "excluded.example.org", "a.safe.example.org",
                         "sites.google.com"]).encode()
        exclusions = json.dumps(["excluded.example.org", ".safe.example.org",
                                 *[f"other-{i}.example.org" for i in range(100)]]).encode()
        self.assertEqual(phish_hosts.parse(raw, exclusions), self.hashes)
        for bad, allow in ((raw+b"\n*.example.org", exclusions), (raw, b"[]"), (raw, b"null")):
            with self.assertRaises(ValueError):
                phish_hosts.parse(bad, allow)
        with (patch.object(phish_hosts, "_active", (self.stamp, self.hashes)),
              patch.object(threat_dns, "_wire") as wire, patch.object(socket, "getaddrinfo") as dns,
              patch.object(socket, "socket") as conn):
            self.assertTrue(phish_hosts.is_listed(self.host.upper() + "."))
            for clean in ("example.org", "other.example.org", "child."+self.host, self.host+".example.org"):
                self.assertFalse(phish_hosts.is_listed(clean))
            self.assertEqual(threat_dns.verdict_record(self.host), {"verdict":"phish-host","max_age":0})
            with self.assertRaisesRegex(network.BanappPolicyError, "phishing or scams"):
                browser_proxy.dial_public(self.host, 443)
            with self.assertRaisesRegex(ValueError, "phishing or scams"):
                public.validate_url("https://"+self.host+"/ordinary-path")
            with self.assertRaisesRegex(network.BanappPolicyError, "phishing or scams"):
                network.resolve_public_host(self.host, 443)
            wire.assert_not_called()
            dns.assert_not_called()
            conn.assert_not_called()

    def test_cname_chain_and_prompt_removal(self):
        name = "clean.example.org"
        target = "destination.example.org"
        def rr(owner, kind, value):
            return {"name":owner, "type":kind, "data":value, "TTL":120}
        packet = {"TC":False, "Status":0, "Question":[{"name":name,"type":1}],
                  "Answer":[rr(name,5,self.host), rr(self.host,5,target), rr(target,1,"1.1.1.1")]}
        with (patch.object(phish_hosts, "_active", (self.stamp, self.hashes)),
              patch.object(threat_dns, "_cache", threat_dns.OrderedDict()),
              patch.object(threat_dns, "is_threat_ip", return_value=False),
              patch.object(threat_dns, "_wire", return_value=packet)):
            self.assertEqual(threat_dns.verdict_record(name), {"verdict":"phish-host","max_age":0})
            phish_hosts._active = self.stamp, frozenset()
            self.assertEqual(threat_dns.verdict(name), "unlisted")
            phish_hosts._active = self.stamp, self.hashes
            packet["Answer"] = [rr(name,5,target), rr(target,1,"1.1.1.1"), rr(self.host,1,"1.1.1.1")]
            self.assertEqual(threat_dns._answer(name,1,packet)[0], "unlisted")
            packet["Answer"] = [rr(name,5,self.host), rr(self.host,1,"1.1.1.1")]
            self.assertEqual(threat_dns._answer(name,1,packet), ("phish-host",0))

    def test_worker_restart_expiry_and_damage(self):
        with (tempfile.TemporaryDirectory() as d, patch.dict(os.environ),
              patch.object(phish_hosts, "_active", (0,frozenset()))):
            state = Path(d)
            cache = state / phish_hosts.CACHE_NAME
            phish_hosts.save(cache, self.stamp, self.hashes)
            stop = phish_hosts.start(state)
            stop.set()
            self.assertTrue(phish_hosts.is_listed(self.host))
            command = ("import sys;sys.path.insert(0,sys.argv[1]);from engine.appa import phish_hosts;"
                       "assert phish_hosts.is_listed(sys.argv[2])")
            subprocess.run([sys.executable,"-I","-B","-c",command,str(options.runtime_app.resolve()),self.host],
                           check=True,timeout=20)
            with patch.object(phish_hosts.time,"time",return_value=self.stamp+phish_hosts.MAX_AGE):
                self.assertFalse(phish_hosts.is_listed(self.host))
            cache.write_bytes(cache.read_bytes()[:-1])
            phish_hosts._active = 0, frozenset()
            phish_hosts._restore(cache)
            self.assertFalse(phish_hosts.is_listed(self.host))
            for stamp in (self.stamp - phish_hosts.MAX_AGE, self.stamp + 86400):
                phish_hosts.save(cache, stamp, self.hashes)
                phish_hosts._restore(cache)
                self.assertFalse(phish_hosts.is_listed(self.host))

    def test_refresh_pins_both_files_and_rejects_rollback(self):
        head = "d" * 40
        with (patch.object(phish_hosts, "_active", (self.stamp,self.hashes)),
              patch.object(net_lists, "github_revision", side_effect=[(head,self.stamp), ("a"*40,self.stamp)]) as revisions,
              patch.object(net_lists, "github_file", side_effect=[
                  "\n".join(self.fillers).encode(),json.dumps(["other."+h for h in self.fillers]).encode()]) as files):
            stamp, hashes = phish_hosts.fetch()
            self.assertEqual(stamp, self.stamp)
            self.assertNotIn(phish_hosts._key(self.host), hashes)
            self.assertEqual(revisions.call_args.args, (phish_hosts.REPO,phish_hosts.REPORTS,head))
            self.assertEqual([call.args[1:3] for call in files.call_args_list],
                             [(head,phish_hosts.REPORTS),(head,phish_hosts.ALLOW)])
            revisions.side_effect = [(head,self.stamp), ("a"*40,self.stamp-1)]
            with self.assertRaises(ValueError):
                phish_hosts.fetch()
            self.assertTrue(phish_hosts.is_listed(self.host))

    @unittest.skipUnless(options.live, "Enable --live for a real provider pull")
    def test_live_content_feed(self):
        stamp, hashes = phish_hosts.fetch()
        self.assertTrue(phish_hosts._fresh(stamp))
        self.assertGreater(len(hashes), 100)
        self.assertFalse(any(phish_hosts._key(x) in hashes for x in phish_hosts.SHARED))


class NetLists(unittest.TestCase):
    def test_shared_quota_pause_prevents_a_second_request_and_preserves_lists(self):
        from unittest.mock import Mock
        headers={"X-RateLimit-Remaining":"0","X-RateLimit-Reset":"1800","Retry-After":"120"}
        response=Mock(status=403,getheader=headers.get)
        previous=(net_lists._peers,phish_hosts._active)
        with (patch.object(net_lists,"_resume_at",0),
              patch.object(net_lists.time,"time",return_value=1000),
              patch.object(net_lists.time,"monotonic",return_value=50),
              patch.object(net_lists.http.client,"HTTPSConnection") as connect):
            connect.return_value.getresponse.return_value=response
            for repo in ("first","second"):
                with self.assertRaises(net_lists.ProviderBusy) as busy:
                    net_lists.github_revision(repo,None)
                self.assertEqual(busy.exception.seconds,805)
            connect.assert_called_once()
            self.assertEqual(previous,(net_lists._peers,phish_hosts._active))
        headers["Retry-After"]="9999999999"
        self.assertEqual(net_lists._provider_delay(response,1000),86400)
        headers.clear()
        self.assertEqual(net_lists._provider_delay(response,1000),0)
        response.status=429
        self.assertEqual(net_lists._provider_delay(response,1000),900)

    def test_release_seed_and_ad_exact_match(self):
        self.assertEqual(len(net_lists.AD_HOSTS), 6540)
        self.assertEqual(len(net_lists._peers[1]), 18800)
        self.assertTrue(net_lists.is_ad("PAGEAD2.GOOGLESYNDICATION.COM."))
        for host in ("google.com", "www.iana.org", "sub.pagead2.googlesyndication.com",
                     "pagead2.googlesyndication.com.example.org"):
            self.assertFalse(net_lists.is_ad(host))
        with patch.object(threat_dns, "_wire") as upstream, patch.object(network.socket, "getaddrinfo") as resolve:
            self.assertEqual(threat_dns.verdict_record("pagead2.googlesyndication.com"), {"verdict":"ad", "max_age":180})
            with self.assertRaisesRegex(network.BanappPolicyError, "advertising"):
                network.resolve_public_host("pagead2.googlesyndication.com", 443)
            with self.assertRaisesRegex(ValueError, "advertising"):
                public.validate_url("https://pagead2.googlesyndication.com/file.js")
            upstream.assert_not_called()
            resolve.assert_not_called()

    def test_ipv4_ipv6_and_translated_addresses_expire(self):
        ts = int(time.time())
        peers = frozenset(map(ipaddress.ip_address, ["1.1.1.1", "2606:4700:4700::1111"]))
        with patch.object(net_lists, "_peers", (ts, peers)):
            for ip in ("1.1.1.1", "::ffff:1.1.1.1", "64:ff9b::101:101", "2606:4700:4700::1111"):
                self.assertTrue(net_lists.is_threat_ip(ip))
            self.assertFalse(net_lists.is_threat_ip("1.1.1.2"))
            with patch.object(net_lists.time, "time", return_value=ts+7*86400+1):
                self.assertFalse(net_lists.is_threat_ip("1.1.1.1"))

    def test_filtered_approved_peer_sets_and_reader_connect_hook(self):
        bad, clean = "1.1.1.1", "1.1.1.2"
        def records(*values):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a,443)) for a in values]
        with (patch.object(net_lists, "_peers", (int(time.time()), {ipaddress.ip_address(bad)})),
              patch.object(network, "require_unlisted"), patch.object(network.socket,"getaddrinfo") as dns):
            dns.return_value = records(bad, clean)
            self.assertEqual(browser_proxy.public_addresses("shared.example.org",443), [clean])
            dns.return_value = records(bad)
            with patch.object(browser_proxy.socket, "socket") as socket_fn:
                with self.assertRaisesRegex(network.BanappPolicyError, "network address"):
                    browser_proxy.dial_public("shared.example.org",443)
                socket_fn.assert_not_called()
            public.guard("socket.connect", (None, (clean,443)))
            with self.assertRaisesRegex(ValueError, "network address"):
                public.guard("socket.connect", (None, (bad,443)))

    def test_alias_ownership_and_ip_verdict(self):
        name = "news.example.org"
        ad = "pagead2.googlesyndication.com"
        bad = "1.1.1.1"
        def answer(rows):
            return {"TC":False, "Status":0,"Question":[{"name":name,"type":1}],
                    "Answer":[{"name":host, "type":kind, "TTL":30,"data":data} for host,kind,data in rows]}
        with patch.object(net_lists, "_peers", (int(time.time()), {ipaddress.ip_address(bad)})):
            self.assertEqual(threat_dns._answer(name,1,answer([(name,5,ad),(ad,1,"8.8.8.8")]))[0], "ad")
            self.assertEqual(threat_dns._answer(name,1,answer([(name,1,bad)]))[0], "ip-listed")
            self.assertEqual(threat_dns._answer(name,1,answer([(name,1,"8.8.8.8"),(ad,1,bad)]))[0], "unlisted")

    def test_unusable_feed_never_replaces_valid_snapshot(self):
        current = net_lists._peers
        with tempfile.TemporaryDirectory() as d, patch.object(net_lists, "_https", return_value=b"[]"):
            with self.assertRaises(ValueError):
                net_lists.refresh_peers(Path(d))
            self.assertIs(net_lists._peers,current)
            self.assertEqual(list(Path(d).iterdir()), [])
        for raw in (b"not an IP", b"1.1.1.1/0", b"127.0.0.1", b"\x00", b"1.1.1.1\n"):
            with self.assertRaises(ValueError):
                net_lists._read_peers(raw)

    def test_refreshed_snapshot_is_carried_to_reader_and_hash_checked(self):
        stamp=int(time.time())
        src=(net_lists._DIR/"threat-ips.txt").read_bytes()
        parsed=net_lists._read_peers(src)
        with (patch.dict(os.environ), patch.object(net_lists, "_peers", (stamp, frozenset())),
              tempfile.TemporaryDirectory() as d, patch.object(net_lists,"_fetch_peers",return_value=(stamp,src,parsed))):
            net_lists.refresh_peers(Path(d))
            record=json.loads(os.environ[net_lists._WORKER_ENV])
            self.assertEqual(record[1],hashlib.sha256(src).hexdigest())
            net_lists._peers=(stamp,frozenset())
            net_lists._install_worker_snapshot()
            self.assertEqual(net_lists._peers, (stamp,parsed))
            with patch.object(net_lists.time, "time", return_value=stamp+7*86400+1):
                net_lists._install_worker_snapshot()
            Path(record[2]).write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError,"Changed"):
                net_lists._install_worker_snapshot()

    def test_restart_restores_fresh_peer_rules_before_first_request(self):
        seed = net_lists._peers
        stamp = seed[0] + 10 * 86400
        raw = b"".join(f"1.1.1.{i}\n".encode() for i in range(1, 102))
        peers = net_lists._read_peers(raw)
        with (tempfile.TemporaryDirectory() as root, patch.dict(os.environ),
              patch.object(net_lists, "_peers", seed),
              patch.object(net_lists.time, "time", return_value=stamp + 30),
              patch.object(net_lists, "_fetch_peers", return_value=(stamp, raw, peers)) as fetch):
            state = Path(root)
            cache = state / "verified-peers.bin"
            with tempfile.TemporaryDirectory(dir=root) as first:
                net_lists.refresh_peers(Path(first), cache)
            net_lists._peers = seed
            os.environ.pop(net_lists._WORKER_ENV)
            fetch.side_effect = OSError("provider temporarily unavailable")
            with tempfile.TemporaryDirectory(dir=root) as second:
                stopped = net_lists.start_peer_refresh(Path(second), state)
                stopped.set()
                self.assertTrue(net_lists.is_threat_ip("1.1.1.1"))
                net_lists._peers = seed
                net_lists._install_worker_snapshot()
                self.assertEqual(net_lists._peers, (stamp, peers))
                self.assertEqual(fetch.call_count, 1)
                previous = cache.read_bytes()
                with self.assertRaises(OSError):
                    net_lists.refresh_peers(Path(second), cache)
                self.assertEqual(cache.read_bytes(), previous)

    def test_corrupt_stale_future_and_rollback_peer_caches_are_ignored(self):
        seed = net_lists._peers
        raw = (net_lists._DIR / "threat-ips.txt").read_bytes()
        stamp = seed[0] + 60
        valid = net_lists.encode_snapshot(net_lists._CACHE_MAGIC, stamp, raw)
        with (tempfile.TemporaryDirectory() as root, patch.dict(os.environ),
              patch.object(net_lists, "_peers", seed)):
            cache = Path(root) / "verified-peers.bin"
            os.environ.pop(net_lists._WORKER_ENV, None)
            for data, now in ((valid[:-1], stamp), (valid, stamp - 1),
                              (valid, stamp + 7 * 86400 + 1),
                              (net_lists.encode_snapshot(net_lists._CACHE_MAGIC, seed[0] - 1, raw), stamp)):
                cache.write_bytes(data)
                with patch.object(net_lists.time, "time", return_value=now):
                    net_lists._restore_peers(Path(root), cache)
                self.assertIs(net_lists._peers, seed)
                self.assertNotIn(net_lists._WORKER_ENV, os.environ)

    @unittest.skipUnless(options.live, "Enable --live for a real provider pull")
    def test_live_update_parses_current_upstream(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ), patch.object(net_lists, "_peers", net_lists._peers):
            net_lists.refresh_peers(Path(d))
            self.assertTrue(net_lists._fresh(net_lists._peers[0]))
            self.assertGreater(len(net_lists._peers[1]), 100)
            net_lists._install_worker_snapshot()


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]],verbosity=2)
