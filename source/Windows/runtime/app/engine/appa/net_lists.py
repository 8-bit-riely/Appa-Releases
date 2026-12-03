"""Application-scoped ad hosts and malicious peer addresses."""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import threading
import time
from datetime import datetime, timezone

from .feed_cache import atomic_write, check_change, encode_snapshot, read_snapshot


_DIR = Path(__file__).resolve().parent
_DAY = 86400
_MAX_AGE = 7 * _DAY
_SEED_COMMIT_TIME = 1796252452  # 2026-12-02T23:00:52Z
_PAYLOAD_LIMIT = 2 * 1024 * 1024
_WORKER_ENV = "APPA_PEER_FEED"
_CACHE_MAGIC = b"APPAIPS1"
_label = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_nat64 = ipaddress.IPv6Network("64:ff9b::/96")


def _read_hosts(data: bytes) -> frozenset[str]:
    hosts = set()
    for line in data.decode("utf-8").splitlines():
        fields = line.partition("#")[0].split()
        if not fields:
            continue
        if len(fields) != 2 or fields[0] not in ("127.0.0.1", "0.0.0.0", "::1"):
            raise ValueError("Invalid ad host record")
        host = fields[1].rstrip(".").lower()
        if host == "localhost":
            continue
        if (len(host) > 253 or "." not in host or host.rsplit(".", 1)[1].isdigit()
                or not all(_label.fullmatch(part) for part in host.split("."))):
            # Some historical hosts contain non-DNS names. They cannot be web hosts.
            continue
        hosts.add(host)
    return frozenset(hosts)


def _read_peers(data: bytes) -> frozenset:
    if len(data) > _PAYLOAD_LIMIT:
        raise ValueError("Peer feed too large")
    peers = set()
    for line in data.decode("ascii").splitlines():
        token = line.strip()
        if not token or token.startswith("#"):
            continue
        if len(token) > 45 or "%" in token:
            raise ValueError("Invalid peer format")
        addr = ipaddress.ip_address(token)
        if not addr.is_global or addr.is_multicast:
            raise ValueError("Non-public peer in feed")
        peers.add(addr)
    if not 100 <= len(peers) <= 100000:
        raise ValueError("Implausible peer feed size")
    return frozenset(peers)


def _fresh(stamp: int) -> bool:
    return 0 <= time.time() - stamp <= _MAX_AGE


AD_HOSTS = _read_hosts((_DIR / "adaway-hosts.txt").read_bytes())
_peers = (_SEED_COMMIT_TIME, _read_peers((_DIR / "threat-ips.txt").read_bytes()))


def active_peer_rules() -> bool:
    stamp, addresses = _peers
    return bool(addresses) and _fresh(stamp)


def is_ad(host: str) -> bool:
    return host.lower().rstrip(".") in AD_HOSTS


def nat64_ipv4(ip):
    """Extract an IPv4 destination only from the well-known NAT64 /96."""
    if ip.version == 6 and ip in _nat64:
        return ipaddress.IPv4Address(ip.packed[-4:])
    return None


def is_threat_ip(address) -> bool:
    stamp, peers = _peers
    if not _fresh(stamp):
        return False
    ip = ipaddress.ip_address(address)
    if ip in peers:
        return True
    if ip.version == 6:
        if ip.ipv4_mapped:
            return ip.ipv4_mapped in peers
        translated = nat64_ipv4(ip)
        if translated is not None:
            return translated in peers
    return False


class ProviderBusy(ValueError):
    def __init__(self, seconds):
        super().__init__("Public feed provider requested a pause")
        self.seconds = seconds


_pause_lock = threading.Lock()
_resume_at = 0.0


def _provider_delay(response, now):
    if response.status not in (403, 429):
        return 0
    delays = []
    retry = response.getheader("Retry-After", "")
    if re.fullmatch("[0-9]{1,10}", retry):
        delays.append(int(retry))
    if response.getheader("X-RateLimit-Remaining") == "0":
        reset = response.getheader("X-RateLimit-Reset", "")
        if re.fullmatch("[0-9]{1,11}", reset):
            delays.append(int(reset) - int(now) + 5)
    if not delays:
        return 900 if response.status == 429 else 0
    return min(86400, max(60, *delays))


def _https(host: str, path: str, limit: int) -> bytes:
    global _resume_at
    if host == "api.github.com":
        with _pause_lock:
            remaining = _resume_at - time.monotonic()
            if remaining > 0:
                raise ProviderBusy(remaining)
    conn = http.client.HTTPSConnection(host, timeout=4, context=ssl.create_default_context())
    try:
        conn.request("GET", path, headers={"User-Agent": "Appa-Protection/1"})
        r = conn.getresponse()
        if host == "api.github.com":
            delay = _provider_delay(r, time.time())
            if delay:
                # Both lists share the anonymous quota. Keep the last usable
                # data, without changing its source timestamp or expiry.
                with _pause_lock:
                    _resume_at = max(_resume_at, time.monotonic() + delay)
                raise ProviderBusy(delay)
        if r.status != 200 or r.getheader("Content-Encoding", "identity") != "identity":
            raise ValueError("Unexpected threat-feed response")
        payload = r.read(limit + 1)
        if len(payload) > limit:
            raise ValueError("Oversized threat feed")
        return payload
    finally:
        conn.close()


def github_revision(repo, path, revision=None):
    # The date of the last commit touching the actual list prevents an abandoned
    # or replayed upstream response from appearing fresh after a later download.
    query = f"path={path}&" if path else ""
    if revision:
        query += f"sha={revision}&"
    history = json.loads(_https("api.github.com",
        f"/repos/{repo}/commits?{query}per_page=1", 64 * 1024))
    if not isinstance(history, list) or len(history) != 1:
        raise ValueError("Invalid feed history")
    revision = history[0]["sha"]
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("Invalid feed revision")
    stamp = int(datetime.strptime(history[0]["commit"]["committer"]["date"],
                "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    return revision, stamp


def github_file(repo, revision, path, limit):
    return _https("raw.githubusercontent.com", f"/{repo}/{revision}/{path}", limit)


def _fetch_peers():
    revision, stamp = github_revision("ShadowWhisperer/IPs", "Lists/Threats")
    if not _fresh(stamp) or stamp < _peers[0]:
        raise ValueError("Stale peer feed revision")
    raw = github_file("ShadowWhisperer/IPs", revision, "Lists/Threats", _PAYLOAD_LIMIT)
    peers = _read_peers(raw)
    check_change(*_peers, stamp, peers)
    return stamp, raw, peers


def _install_worker_snapshot():
    """Workers inherit one launcher-created, hash-bound snapshot descriptor."""
    global _peers
    record = os.environ.get(_WORKER_ENV)
    if not record:
        return
    stamp, digest, filename = json.loads(record)
    p = Path(filename)
    if (type(stamp) is not int or stamp < _peers[0]
            or not re.fullmatch("[0-9a-f]{64}", digest) or not p.is_absolute()
            or p.name != "peer-" + digest + ".txt"):
        raise ValueError("Invalid worker threat snapshot")
    if not _fresh(stamp):
        # The parent can outlive a provider outage. Reader must keep its other
        # checks when the last valid IP feed ages out during that same run.
        return
    with p.open("rb") as handle:
        raw = handle.read(_PAYLOAD_LIMIT + 1)
    if len(raw) > _PAYLOAD_LIMIT or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("Changed worker threat snapshot")
    _peers = (stamp, _read_peers(raw))


_install_worker_snapshot()


def _publish_peers(run_dir, stamp, raw, peers):
    """Publish an immutable run-scoped snapshot before handing it to workers."""
    global _peers
    digest = hashlib.sha256(raw).hexdigest()
    path = run_dir / ("peer-" + digest + ".txt")
    try:
        with path.open("xb") as h:
            h.write(raw)
    except FileExistsError:
        with path.open("rb") as h:
            existing = h.read(_PAYLOAD_LIMIT + 1)
        if existing != raw:
            raise ValueError("Conflicting peer snapshot")
    os.environ[_WORKER_ENV] = json.dumps([stamp, digest, str(path)])
    _peers = (stamp, peers)


def refresh_peers(run_dir: Path, cache=None):
    stamp, raw, peers = _fetch_peers()
    _publish_peers(run_dir, stamp, raw, peers)
    if cache is not None:
        atomic_write(cache, encode_snapshot(_CACHE_MAGIC, stamp, raw))


def _restore_peers(run_dir, cache):
    try:
        stamp, raw = read_snapshot(cache, _CACHE_MAGIC, _PAYLOAD_LIMIT)
        if stamp >= _peers[0] and _fresh(stamp):
            _publish_peers(run_dir, stamp, raw, _read_peers(raw))
    except (OSError, ValueError):
        # A missing or damaged cache leaves the bundled seed and normal refresh active.
        return


def start_peer_refresh(run_dir: Path, state: Path) -> threading.Event:
    """Restore the last usable list before accepting the first connection."""
    cache = state / "verified-peers.bin"
    _restore_peers(run_dir, cache)
    stopped = threading.Event()
    def run():
        delay = min(6 * 3600, max(0, _peers[0] + 6 * 3600 - time.time()))
        while not stopped.wait(delay):
            try:
                refresh_peers(run_dir, cache)
                delay = 6 * 3600
            except ProviderBusy as exc:
                delay = exc.seconds
            except (OSError, ValueError, TypeError, KeyError, http.client.HTTPException):
                delay = 15 * 60
    threading.Thread(target=run, name="Appa peer reputation", daemon=True).start()
    return stopped
