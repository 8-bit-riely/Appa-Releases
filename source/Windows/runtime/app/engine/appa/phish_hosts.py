"""Local exact-host decisions from PhishDestroy's Primary Content reports."""
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import re
import threading
import time

from . import net_lists
from .feed_cache import atomic_write, check_change, encode_snapshot, read_snapshot
from .idn import ascii_host


REPO = "phishdestroy/destroylist"
REPORTS = "dns/content_active.txt"
ALLOW = "allow/allowlist.json"
MAGIC = b"APPAHST1"
SEED = Path(__file__).with_name("phishing-hosts.bin")
CACHE_NAME = "recent-phishing-hosts.bin"
WORKER_CACHE = "APPA_PHISH_HOST_CACHE"
MAX_AGE = 72 * 3600
INTERVAL = 6 * 3600
MAX_HOSTS = 200_000
MESSAGE = "Appa blocked a host reported for phishing or scams."

# Many unrelated publishers share paths on these exact origins. Leave their
# page-specific reports, DNS, address and ad decisions to the other controls.
SHARED = frozenset("""
    sites.google.com docs.google.com drive.google.com forms.gle storage.googleapis.com
    forms.office.com forms.cloud.microsoft onedrive.live.com 1drv.ms
    dropbox.com www.dropbox.com dl.dropboxusercontent.com
    github.com raw.githubusercontent.com gist.github.com gitlab.com
    bit.ly tinyurl.com t.co linktr.ee t.me discord.com discord.gg
    www.facebook.com facebook.com www.instagram.com instagram.com
    www.youtube.com youtube.com youtu.be x.com www.linkedin.com
""".split())
_label = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z", re.ASCII)
_active = (0, frozenset())


def _valid(host):
    return (isinstance(host, str) and len(host) <= 253 and "." in host
            and not host.rsplit(".", 1)[1].isdigit()
            and all(_label.fullmatch(label) for label in host.split(".")))


def _fresh(stamp):
    return 0 <= time.time() - stamp < MAX_AGE


def _key(host):
    return sha256(host.encode("ascii")).digest()


def active_rules():
    stamp, hashes = _active
    return bool(hashes) and _fresh(stamp)


def is_listed(host):
    stamp, hashes = _active
    if not _fresh(stamp):
        return False
    host = host.lower().removesuffix(".")
    if not host.isascii():
        try:
            host = ascii_host(host)
        except (ValueError, OSError, AttributeError):
            return False
    return host not in SHARED and _key(host) in hashes


def parse(raw, exclusions):
    reports = raw.decode("ascii").splitlines()
    allowed = json.loads(exclusions)
    if not 100 <= len(reports) <= MAX_HOSTS or not all(map(_valid, reports)):
        raise ValueError("Invalid phishing host list")
    if not isinstance(allowed, list) or not 100 <= len(allowed) <= MAX_HOSTS:
        raise ValueError("Invalid phishing exclusions")
    exempt = set(SHARED)
    suffixes = set()
    for entry in allowed:
        if not isinstance(entry, str):
            raise ValueError("Invalid phishing exclusion")
        if entry.startswith("."):
            # An explicit leading dot protects the suffix at a label boundary.
            if not all(_label.fullmatch(label) for label in entry[1:].split(".")):
                raise ValueError("Invalid exclusion suffix")
            suffixes.add(entry[1:])
        elif _valid(entry):
            exempt.add(entry)
        else:
            raise ValueError("Invalid phishing exclusion")
    hashes = set()
    for host in reports:
        if host in exempt:
            continue
        labels = host.split(".")
        if any(".".join(labels[i:]) in suffixes for i in range(len(labels))):
            continue
        hashes.add(_key(host))
    if len(hashes) < 100:
        raise ValueError("Too few usable phishing reports")
    return frozenset(hashes)


def fetch():
    # Read the current allowance corrections from the same immutable tree as
    # the reports. Only changes to the actual reports renew their lifetime.
    head, _ = net_lists.github_revision(REPO, None)
    _, stamp = net_lists.github_revision(REPO, REPORTS, head)
    if stamp < _active[0] or not _fresh(stamp):
        raise ValueError("Stale phishing host list")
    reports = net_lists.github_file(REPO, head, REPORTS, 6 * 1024**2)
    allowed = net_lists.github_file(REPO, head, ALLOW, 3 * 1024**2)
    hashes = parse(reports, allowed)
    check_change(*_active, stamp, hashes)
    return stamp, hashes


def save(path, stamp, hashes):
    atomic_write(path, encode_snapshot(MAGIC, stamp, b"".join(sorted(hashes))))


def _restore(path):
    global _active
    try:
        stamp, packed = read_snapshot(path, MAGIC, MAX_HOSTS * 32)
        if stamp < _active[0] or not _fresh(stamp) or len(packed) % 32:
            return
        hashes = frozenset(packed[i:i+32] for i in range(0, len(packed), 32))
        if len(hashes) >= 100 and len(hashes) * 32 == len(packed):
            _active = stamp, hashes
    except (ValueError, OSError):
        # Preserve the previous usable generation when storage is unavailable.
        return


_restore(SEED)
if WORKER_CACHE in os.environ:
    _cache = Path(os.environ[WORKER_CACHE])
    if _cache.is_absolute() and _cache.name == CACHE_NAME:
        _restore(_cache)


def start(state):
    cache = state / CACHE_NAME
    _restore(cache)
    os.environ[WORKER_CACHE] = str(cache)
    stopped = threading.Event()

    def run():
        global _active
        delay = min(INTERVAL, max(0, _active[0] + INTERVAL - time.time()))
        while not stopped.wait(delay):
            try:
                stamp, hashes = fetch()
                save(cache, stamp, hashes)
                _active = stamp, hashes
                delay = INTERVAL
            except net_lists.ProviderBusy as exc:
                delay = exc.seconds
            except (OSError, ValueError, TypeError, KeyError, RecursionError, http.client.HTTPException):
                delay = 3600

    threading.Thread(target=run, name="Appa phishing hosts", daemon=True).start()
    return stopped
