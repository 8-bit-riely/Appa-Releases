"""Local exact-URL reputation. The only Internet request fetches a fixed public data file."""
import base64
import csv
from email.utils import parsedate_to_datetime
from hashlib import sha256
from http.client import HTTPException, HTTPSConnection
import io
import ipaddress
from pathlib import Path
import ssl
import stat
import threading
import time
from urllib.parse import quote, urlsplit
import zlib

from .feed_cache import atomic_write, check_change, encode_snapshot, read_snapshot
from .idn import ascii_host
from . import threat_dns


DAY = 86400
MAX_AGE = 3 * DAY
MAX_HASHES = 250_000
FILE_NAME = "verified-url-hashes.bin"
SEED = Path(__file__).with_name(FILE_NAME)
MAGIC = b"APPAURL1"
FEED_HOST = "data.phishtank.com"
FEED_PATH = "/data/online-valid.csv.gz"
CDN_HOST = "cdn.phishtank.com"
CDN_PATH = "/datadumps/verified_online.csv.gz"


class ProviderDelay(ValueError):
    def __init__(self, seconds):
        super().__init__("Feed provider requested a delay")
        self.seconds = seconds


def retry_delay(status, header, now):
    if status not in (429, 503):
        return None
    try:
        delay = int(header) if header and len(header) <= 10 and header.isdecimal() else parsedate_to_datetime(header).timestamp() - now
        return max(60, delay)
    except (ValueError, TypeError, OverflowError, AttributeError):
        return DAY // 2 if status == 429 else None


def url_key(raw, *, include_fragment=False):
    """Use a separate exact key when the provider identifies a fragment route."""
    if not isinstance(raw, str) or len(raw) > 8192 or any(c in raw for c in "\r\n\t\\"):
        return None
    try:
        u = urlsplit(raw)
        if u.scheme != "https" or not u.hostname or u.username is not None or u.password is not None:
            return None
        host = u.hostname.lower().removesuffix(".")
        if not host or "%" in host:
            return None
        if ":" in host:
            host = "[" + str(ipaddress.IPv6Address(host)) + "]"
        else:
            host = ascii_host(host)
        if u.port is not None and u.port != 443:
            host += ":" + str(u.port)
        parts = []
        segments = (u.path or "/").split("/")[1:]
        for i, part in enumerate(segments):
            dots = part.lower().replace("%2e", ".")
            if dots in (".", ".."):
                if dots == ".." and parts:
                    parts.pop()
                if i == len(segments) - 1:
                    parts.append("")
            else:
                parts.append(part)
        path = quote("/" + "/".join(parts), safe="/%:;=@!$&'()*+,-._~[]|")
        query = "?" + quote(u.query, safe="/?:;=@!$&()*+,-._~%[]^|{}`\\") if "?" in raw.partition("#")[0] else ""
        fragment = ""
        if include_fragment and "#" in raw:
            fragment = "#" + quote(u.fragment, safe="/?:;=@!$&'()*+,-._~%[]|{}#^\\")
        return sha256(("https://" + host + path + query + fragment).encode("ascii")).digest()
    except (ValueError, OSError, AttributeError):
        return None


class Snapshot:
    def __init__(self, version, packed):
        if type(version) is not int or not 0 < version <= 2**40:
            raise ValueError("Invalid URL list generation")
        if len(packed) % 32 or not 100 <= len(packed) // 32 <= MAX_HASHES:
            raise ValueError("Invalid URL list size")
        # All readers binary-search this representation, including restored caches.
        if any(packed[i:i+32] >= packed[i+32:i+64] for i in range(0,len(packed)-32,32)):
            raise ValueError("URL records must be sorted and unique")
        self.version = version
        self.packed = packed
        self.text = base64.b64encode(packed).decode("ascii")

    def contains(self, digest):
        if digest is None:
            return False
        low, high = 0, len(self.packed) // 32
        while low < high:
            mid = (low + high) // 2
            at = self.packed[mid * 32:(mid + 1) * 32]
            if at < digest:
                low = mid + 1
            elif at > digest:
                high = mid
            else:
                return True
        return False

    def encode(self):
        return encode_snapshot(MAGIC, self.version, self.packed)

    def matches(self, url):
        # A report about the whole page covers every anchor. A report naming
        # one fragment covers that route alone, including on shared web apps.
        return self.contains(url_key(url)) or (
            "#" in url and self.contains(url_key(url, include_fragment=True))
        )

    @classmethod
    def load(cls, file):
        return cls(*read_snapshot(file, MAGIC, MAX_HASHES * 32))


def _feed_connection(host, deadline):
    if host not in (FEED_HOST, CDN_HOST):
        raise ValueError("Unexpected feed origin")
    def remaining_timeout():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Feed deadline exceeded")
        return min(5, remaining)
    context = ssl.create_default_context()
    direct = HTTPSConnection(host, timeout=remaining_timeout(), context=context)
    try:
        direct.connect()
    except ssl.SSLError:
        direct.close()
        raise
    except OSError:
        direct.close()
        proxy = threat_dns.desktop_feed_proxy(host, context, remaining_timeout())
        if proxy is None:
            raise
        return proxy
    return direct


def fetch_feed():
    # Each TLS connection targets a fixed origin. No browsing data is sent.
    host, path = FEED_HOST, FEED_PATH
    deadline = time.monotonic() + 18
    for hop in range(2):
        conn = _feed_connection(host, deadline)
        try:
            conn.request("GET", path, headers={"User-Agent": "Appa-Phishing-Protection/0.5 (JIMNET)",
                                             "Accept": "application/gzip", "Accept-Encoding": "identity"})
            response = conn.getresponse()
            if response.status in (301, 302, 303, 307, 308) and hop == 0:
                target = urlsplit(response.getheader("Location", ""))
                if (target.scheme != "https" or target.netloc != CDN_HOST or target.path != CDN_PATH or
                        target.fragment or len(target.query) > 2048):
                    raise ValueError("Unexpected feed redirect")
                host, path = CDN_HOST, target.path + ("?" + target.query if target.query else "")
                continue
            if response.status != 200:
                delay = retry_delay(response.status, response.getheader("Retry-After"), time.time())
                if delay is not None:
                    raise ProviderDelay(delay)
                raise ValueError("No fresh feed from provider")
            version = int(parsedate_to_datetime(response.getheader("Last-Modified")).timestamp())
            if not 0 <= time.time() - version <= DAY:
                raise ValueError("Feed date out of range")
            data = bytearray()
            while time.monotonic() < deadline:
                block = response.read1(65536)
                if not block:
                    return parse_feed(version, data)
                data.extend(block)
                if len(data) > 8 * 1024**2:
                    raise ValueError("Compressed feed too large")
            raise TimeoutError("Feed deadline exceeded")
        finally:
            conn.close()
    raise ValueError("Too many feed redirects")


def parse_feed(version, data):
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    raw = decoder.decompress(data, 64 * 1024**2 + 1)
    if not decoder.eof or decoder.unused_data or len(raw) > 64 * 1024**2:
        raise ValueError("Invalid compressed feed")
    rows = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""))
    if not {"url", "verified", "online", "phish_id"} <= set(rows.fieldnames or ()):
        raise ValueError("Unexpected feed schema")
    keys = set()
    for i, item in enumerate(rows):
        if i >= 500_000:
            raise ValueError("Too many feed records")
        raw_url = item.get("url") or ""
        if item.get("verified") == "yes" and item.get("online") == "yes":
            digest = url_key(raw_url, include_fragment=True)
            if digest:
                keys.add(digest)
    return Snapshot(version, b"".join(sorted(keys)))


class PathProtection:
    def __init__(self, cache=None, *, fetch=fetch_feed, now=time.time, seed=SEED):
        self.cache, self.fetch, self.now = cache, fetch, now
        self.lock = threading.Lock()
        self.ready = threading.Event()
        self.refreshing = False
        self.next_attempt = 0
        self.transient_failures = 0
        self.wait_deadline = 0
        self.snapshot = Snapshot.load(seed)
        if cache:
            try:
                candidate = Snapshot.load(cache)
                if self.snapshot.version < candidate.version <= self.now():
                    self.snapshot = candidate
            except (OSError, ValueError):
                pass
            retry_file = cache.with_suffix(".retry")
            try:
                info = retry_file.lstat()
                if stat.S_ISREG(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400:
                    with retry_file.open("rb") as f:
                        value = f.read(16)
                    if len(value) < 16 and value.isdigit():
                        self.next_attempt = int(value)
            except OSError:
                pass

    def fresh(self):
        return 0 <= self.now() - self.snapshot.version < MAX_AGE

    def refresh_if_due(self):
        with self.lock:
            age = self.now() - self.snapshot.version
            if 0 <= age < DAY or self.refreshing or self.now() < self.next_attempt:
                return
            self.refreshing = True
            self.ready.clear()
            self.wait_deadline = time.monotonic() + 20
            threading.Thread(target=self._refresh, name="Appa URL protection", daemon=True).start()

    def _refresh(self):
        try:
            received = self.fetch()
            if (received.version < self.snapshot.version or
                    not 0 <= self.now() - received.version <= DAY):
                raise ValueError("Feed rollback or stale timestamp")
            if received.version == self.snapshot.version and received.packed != self.snapshot.packed:
                raise ValueError("Conflicting URL records for the same generation")
            check_change(self.snapshot.version, self.snapshot.packed,
                         received.version, received.packed, packed=True)
            if self.cache:
                # The desktop launcher owns this private directory and locks the saved profile.
                # A unique exclusive sibling makes an interrupted write harmless to the old cache.
                atomic_write(self.cache, received.encode())
            self.snapshot = received
            self.transient_failures = 0
            # A provider can serve yesterday's file while generating today's.
            # Try again in an hour if already due, without extending its lifetime.
            self.next_attempt = max(self.now() + 3600, received.version + DAY)
        except ProviderDelay as exc:
            self.next_attempt = self.now() + exc.seconds
            if self.cache:
                try:
                    atomic_write(self.cache.with_suffix(".retry"), str(int(self.next_attempt)).encode("ascii"))
                except OSError:
                    pass
        except (OSError, ValueError, TypeError, EOFError, csv.Error, zlib.error, HTTPException):
            # A failed fetch never discards a usable list. When protection is
            # already unavailable, let Reload recover after a short outage.
            if self.fresh():
                self.transient_failures = 0
                retry = min(3600, max(1, self.snapshot.version + MAX_AGE - self.now()))
            else:
                self.transient_failures = min(6, self.transient_failures + 1)
                retry = min(1800, 60 * 2**(self.transient_failures - 1))
            self.next_attempt = self.now() + retry
        finally:
            with self.lock:
                self.refreshing = False
                self.ready.set()

    def current(self, *, wait=True):
        self.refresh_if_due()
        if not self.fresh() and wait and self.refreshing:
            self.ready.wait(max(0, self.wait_deadline - time.monotonic()))
        return self.snapshot if self.fresh() else None


_store = None
_writer = False


def configure(cache=None, *, writer=False, prefetch=True):
    global _store, _writer
    _writer = writer
    _store = PathProtection(cache)
    if writer and prefetch:
        _store.refresh_if_due()


def current():
    if _store is None:
        configure()
    return _store.current() if _writer else (_store.snapshot if _store.fresh() else None)


def require_clear(url, exception):
    if urlsplit(url).scheme != "https":
        return
    snapshot = current()
    if not snapshot:
        raise exception("Appa could not refresh phishing protection. Try again later.")
    if snapshot.matches(url):
        raise exception("This exact address was reported as a verified phishing page.")
