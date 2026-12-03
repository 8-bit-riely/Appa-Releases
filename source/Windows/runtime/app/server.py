"""Small local/LAN alpha runner, not a production Internet application server."""
from __future__ import annotations

from collections import defaultdict, deque, OrderedDict
import hashlib
import io
import ipaddress
import math
import base64
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import signal
import ssl
import stat
import subprocess
import sys
import threading
import time
from types import MappingProxyType
from urllib.parse import urlsplit
import uuid

from engine import VERSION
from engine.config import Config, ROOT, local_host, ANSWER_READERS, DISCOVERY_RESULTS
from engine.pipeline import validate_query, automatic_ids
from engine.worker_contract import configuration as worker_configuration
from engine.process_io import communicate_bounded, OutputLimitError
from engine.connection_admission import AdmissionError, ExclusiveWindowsListener, ConnectionAdmission, http_head
from engine.authority import (AuthorityError, AuthorityStore, CSRF_HEADER, catalog_from_config,
                              cookie_token, session_cookie, clear_session_cookie)


MAX_REQUESTS = 32


def protection_details():
    """Read the service's loaded generations. Viewing Settings must never fetch a feed."""
    from engine.appa import net_lists, path_threats, phish_hosts
    version_file = Path(__file__).resolve().parent.parent / "ui" / "engine-version.txt"
    try:
        chromium = version_file.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        chromium = None
    store = path_threats._store
    snapshot = store.snapshot if store is not None else None
    hosts, reports = phish_hosts._active
    peers, addresses = net_lists._peers
    now = time.time()
    return {
        "checked": int(now), "appa": VERSION, "chromium": chromium,
        "pages": {"stamp": snapshot.version if snapshot else None,
                  "available": bool(snapshot and 0 <= now - snapshot.version < path_threats.MAX_AGE)},
        "hosts": {"stamp": hosts or None, "available": bool(reports and phish_hosts._fresh(hosts))},
        "peers": {"stamp": peers or None, "available": bool(addresses and net_lists._fresh(peers))},
        # File revision 7b5368f0, pinned with its checksum in NETWORK-DATA.txt.
        "ads": {"date": "2023-04-29", "count": len(net_lists.AD_HOSTS)},
    }


MAX_PREAUTH_REQUESTS_PER_PEER = 4
MAX_REQUEST_HEADER_BYTES = 32 * 1024
REQUEST_PARSE_TIMEOUT = 10.0
REQUEST_PARSE_GRACE = 2.0
MIN_REQUEST_PARSE_RATE = 128.0


# These are application assets, not arbitrary user downloads. In particular,
# Windows registry file associations must not turn the HTML shell into a download
# or make nosniff reject its stylesheet/scripts.
STATIC_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/vnd.microsoft.icon",
}

# Static requests may select only these packaged application assets. Keeping the
# URL surface finite also means request data never becomes a native filesystem
# path, where Windows drive, device and UNC spellings have side effects.
STATIC_ASSET_FILES = (
    "app.js",
    "icons/appa-192.png",
    "icons/appa-512.png",
    "icons/appa-compact.svg",
    "icons/appa-original.png",
    "icons/appa.ico",
    "icons/appa.svg",
    "import-worker.js",
    "index.html",
    "library.js",
    "manifest.webmanifest",
    "style.css",
    "sw.js",
    "theme.js",
)
MAX_STATIC_ASSET_BYTES = 1024 * 1024
MAX_STATIC_ASSETS_BYTES = 4 * 1024 * 1024


def _load_static_assets(web):
    """Load the trusted packaged asset set before accepting requests."""
    web = Path(web)
    try:
        if web.is_symlink():
            raise ValueError("The packaged web directory must not be a symbolic link")
        trusted_web = web.resolve(strict=True)
        if not trusted_web.is_dir():
            raise ValueError("The packaged web asset root is not a directory")
        loaded = {}
        total = 0
        for relative in STATIC_ASSET_FILES:
            candidate = web
            for component in relative.split("/"):
                candidate /= component
                if candidate.is_symlink():
                    raise ValueError(f"Packaged web asset {relative!r} must not use symbolic links")
            resolved = candidate.resolve(strict=True)
            if not resolved.is_relative_to(trusted_web):
                raise ValueError(f"Packaged web asset {relative!r} escaped its trusted root")
            content_type = STATIC_CONTENT_TYPES.get(resolved.suffix.lower())
            if content_type is None:
                raise ValueError(f"Packaged web asset {relative!r} has no approved content type")
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(resolved, flags)
            try:
                metadata = os.fstat(descriptor)
                if not stat.S_ISREG(metadata.st_mode):
                    raise ValueError(f"Packaged web asset {relative!r} is not a regular file")
                if metadata.st_size > MAX_STATIC_ASSET_BYTES:
                    raise ValueError(f"Packaged web asset {relative!r} exceeds its size limit")
                if total + metadata.st_size > MAX_STATIC_ASSETS_BYTES:
                    raise ValueError("The packaged web asset set exceeds its size limit")
                with os.fdopen(descriptor, "rb", closefd=False) as stream:
                    body = stream.read(MAX_STATIC_ASSET_BYTES + 1)
            finally:
                os.close(descriptor)
            if len(body) != metadata.st_size:
                raise ValueError(f"Packaged web asset {relative!r} changed while it was loaded")
            loaded["/" + relative] = (body, content_type)
            total += len(body)
    except (OSError, RuntimeError) as exc:
        raise ValueError("The packaged web assets could not be loaded safely") from exc
    loaded["/"] = loaded["/index.html"]
    return MappingProxyType(loaded)


class APIError(Exception):
    def __init__(self, status, message, code):
        self.status, self.message, self.code = status, message, code
        super().__init__(message)


def stop_tree(process):
    if process.poll() is not None and os.name != "posix":
        return
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        elif os.name == "nt":
            subprocess.run([str(Path(os.environ["SystemRoot"]) / "System32" / "taskkill.exe"), "/PID", str(process.pid), "/T", "/F"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        else:
            process.kill()
    except (OSError, subprocess.TimeoutExpired):
        try:
            process.kill()
        except OSError:
            pass


class Snapshots:
    """Server-owned bounded discovery state. No source records enter from clients."""
    def __init__(self, ttl=600, capacity=64, byte_limit=256 * 1024, per_session_capacity=None, reservation_ttl=300):
        self.ttl, self.capacity, self.byte_limit = ttl, capacity, byte_limit
        self.per_session_capacity = min(capacity, per_session_capacity or 16)
        self.reservation_ttl = reservation_ttl
        self.lock, self.items, self.expired = threading.Lock(), OrderedDict(), OrderedDict()
        self.reservations = {}

    def _expired_record(self, key, owner, now):
        owned = [k for k, value in self.expired.items() if value[0] == owner]
        if len(owned) >= self.per_session_capacity * 2 or len(self.expired) >= self.capacity * 2:
            if not owned:
                return
            self.expired.pop(owned[0])
        self.expired[key] = (owner, now)

    def _expire(self):
        now = time.monotonic()
        self.reservations = {k:v for k,v in self.reservations.items() if v["deadline"] > now}
        for key, value in list(self.items.items()):
            if value["deadline"] <= now:
                self._expired_record(key, value["owner"], now)
                del self.items[key]
        self.expired = OrderedDict((k,v) for k,v in self.expired.items() if now-v[1] < self.ttl)

    def reserve(self, owner):
        """Claim retention capacity before a provider sees the discovery query.

        A replacement reservation holds one of this session's unreserved slots.
        Its previous snapshot remains readable until a successful commit.
        """
        with self.lock:
            self._expire()
            held = {value["replace"] for value in self.reservations.values() if value["replace"]}
            available = [(key, value) for key, value in self.items.items() if key not in held]
            owned = [key for key, value in available if value["owner"] == owner]
            promised = sum(value["owner"] == owner for value in self.reservations.values())
            replacement = None
            if len(available) + len(self.reservations) >= self.capacity or len(owned) + promised >= self.per_session_capacity:
                if not owned:
                    raise APIError(429, "Search snapshot capacity is occupied. Retry after existing snapshots expire or pending searches finish.", "snapshot_capacity")
                replacement = owned[0]
            token = uuid.uuid4().hex
            self.reservations[token] = {"owner": owner, "replace": replacement,
                                        "deadline": time.monotonic() + self.reservation_ttl}
            return token

    def release(self, owner, token):
        with self.lock:
            reservation = self.reservations.get(token)
            if reservation and reservation["owner"] == owner:
                self.reservations.pop(token)

    def commit(self, owner, token, result, grant_revisions=()):
        encoded = json.dumps(result, ensure_ascii=False).encode("utf-8")
        if len(encoded) > self.byte_limit:
            raise APIError(413, "These results exceed the evidence snapshot budget. Request fewer results.", "snapshot_limit")
        key, expires = uuid.uuid4().hex, time.time() + self.ttl
        with self.lock:
            self._expire()
            reservation = self.reservations.get(token)
            if not reservation or reservation["owner"] != owner:
                raise APIError(409, "The search snapshot reservation expired or was revoked. Search again if this session is still active.", "snapshot_reservation_expired")
            held_elsewhere = {value["replace"] for other, value in self.reservations.items() if other != token}
            for old_key, old in self.items.items():
                if (old_key not in held_elsewhere and old["owner"] == owner and old["data"] == encoded
                        and old.get("grant_revisions", frozenset()) == frozenset(grant_revisions)):
                    self.reservations.pop(token)
                    return {"snapshot_id":old_key, "expires_at":old["expires_at"]}
            removed = reservation["replace"]
            if removed in self.items:
                self.items.pop(removed)
                self._expired_record(removed, owner, time.monotonic())
            self.items[key] = {"owner":owner, "data":encoded, "deadline":time.monotonic()+self.ttl,
                               "expires_at":expires, "grant_revisions":frozenset(grant_revisions)}
            self.reservations.pop(token)
        return {"snapshot_id":key, "expires_at":expires}

    def create(self, owner, result):
        token = self.reserve(owner)
        try:
            return self.commit(owner, token, result)
        finally:
            self.release(owner, token)

    def get(self, owner, key):
        return self.get_with_grants(owner, key)[0]

    def get_with_grants(self, owner, key):
        """Copy result bytes and their authority dependencies under one lock."""
        if not isinstance(key, str) or not re.fullmatch(r"[a-f0-9]{32}", key):
            raise APIError(404, "Search snapshot not found", "snapshot_not_found")
        with self.lock:
            self._expire()
            value = self.items.get(key)
            if not value or value["owner"] != owner:
                if key in self.expired and self.expired[key][0] == owner:
                    raise APIError(410, "This search expired. Search again to prepare a new answer.", "snapshot_expired")
                raise APIError(404, "Search snapshot not found", "snapshot_not_found")
            result = {**json.loads(value["data"]), "snapshot_id":key, "expires_at":value["expires_at"]}
            return result, value.get("grant_revisions", frozenset())

    def discard(self, owner):
        with self.lock:
            self.items = OrderedDict((k,v) for k,v in self.items.items() if v["owner"] != owner)
            self.expired = OrderedDict((k,v) for k,v in self.expired.items() if v[0] != owner)
            self.reservations = {k:v for k,v in self.reservations.items() if v["owner"] != owner}

    def discard_grant(self, owner_id, grant_id):
        prefix = owner_id + "/"
        with self.lock:
            self.items = OrderedDict((key, value) for key, value in self.items.items()
                if not (value["owner"].startswith(prefix)
                        and any(current == grant_id for current, _revision in value.get("grant_revisions", ()))))

    def prune(self):
        """Release expired result bytes even when no new request arrives."""
        with self.lock:
            self._expire()


class Jobs:
    state_ttl = 120
    max_cancelled = 256
    max_cancelled_per_session = 64
    max_cancellations_per_minute = 30
    max_cancel_rate_sessions = 256
    max_active_cancellation_reserve_per_minute = 8
    max_active_cancel_rate_sessions = 256
    max_completed = 256
    max_completed_per_session = 64
    max_completed_bytes = 8 * 1024 * 1024

    def __init__(self, config):
        if config.max_jobs < 2:
            raise ValueError("APPA_MAX_JOBS must be at least 2 so one session cannot consume all job capacity")
        self.config = config
        self.index_master = None
        self.lock = threading.Lock()
        self.active = {}
        self.delegated = set()
        self.grant_bindings = {}
        self.cancelled = {}
        self.completed = OrderedDict()
        self.cancel_rate = {}
        self.active_cancel_rate = {}
        self.reserved = set()
        self.active_cancelled = set()
        self.discard_results = set()
        self.slots = threading.BoundedSemaphore(config.max_jobs)
        # Account running and reserved work through worker-tree cleanup,
        # independently of replay-record publication. A paired session must
        # leave capacity for other sessions whenever more than one slot exists.
        self.max_jobs_per_session = max(1, (config.max_jobs + 1) // 2)
        # The public fallback searches two providers concurrently inside one
        # guarded process. Count that fan-out too, including configurations
        # whose source-reading limit is only one.
        self.public_search_units = 2 if config.provider == "public" else 1
        self.answer_readers = min(config.max_sources, ANSWER_READERS)
        self.max_descendant_units = 2 * max(config.max_jobs, self.answer_readers, self.public_search_units)
        self.max_descendant_units_per_session = self.max_descendant_units // 2
        self.work_reservations = {}

    def _work_cost(self, payload):
        # Reserve the worst-case simultaneous provider/read fan-out before any
        # child is launched. Discovery, source reads and model synthesis run in
        # sequence, so the maximum phase cost covers the whole worker tree,
        # including private read threads and providers inside one process.
        if payload.get("operation") == "answer":
            ids = payload.get("source_ids")
            count = len(ids) if isinstance(ids, (list, tuple)) else self.config.max_sources
            return max(1, min(self.answer_readers, count))
        if payload.get("operation") == "search" and payload.get("mode") == "answer":
            return max(self.public_search_units, self.answer_readers)
        if (payload.get("operation") == "search"
                or payload.get("operation") == "discover" and payload.get("connector_id", "public") == "public"):
            return self.public_search_units
        return 1

    def _prune(self):
        now = time.monotonic()
        self.cancelled = {k:v for k,v in self.cancelled.items() if now - v < self.state_ttl}
        self.completed = OrderedDict((k,v) for k,v in self.completed.items() if now-v[0] < self.state_ttl)
        retained = set(self.completed) | self.reserved | set(self.active)
        self.grant_bindings = {key: value for key, value in self.grant_bindings.items() if key in retained}
        self.cancel_rate = {owner:deque(stamp for stamp in stamps if now-stamp < 60)
                            for owner, stamps in self.cancel_rate.items() if stamps and now-stamps[-1] < 60}
        self.active_cancel_rate = {owner:deque(stamp for stamp in stamps if now-stamp < 60)
                                   for owner, stamps in self.active_cancel_rate.items()
                                   if stamps and now-stamps[-1] < 60}

    def _reserve_completed(self, key):
        occupied = set(self.completed) | self.reserved
        if len(occupied) >= self.max_completed or sum(k[0] == key[0] for k in occupied) >= self.max_completed_per_session:
            raise APIError(429, "Retry records are at capacity. Wait for their retention period before starting new work.", "request_state_limit")
        self.reserved.add(key)

    def _store_completed(self, key, fingerprint, result):
        # Reserve before external work. Never drop another session's replay
        # protection to record an outcome, and never re-cache revoked results.
        if key in self.active_cancelled and not isinstance(result, APIError):
            raise APIError(409, "Search stopped", "cancelled")
        if key in self.active_cancelled:
            # Cancellation already won under this lock. A worker timeout or
            # failure racing its shutdown must not undo that terminal outcome.
            result = APIError(409, "Search stopped", "cancelled")
        if key not in self.reserved or key in self.discard_results:
            return
        if isinstance(result, bytes):
            retained = sum(len(v[2]) for k, v in self.completed.items() if k != key and isinstance(v[2], bytes))
            if len(result) > 1024 * 1024 or retained + len(result) > self.max_completed_bytes:
                result = None  # Keep the outcome marker even when result bytes cannot be retained.
        elif isinstance(result, APIError):
            result = APIError(result.status, str(result.message)[:1024], str(result.code)[:128])
        self.completed[key] = (time.monotonic(), fingerprint, result)
        self.reserved.discard(key)

    @staticmethod
    def _charge_cancel_bucket(buckets, owner, now, *, sessions, attempts):
        stamps = buckets.get(owner)
        if stamps is None:
            if len(buckets) >= sessions:
                return "cancel_state_limit"
            if attempts <= 0:
                return "cancel_rate_limit"
            stamps = buckets[owner] = deque()
        if len(stamps) >= attempts:
            return "cancel_rate_limit"
        stamps.append(now)
        return None

    def cancel(self, job_id, owner="legacy", *, report_change=False):
        job_id = (owner, job_id)
        with self.lock:
            self._prune()
            process = self.active.get(job_id)
            now = time.monotonic()
            prior = self.completed.get(job_id)
            already_cancelled = (job_id in self.active_cancelled or job_id in self.cancelled
                                 or prior is not None and isinstance(prior[2], APIError)
                                 and prior[2].code == "cancelled")
            # Charge before any state-specific return so repeats, completed IDs,
            # and active work all use the attempt budget. Bound owner buckets
            # too, including requests rejected by the tombstone capacity check.
            denied = self._charge_cancel_bucket(self.cancel_rate, owner, now,
                sessions=self.max_cancel_rate_sessions, attempts=self.max_cancellations_per_minute)
            if denied and not already_cancelled and (job_id in self.reserved or process is not None):
                # Only the first effective stop of admitted work can use this
                # reserve. Repeats cannot consume another job's stop allowance.
                denied = self._charge_cancel_bucket(self.active_cancel_rate, owner, now,
                    sessions=self.max_active_cancel_rate_sessions,
                    attempts=self.max_active_cancellation_reserve_per_minute)
            if denied:
                message = ("Cancellation budgets are at capacity. Wait for existing budgets to expire."
                           if denied == "cancel_state_limit" else
                           "Too many cancellation requests. Wait before trying again.")
                raise APIError(429, message, denied)
            changed = False
            if job_id in self.completed:
                changed = not (isinstance(prior[2], APIError) and prior[2].code == "cancelled")
                if changed:
                    self.completed[job_id] = (prior[0], prior[1], APIError(409, "Search stopped", "cancelled"))
                if changed and process:
                    stop_tree(process)
                cancelled = bool(process)
            elif job_id in self.reserved or process:
                # Active cancellation uses the already reserved outcome entry;
                # a small separate quota keeps it available after other attempts.
                changed = job_id not in self.active_cancelled
                self.active_cancelled.add(job_id)
                if changed and process:
                    stop_tree(process)
                cancelled = bool(process)
            elif job_id in self.cancelled:
                cancelled = False
            else:
                if len(self.cancelled) >= self.max_cancelled or sum(key[0] == owner for key in self.cancelled) >= self.max_cancelled_per_session:
                    raise APIError(429, "Cancellation records are at capacity. Retry after existing records expire.", "cancel_state_limit")
                self.cancelled[job_id] = now
                changed = True
                cancelled = False
            return (cancelled, changed) if report_change else cancelled

    def invalidate_owner(self, owner_id, session_id=None):
        """Revocation stops relevant running work and removes replayed private data."""
        prefix = owner_id + "/"
        exact = prefix + session_id if session_id else None
        with self.lock:
            belongs = lambda key: key[0] == exact if exact else key[0].startswith(prefix)
            for key in self.reserved | set(self.active):
                if belongs(key) and (session_id or key in self.delegated):
                    self.active_cancelled.add(key)
                    process = self.active.get(key)
                    if process:
                        stop_tree(process)
            self.discard_results.update(key for key in self.reserved if belongs(key))
            self.completed = OrderedDict((k,v) for k,v in self.completed.items() if not belongs(k))
            self.grant_bindings = {key: value for key, value in self.grant_bindings.items() if not belongs(key)}
            self.cancelled = {k:v for k,v in self.cancelled.items() if not belongs(k)}
            self.cancel_rate = {owner:stamps for owner, stamps in self.cancel_rate.items() if not belongs((owner, ""))}
            self.active_cancel_rate = {owner:stamps for owner, stamps in self.active_cancel_rate.items()
                                       if not belongs((owner, ""))}

    def invalidate_grant(self, owner_id, grant_id):
        """Cancel and purge only work derived from this exact owner grant."""
        prefix = owner_id + "/"
        with self.lock:
            affected = {key for key, bindings in self.grant_bindings.items()
                        if key[0].startswith(prefix) and any(current == grant_id for current, _ in bindings)}
            for key in affected & (self.reserved | set(self.active)):
                self.active_cancelled.add(key)
                process = self.active.get(key)
                if process:
                    stop_tree(process)
            self.discard_results.update(affected & self.reserved)
            self.completed = OrderedDict((key, value) for key, value in self.completed.items() if key not in affected)
            self.grant_bindings = {key: value for key, value in self.grant_bindings.items() if key not in affected}
            # A grant change does not reset the principal's cancellation budget.

    def run(self, payload, job_id, owner="legacy", *, preflight=None, grant_revisions=()):
        external_id, job_id = job_id, (owner, job_id)
        bindings = frozenset(grant_revisions)
        identity = {k:v for k,v in payload.items() if k != "authority_context"}
        fingerprint = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
        with self.lock:
            self._prune()
            if preflight:
                preflight()
            if job_id in self.cancelled or job_id in self.active_cancelled:
                raise APIError(409, "Search stopped", "cancelled")
            prior = self.completed.get(job_id)
            if prior:
                if prior[1] != fingerprint:
                    raise APIError(409, "This request identifier was used for a different operation", "duplicate_request")
                if self.grant_bindings.get(job_id, frozenset()) != bindings:
                    raise APIError(409, "This request used different grants; start new work", "request_authority_changed")
                if isinstance(prior[2], APIError):
                    raise prior[2]
                if prior[2] is None:
                    raise APIError(409, "This request completed; use a new identifier for new work", "request_completed")
                return json.loads(prior[2])
            if job_id in self.reserved or job_id in self.active:
                raise APIError(409, "This request is already running", "duplicate_request")
            self._reserve_completed(job_id)
            owned = [cost for key, cost in self.work_reservations.items() if key[0] == owner]
            cost = self._work_cost(payload)
            if (len(owned) >= self.max_jobs_per_session
                    or sum(owned) + cost > self.max_descendant_units_per_session):
                self.reserved.discard(job_id)
                raise APIError(429, "This session is using its share of Appa's workers. Wait for a job to finish or stop it first.", "session_busy")
            if sum(self.work_reservations.values()) + cost > self.max_descendant_units:
                self.reserved.discard(job_id)
                raise APIError(429, "Appa's source workers are busy. Wait for an existing job to finish.", "busy")
            if not self.slots.acquire(blocking=False):
                self.reserved.discard(job_id)
                raise APIError(429, "Appa is busy. Wait for the current search or stop it first.", "busy")
            self.work_reservations[job_id] = cost
            if bindings:
                self.grant_bindings[job_id] = bindings
            if payload.get("authority_context"):
                self.delegated.add(job_id)
        process = None
        try:
            with self.lock:
                self._prune()
                # Authorize immediately before publication of a new worker.
                # Revocation callbacks use this lock only after releasing the
                # authority lock, so a completed revoke cannot admit stale work.
                if preflight:
                    preflight()
                if job_id in self.cancelled or job_id in self.active_cancelled:
                    raise APIError(409, "Search stopped", "cancelled")
                if job_id in self.active:
                    raise APIError(409, "This request is already running", "duplicate_request")
                kwargs = {"start_new_session":True} if os.name == "posix" else {}
                if os.name == "nt":
                    kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
                # Pipe JSON is UTF-8 on every platform, including Windows GUI Python.
                process = subprocess.Popen([sys.executable, "-I", "-B", "-X", "utf8", str(ROOT / "engine/job_worker.py")],
                                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                           env={k:v for k,v in os.environ.items() if k in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TZ", "APPA_PEER_FEED", "APPA_PHISH_HOST_CACHE")}, **kwargs)
                self.active[job_id] = process
            try:
                worker_config = worker_configuration(self.config, payload)
                packet = {**payload, "_config":worker_config}
                if payload.get("operation") in ("read", "discover", "search") and self.config.state_dir:
                    from engine.appa import path_threats
                    # The local service owns refreshes. Workers only read the hash file.
                    if payload.get("operation") == "read":
                        path_threats.current()
                    packet["_phishing_cache"] = str(Path(self.config.state_dir) / path_threats.FILE_NAME)
                if os.name == "posix" and payload.get("operation") == "discover" and str(payload.get("connector_id", "")).startswith("files:"):
                    # A worker gets one derivative key, not the desktop bus or
                    # access to all secrets in the owner's keyring.
                    packet["_index_key"] = ""
                    if self.index_master is not None:
                        identity = json.dumps(worker_config["private_root_identities"], separators=(",", ":")).encode()
                        scoped = hmac.new(self.index_master, b"appa-private-index-v1\0" + identity, hashlib.sha256).digest()
                        packet["_index_key"] = base64.b64encode(scoped).decode("ascii")
                output, _stderr = communicate_bounded(process, json.dumps(packet, ensure_ascii=False).encode("utf-8"),
                    timeout=self.config.job_timeout, terminate=stop_tree)
            except subprocess.TimeoutExpired as exc:
                stop_tree(process)
                raise APIError(504, "The search reached its total time budget. Try Web mode or a more specific query.", "deadline") from exc
            except OutputLimitError as exc:
                raise APIError(502, "The worker exceeded its output budget", "worker_output_limit") from exc
            with self.lock:
                if job_id in self.cancelled or job_id in self.active_cancelled:
                    raise APIError(409, "Search stopped", "cancelled")
            if process.returncode or len(output) > 5 * 1024 * 1024:
                raise APIError(502, "The search worker could not complete this request", "worker_failed")
            try:
                result = json.loads(output)
            except (ValueError, UnicodeError) as exc:
                raise APIError(502, "The search worker returned an unreadable response", "worker_failed") from exc
            if not result.get("ok"):
                raise APIError(502, result.get("error", "Search is temporarily unavailable"), "upstream_unavailable")
            returned = {**result["result"], "request_id":external_id}
            encoded = json.dumps(returned).encode()
            with self.lock:
                self._store_completed(job_id, fingerprint, encoded)
                # Completion is published under the same lock as cancellation.
                # A later cancellation sees completed work, not an active worker.
                self.active.pop(job_id, None)
                self.delegated.discard(job_id)
                return returned
        except APIError as exc:
            with self.lock:
                self._store_completed(job_id, fingerprint, exc)
            raise
        except Exception:
            if process is not None:
                with self.lock:
                    self._store_completed(job_id, fingerprint, APIError(502,
                        "The worker did not return a usable outcome; this request will not be repeated automatically", "worker_failed"))
            raise
        finally:
            if process:
                stop_tree(process)
            with self.lock:
                self.active.pop(job_id, None)
                self.delegated.discard(job_id)
                self.reserved.discard(job_id)
                self.active_cancelled.discard(job_id)
                self.discard_results.discard(job_id)
                self.work_reservations.pop(job_id, None)
                if job_id not in self.completed:
                    self.grant_bindings.pop(job_id, None)
                self.slots.release()

    def close(self):
        with self.lock:
            for process in self.active.values():
                stop_tree(process)


def require_secure_listener(host, tls_enabled):
    if not local_host(host) and not tls_enabled:
        raise ValueError("Non-loopback Appa listeners require TLS; provide --tls-cert and --tls-key, or bind a reverse-proxy backend to loopback")


def _validate_json_nesting(value, maximum=64):
    """Reject excessive JSON container nesting before the recursive decoder runs."""
    depth = 0
    in_string = False
    escaped = False
    for char in value:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "{[":
            depth += 1
            if depth > maximum:
                raise ValueError("JSON nesting exceeds Appa's 64-level limit")
        elif char in "}]":
            depth -= 1
            if depth < 0:
                raise ValueError("Invalid JSON container nesting")
    if in_string or depth != 0:
        raise ValueError("Invalid JSON container nesting")


class _HeaderBudgetExceeded(ValueError):
    pass


class _DeadlineReader(io.RawIOBase):
    """Bound bytes before HTTP/email parsing, plus one accept-to-request deadline."""
    def __init__(self, connection, deadline, grace, minimum_rate, initial=b""):
        super().__init__()
        self.connection = connection
        self.initial, self.initial_offset = initial, 0
        self.started = time.monotonic()
        self.deadline = deadline
        self.grace = grace
        self.minimum_rate = minimum_rate
        self.received = 0
        self.finished = False
        self.header_received = 0
        self._header_tail = b""
        self._headers_finished = False

    def readable(self):
        return True

    def readinto(self, buffer):
        if not buffer:
            return 0
        # Once parsing is finished no endpoint reads another request/body.
        if self.finished:
            raise OSError("request parsing already finished")
        progress_deadline = self.started + self.grace + self.received / self.minimum_rate
        remaining = min(self.deadline, progress_deadline) - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("request parsing exceeded its deadline")
        self.connection.settimeout(remaining)
        # Limit the socket read itself, not just the parsed header collection.
        # HTTP accepts CRLF and LF lines; only bytes through the first blank
        # line count. A coalesced legitimate POST body has its separate 8 KiB
        # application budget and must not be charged to this header budget.
        if not self._headers_finished:
            remaining_header = MAX_REQUEST_HEADER_BYTES - self.header_received
            if remaining_header <= 0:
                raise _HeaderBudgetExceeded()
            buffer = memoryview(buffer)[:remaining_header]
        if self.initial_offset < len(self.initial):
            received = min(len(buffer), len(self.initial) - self.initial_offset)
            buffer[:received] = self.initial[self.initial_offset:self.initial_offset + received]
            self.initial_offset += received
        else:
            received = self.connection.recv_into(buffer)
        if time.monotonic() > self.deadline:
            raise TimeoutError("request parsing exceeded its deadline")
        self.received += received
        if not self._headers_finished and received:
            chunk = self._header_tail + bytes(buffer[:received])
            endings = [offset + len(marker) for marker in (b"\n\n", b"\n\r\n")
                       if (offset := chunk.find(marker)) >= 0]
            if endings:
                self.header_received += min(endings) - len(self._header_tail)
                self._headers_finished = True
                self._header_tail = b""
            else:
                self.header_received += received
                self._header_tail = chunk[-2:]
                if self.header_received >= MAX_REQUEST_HEADER_BYTES:
                    raise _HeaderBudgetExceeded()
        return received


class AppaServer(ExclusiveWindowsListener, ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    max_preauth_requests_per_peer = MAX_PREAUTH_REQUESTS_PER_PEER
    request_parse_timeout = REQUEST_PARSE_TIMEOUT
    request_parse_grace = REQUEST_PARSE_GRACE
    minimum_request_parse_rate = MIN_REQUEST_PARSE_RATE

    def __init__(self, address, config, *, tls_context=None, serve_static=True):
        if tls_context is not None and not isinstance(tls_context, ssl.SSLContext):
            raise TypeError("tls_context must be an ssl.SSLContext")
        if not isinstance(serve_static, bool):
            raise TypeError("serve_static must be a bool")
        require_secure_listener(address[0], tls_context is not None)
        if config.trusted_proxy_addresses:
            if (not local_host(address[0]) or not config.public_origin
                    or not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", config.trusted_proxy_token)
                    or config.trusted_proxy_token == config.access_token):
                raise ValueError("Reverse proxy access requires a loopback backend, HTTPS public origin and a distinct random proxy token")
            if tls_context is not None:
                raise ValueError("Use the authenticated loopback HTTP backend for a reverse proxy; direct TLS listeners use their own admission boundary")
        self.static_assets = _load_static_assets(ROOT / "web") if serve_static else None
        self.config = config
        self.jobs = Jobs(config)
        self.snapshots = Snapshots(getattr(config, "snapshot_ttl", 600), getattr(config, "max_snapshots", 64))
        self.authority = AuthorityStore(getattr(config, "state_dir", ""),
                                        getattr(config, "session_ttl", 28800), catalog_from_config(config))
        self.authority.purge_changed_folder_indexes(self.purge_folder_index)
        self.authority.on_revoke = self.authority_revoked
        self.rate_lock = threading.Lock()
        self.rate = defaultdict(deque)
        self.pair_rate = defaultdict(deque)
        self.request_slots = threading.BoundedSemaphore(MAX_REQUESTS)
        self.request_lock = threading.Lock()
        self.request_started = {}
        self.request_peers = {}
        self.preauth_requests = {}
        self.request_prefaces = {}
        self.proxy_admission = None
        self.browser_lock = threading.Lock()
        self.browser_proxy = None
        try:
            super().__init__(address, Handler, bind_and_activate=False)
            self.server_bind()
            # Check the actual address too: a hostname spelling is not a bind boundary.
            require_secure_listener(self.server_address[0], tls_context is not None)
            if tls_context is not None:
                self.socket = tls_context.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)
            self.server_activate()
            self.proxy_admission = ConnectionAdmission(self._inspect_proxy_request, self._proxy_request_ready,
                rejected=self._forget_request, maximum=64, per_peer=8,
                byte_limit=MAX_REQUEST_HEADER_BYTES + 8192, timeout=1.0)
        except Exception:
            self.authority.close()
            if hasattr(self, "socket"):
                self.socket.close()
            raise

    def get_request(self):
        request, client_address = super().get_request()
        with self.request_lock:
            self.request_started[request] = time.monotonic()
        return request, client_address

    def request_deadline(self, request):
        with self.request_lock:
            return self.request_started[request] + self.request_parse_timeout

    def _reserve_preauth_identity(self, request, identity):
        with self.request_lock:
            active = self.preauth_requests.get(identity, 0)
            if active >= self.max_preauth_requests_per_peer:
                return False
            self.preauth_requests[identity] = active + 1
            self.request_peers[request] = identity
            return True

    def _admit_peer(self, request, client_address):
        # An address is not a proxy credential. Every immediate peer has a cap;
        # authenticated proxy requests enter separately after bounded admission.
        peer = client_address[0]
        try:
            peer_ip = ipaddress.ip_address(peer)
            if isinstance(peer_ip, ipaddress.IPv6Address) and peer_ip.ipv4_mapped:
                peer_ip = peer_ip.ipv4_mapped
            peer = peer_ip.compressed
        except ValueError:
            return False
        return self._reserve_preauth_identity(request, "socket:" + ("loopback" if peer_ip.is_loopback else peer))

    def proxy_identity(self, client_address, headers):
        peer = client_address[0]
        try:
            peer_ip = ipaddress.ip_address(peer)
            if isinstance(peer_ip, ipaddress.IPv6Address) and peer_ip.ipv4_mapped:
                peer_ip = peer_ip.ipv4_mapped
            peer = peer_ip.compressed
        except ValueError:
            raise APIError(403, "The connection peer could not be identified safely", "invalid_proxy_identity")
        socket_identity = "socket:" + ("loopback" if peer_ip.is_loopback else peer)
        if peer not in self.config.trusted_proxy_addresses:
            return socket_identity
        proof = headers.get_all("X-Appa-Proxy-Token", [])
        if not proof and not any(headers.get_all(name, []) for name in ("X-Forwarded-For", "X-Forwarded-Proto", "Forwarded")):
            return socket_identity
        expected = self.config.trusted_proxy_token
        if (not expected or len(proof) != 1 or not proof[0].isascii()
                or not hmac.compare_digest(proof[0], expected)):
            raise APIError(403, "The reverse proxy must authenticate its connection", "proxy_authentication_required")
        schemes = headers.get_all("X-Forwarded-Proto", [])
        if len(schemes) != 1 or not schemes[0].isascii() or schemes[0].strip(" \t").lower() != "https":
            # Proxy proof authenticates the hop, not the browser's transport.
            # Refuse missing, plaintext, duplicated and comma-joined values
            # before any owner token, bearer credential or request body is used.
            raise APIError(403, "The authenticated reverse proxy must report one HTTPS edge scheme", "https_required")
        forwarded = headers.get_all("X-Forwarded-For", [])
        if len(forwarded) != 1 or "," in forwarded[0] or "%" in forwarded[0]:
            raise APIError(400, "The trusted proxy must replace X-Forwarded-For with one client IP address", "invalid_proxy_identity")
        try:
            client_ip = ipaddress.ip_address(forwarded[0].strip())
            if isinstance(client_ip, ipaddress.IPv6Address) and client_ip.ipv4_mapped:
                client_ip = client_ip.ipv4_mapped
        except ValueError as exc:
            raise APIError(400, "The trusted proxy supplied an invalid client IP address", "invalid_proxy_identity") from exc
        if client_ip.is_unspecified or client_ip.is_multicast:
            raise APIError(400, "The trusted proxy supplied a non-unicast client address", "invalid_proxy_identity")
        return "forwarded:" + client_ip.compressed

    def _admit_parsed_request(self, request, client_address, headers):
        identity = self.proxy_identity(client_address, headers)
        with self.request_lock:
            current = self.request_peers.get(request)
            if current == identity:
                return True
        if current is not None:
            self.request_parsed(request)
        return self._reserve_preauth_identity(request, identity)

    def _inspect_proxy_request(self, data, address):
        head = http_head(data, maximum=MAX_REQUEST_HEADER_BYTES, allow_lf=True, allow_obs_text=True)
        if head is None:
            return None
        try:
            identity = self.proxy_identity(address, head)
        except APIError as exc:
            raise AdmissionError(exc.status, exc.code, exc.message) from None
        if head.one("Transfer-Encoding") or head.one("Expect"):
            raise AdmissionError(code="invalid_body", message="Send a complete bounded request without transfer encoding")
        try:
            raw_length = head.one("Content-Length", "0")
        except AdmissionError:
            raise AdmissionError(code="invalid_body", message="Use one request content length") from None
        if not raw_length.isascii() or not raw_length.isdecimal():
            raise AdmissionError(code="invalid_body", message="Use a bounded request content length")
        if len(raw_length) > 8 or int(raw_length) > 8192:
            raise AdmissionError(413, "body_too_large", "The request body exceeded its limit")
        end = head.end + int(raw_length)
        if len(data) < end:
            return None
        if len(data) != end:
            raise AdmissionError(message="Proxy requests cannot be pipelined")
        return identity

    def _proxy_request_ready(self, request, address, data, identity):
        with self.request_lock:
            self.request_prefaces[request] = data
        self._start_request(request, address, identity)

    def request_parsed(self, request):
        with self.request_lock:
            peer = self.request_peers.pop(request, None)
            if peer is not None:
                remaining = self.preauth_requests[peer] - 1
                if remaining:
                    self.preauth_requests[peer] = remaining
                else:
                    del self.preauth_requests[peer]

    def _forget_request(self, request):
        self.request_parsed(request)
        with self.request_lock:
            self.request_started.pop(request, None)
            self.request_prefaces.pop(request, None)

    def _reject_request(self, request):
        # An unhandshaken TLS socket must be closed without performing TLS work
        # in the accept thread. Plain HTTP gets a best-effort nonblocking 503.
        if not isinstance(request, ssl.SSLSocket):
            body = b'{"error":"Appa has reached its connection limit","code":"busy"}'
            response = (b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n"
                        b"Cache-Control: no-store\r\nConnection: close\r\nContent-Length: "
                        + str(len(body)).encode("ascii") + b"\r\n\r\n" + body)
            try:
                request.setblocking(False)
                request.send(response)
            except OSError:
                pass
        self.shutdown_request(request)

    def process_request(self, request, client_address):
        peer = ipaddress.ip_address(client_address[0])
        if isinstance(peer, ipaddress.IPv6Address) and peer.ipv4_mapped:
            peer = peer.ipv4_mapped
        if peer.is_loopback and not isinstance(request, ssl.SSLSocket):
            self.proxy_admission.submit(request, client_address, deadline=self.request_deadline(request),
                grace=self.request_parse_grace, minimum_rate=self.minimum_request_parse_rate)
            return
        self._start_request(request, client_address)

    def _start_request(self, request, client_address, identity=None):
        if not (self._reserve_preauth_identity(request, identity) if identity is not None else self._admit_peer(request, client_address)):
            self._forget_request(request)
            self._reject_request(request)
            return
        if not self.request_slots.acquire(blocking=False):
            self._forget_request(request)
            self._reject_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.request_slots.release()
            self._forget_request(request)
            raise

    def process_request_thread(self, request, client_address):
        try:
            if isinstance(request, ssl.SSLSocket):
                try:
                    remaining = self.request_deadline(request) - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("TLS handshake exceeded its deadline")
                    request.settimeout(remaining)
                    request.do_handshake()
                except OSError:
                    self.shutdown_request(request)
                    return
            super().process_request_thread(request, client_address)
        finally:
            self._forget_request(request)
            self.request_slots.release()

    def purge_folder_index(self, index_id):
        from engine.private_index import IndexCapacityError, purge
        try:
            return purge(self.config, index_id)
        except (OSError, IndexCapacityError):
            return False

    def authority_revoked(self, owner_id, session_id=None, grant_id=None):
        if session_id:
            self.jobs.invalidate_owner(owner_id, session_id)
            self.snapshots.discard(owner_id + "/" + session_id)
        elif grant_id:
            self.jobs.invalidate_grant(owner_id, grant_id)
            self.snapshots.discard_grant(owner_id, grant_id)

    def rate_check(self, identity, *, pairing=False, limit=30):
        now = time.monotonic()
        with self.rate_lock:
            # Pairing has its own bounded socket-peer buckets. Established
            # sessions use validated principals, never forwarding headers or
            # the reverse proxy's shared source address.
            buckets = self.pair_rate if pairing else self.rate
            if identity not in buckets and len(buckets) >= 1024:
                for key in list(buckets):
                    stamps = buckets[key]
                    if not stamps or now - stamps[-1] >= 60:
                        del buckets[key]
                if len(buckets) >= 1024:
                    raise APIError(429, "Request accounting is at capacity. Please wait a moment.", "rate_capacity")
            q = buckets[identity]
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= limit:
                raise APIError(429, "Too many requests. Please wait a moment.", "rate_limit")
            q.append(now)

    def service_actions(self):
        # BaseServer runs this on every serving poll, including idle periods.
        self.snapshots.prune()
        # Cancellation can hold this lock while terminating a process tree.
        # Optional cache cleanup must never hold up accepting new connections.
        if self.jobs.lock.acquire(blocking=False):
            try:
                self.jobs._prune()
            finally:
                self.jobs.lock.release()

    def server_close(self):
        if self.proxy_admission is not None:
            self.proxy_admission.close()
        with self.browser_lock:
            if self.browser_proxy is not None:
                self.browser_proxy.close()
                self.browser_proxy = None
        self.jobs.close()
        self.authority.close()
        super().server_close()


class Handler(BaseHTTPRequestHandler):
    server_version = "Appa"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.rfile.close()
        self._request_reader = _DeadlineReader(self.connection,
            self.server.request_deadline(self.request), self.server.request_parse_grace,
            self.server.minimum_request_parse_rate, self.server.request_prefaces.pop(self.request, b""))
        self.rfile = io.BufferedReader(self._request_reader)

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except _HeaderBudgetExceeded:
            # The request line itself may not have finished. Initialize only
            # safe response state, and do not materialize or echo partial input.
            self.request_version = self.protocol_version
            self.requestline = ""
            self.command = None
            self.close_connection = True
            self._request_reader.finished = True
            self.server.request_parsed(self.request)
            self.connection.settimeout(1)
            self.respond(431, {"error": "Request line and headers exceed Appa's 32 KiB limit",
                               "code": "headers_too_large"})

    def _finish_request_parse(self):
        reader = getattr(self, "_request_reader", None)
        if reader is None or reader.finished:
            return
        reader.finished = True
        self.connection.settimeout(10)
        self.server.request_parsed(self.request)
        if time.monotonic() > reader.deadline:
            raise TimeoutError("request parsing exceeded its deadline")

    def parse_request(self):
        parsed = super().parse_request()
        if not parsed:
            self._finish_request_parse()
            return False
        try:
            admitted = self.server._admit_parsed_request(self.request, self.client_address, self.headers)
        except APIError as error:
            self.close_connection = True
            self._finish_request_parse()
            self.respond(error.status, {"error": error.message, "code": error.code})
            return False
        if not admitted:
            self.close_connection = True
            self._finish_request_parse()
            self.respond(503, {"error": "Appa has reached this client's request parsing limit", "code": "busy"})
            return False
        self._https_transport = (isinstance(self.connection, ssl.SSLSocket)
            or self.server.proxy_identity(self.client_address, self.headers).startswith("forwarded:"))
        if self.command != "POST":
            self._finish_request_parse()
        return True

    def log_message(self, format, *args):
        # Queries, source URLs, access tokens and client addresses are not logged.
        pass

    def send_error(self, code, message=None, explain=None):
        self.respond(code, {"error":"The request could not be handled", "code":"http_error"})

    def respond(self, status, data, content_type="application/json; charset=utf-8", extra=None):
        body = json.dumps(data, ensure_ascii=False).encode() if isinstance(data, (dict, list)) else data
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store" if getattr(self, "path", "").startswith("/api/") else "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if self.server.config.public_origin and getattr(self, "_https_transport", False):
            # Only a validated HTTPS hop can establish this host's HSTS policy.
            # Subdomains and preload are intentionally outside Appa's scope.
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Connection", "close")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def check_host(self):
        if len(self.headers.get_all("Host", [])) != 1:
            raise APIError(400, "Use one server address", "bad_host")
        if len(self.headers.get_all("Origin", [])) > 1:
            raise APIError(400, "Use one request origin", "bad_origin")
        raw = self.headers.get("Host", "")
        try:
            parts = urlsplit("//" + raw)
            host = (parts.hostname or "").lower()
            _ = parts.port
            if parts.username or parts.password or parts.path or parts.query or parts.fragment:
                raise ValueError()
        except ValueError:
            raise APIError(400, "Invalid server address", "bad_host")
        if host not in self.server.config.allowed_hosts:
            raise APIError(403, "This server address is not configured for Appa", "bad_host")
        origin = self.headers.get("Origin")
        public_origin = self.server.config.public_origin
        secure_transport = getattr(self, "_https_transport", isinstance(self.connection, ssl.SSLSocket))
        if origin:
            scheme = "https" if secure_transport else "http"
            permitted = {scheme + "://" + raw}
            if public_origin:
                # Allowed hostnames do not authorize alternate public origins,
                # ports or a plaintext spelling of the configured HTTPS origin.
                permitted = {public_origin}
                if (local_host(host) and local_host(self.client_address[0])
                        and not any(self.headers.get_all(name, []) for name in
                            ("X-Appa-Proxy-Token", "Forwarded", "X-Forwarded-For",
                             "X-Forwarded-Host", "X-Forwarded-Proto"))):
                    permitted.add(scheme + "://" + raw)
            if origin not in permitted:
                raise APIError(403, "Cross-origin requests are not allowed", "bad_origin")
        if public_origin and (not local_host(host) or origin == public_origin) and not secure_transport:
            # A forwarded request with all proxy headers omitted must not obtain
            # the public app shell or submit credentials over a plaintext edge.
            raise APIError(403, "Public Appa access requires TLS or an authenticated HTTPS reverse proxy", "https_required")
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            raise APIError(403, "Cross-site requests are not allowed", "bad_origin")

    def local_peer(self):
        try:
            if not ipaddress.ip_address(self.client_address[0]).is_loopback:
                return False
            if any(self.headers.get(name) is not None for name in
                   ("Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto")):
                return False
            names = [urlsplit("//" + self.headers.get("Host", "")).hostname]
            if self.server.config.public_origin:
                names.append(urlsplit(self.server.config.public_origin).hostname)
            for name in names:
                if name == "localhost":
                    continue
                if not ipaddress.ip_address(name or "").is_loopback:
                    return False
            return True
        except ValueError:
            return False

    @staticmethod
    def scope_key(principal):
        return principal.owner_id + "/" + principal.session_id

    def secure_cookie(self):
        # Only the operator's explicit HTTPS origin is trusted, never proxy headers.
        return isinstance(self.connection, ssl.SSLSocket) or self.server.config.public_origin.startswith("https://")

    def auth(self, cookie_only=False):
        authority, cfg = self.server.authority, self.server.config
        if any(len(self.headers.get_all(name, [])) > 1 for name in ("Authorization", "Cookie", CSRF_HEADER)):
            raise AuthorityError("authentication_required", "Use one device credential", 401)
        header = self.headers.get("Authorization")
        cookie = self.headers.get("Cookie")
        if cookie_only or cookie and header is None:
            principal = authority.authenticate(cookie_token(cookie))
            # Cookies are host scoped. All protected reads and writes also need
            # the independent proof issued to the paired origin.
            authority.require_csrf(principal, self.headers.get(CSRF_HEADER))
            return principal
        if header is not None and not header.startswith("Bearer "):
            raise AuthorityError("authentication_required", "Use a paired session or the Appa owner token", 401)
        # Compare the bounded high-entropy credential in constant time. Failed
        # guesses share a small budget; a valid owner must not be locked out by
        # another local process filling that pre-authentication bucket.
        try:
            return authority.legacy_principal(header[7:] if header else "", cfg.access_token)
        except AuthorityError:
            self.server.rate_check(self.pairing_rate_identity(), pairing=True, limit=5)
            raise

    def connectors(self, principal):
        from engine.private_sources import connector_catalog
        cfg, authority = self.server.config, self.server.authority
        rules = catalog_from_config(cfg)
        rows = connector_catalog(cfg)
        for row in rows:
            permissions = []
            for cap, recipients in rules.get(row["resource"], {}).get("capabilities", {}).items():
                for recipient in recipients:
                    permissions.append({"capability":cap, "resource":row["resource"], "recipient":recipient,
                                        "authorized":authority.can(principal, cap, row["resource"], recipient)})
            row["permissions"] = permissions
            row["authorized"] = (not row["requires_grant"] or any(
                p["capability"] == "search" and p["authorized"] for p in permissions))
        return {"connectors":rows, "model_recipient":cfg.ai_url if cfg.ai_provider != "none" else None}

    def read_body(self):
        try:
            if self.headers.get("Transfer-Encoding"):
                raise APIError(400, "Transfer encoding is unsupported", "invalid_body")
            if self.headers.get_content_type() != "application/json":
                raise APIError(415, "Send application/json", "invalid_body")
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0]):
                raise APIError(400, "Invalid request length", "invalid_body")
            length = int(lengths[0])
            if not 0 < length <= 8192:
                raise APIError(413, "The request exceeds Appa's size limit", "invalid_body")
            try:
                body = self.rfile.read(length)
                if len(body) != length:
                    raise ValueError()
                decoded = body.decode("utf-8")
                _validate_json_nesting(decoded)
                data = json.loads(decoded)
                if not isinstance(data, dict):
                    raise ValueError()
                return data
            except (ValueError, UnicodeError, RecursionError):
                raise APIError(400, "Send a valid, bounded JSON object", "invalid_body")
        finally:
            self._finish_request_parse()

    @staticmethod
    def request_id(data):
        value = data["request_id"] if "request_id" in data else uuid.uuid4().hex
        if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{8,64}", value):
            raise APIError(400, "Invalid request identifier", "invalid_request")
        return value

    def do_GET(self):
        try:
            self.check_host()
            path = urlsplit(self.path).path
            if path == "/api/status":
                cfg = self.server.config
                self.respond(200, {"version":VERSION, "search_provider":cfg.provider,
                                   "search_scope":"encyclopedia" if cfg.provider == "wikipedia" else "general_web",
                                   "ai":{"configured":cfg.ai_provider != "none", "model":cfg.ai_model or None,
                                         "state":"configured_not_probed" if cfg.ai_provider != "none" else "not_configured"},
                                   "auth_required":bool(cfg.access_token),
                                   "job_timeout_seconds":cfg.job_timeout, "history_default":False,
                                   "max_answer_sources":cfg.max_sources, "snapshot_ttl_seconds":self.server.snapshots.ttl,
                                   "staged_search":True, "request_replay_seconds":120,
                                   "device_sessions":True, "owner_grants":True,
                                   "deployment":"local_lan_alpha"})
                return
            if path in ("/api/session", "/api/connectors", "/api/grants", "/api/sessions", "/api/ledger", "/api/browser"):
                principal = self.auth(cookie_only=path == "/api/session")
                authority = self.server.authority
                if path == "/api/browser":
                    authority.require_owner(principal)
                    if not self.local_peer():
                        raise APIError(403, "Browser transport belongs to the local native client", "local_only")
                    with self.server.browser_lock:
                        if self.server.browser_proxy is None:
                            from engine.browser_proxy import BrowserProxy
                            self.server.browser_proxy = BrowserProxy()
                        result = self.server.browser_proxy.info()
                elif path == "/api/session":
                    result = authority.session_info(principal)
                elif path == "/api/connectors":
                    result = self.connectors(principal)
                    if self.local_peer():
                        result["protection"] = protection_details()
                elif path == "/api/grants":
                    result = {"grants":authority.list_grants(principal)}
                elif path == "/api/sessions":
                    result = {"sessions":authority.list_sessions(principal)}
                else:
                    result = {"events":authority.ledger(principal)}
                self.respond(200, result)
                return
            if path.startswith("/api/"):
                raise APIError(404, "Endpoint not found", "not_found")
            asset = self.server.static_assets.get(path) if self.server.static_assets is not None else None
            if asset is None:
                raise APIError(404, "Page not found", "not_found")
            body, content_type = asset
            self.respond(200, body, content_type, {"Service-Worker-Allowed":"/"} if path == "/sw.js" else None)
        except (APIError, AuthorityError) as exc:
            self.respond(exc.status, {"error":exc.message, "code":exc.code})

    def do_HEAD(self):
        self.do_GET()

    def run_job(self, packet, job_id, principal, *, inherited_grants=()):
        cfg, authority = self.server.config, self.server.authority
        permissions = []

        def require(capability, resource, recipient):
            authority.require(principal, capability, resource, recipient)
            permission = {"capability":capability, "resource":resource, "recipient":recipient}
            if permission not in permissions:
                permissions.append(permission)

        operation = packet["operation"]
        connector = packet.get("connector_id", "public")
        if operation == "discover" and connector != "public":
            recipient = "local" if connector.startswith("files:") else cfg.trusted_searx_url
            require("search", connector, recipient)
        elif operation == "private_read":
            require("read", connector, "local")
        elif operation == "answer":
            from engine.worker_contract import model_evidence_resources
            selected = [r for r in packet["snapshot"]["results"] if r["id"] in packet["source_ids"]]
            resources = sorted({r["connector_id"] for r in selected if r.get("connector_id", "").startswith("files:")})
            for resource in resources:
                require("read", resource, "local")
            disclosure_resources = model_evidence_resources(packet["snapshot"], packet["source_ids"])
            if disclosure_resources and cfg.ai_provider != "none":
                packet = {**packet, "allow_model":all(authority.can(principal, "model_evidence", r, cfg.ai_url)
                                                       for r in disclosure_resources)}
                if packet["allow_model"]:
                    for resource in disclosure_resources:
                        require("model_evidence", resource, cfg.ai_url)
        context = None
        # Bind execution grants too: revoking model disclosure must stop an
        # admitted model job, even while the separate local-read grant remains.
        publication = authority.begin_publication(principal, permissions,
            ttl=min(3600, math.ceil(cfg.job_timeout) + 10), inherited_grants=inherited_grants)
        def preflight():
            authority.validate_publication(publication)
            for permission in permissions:
                authority.require(principal, **permission, record=False)

        try:
            if permissions:
                context = authority.worker_context(principal, permissions, ttl=min(3600, math.ceil(cfg.job_timeout) + 10))
                packet = {**packet, "authority_context":context}
            result = self.server.jobs.run(packet, job_id, owner=self.scope_key(principal), preflight=preflight,
                                          grant_revisions=publication.grant_revisions)
            authority.validate_publication(publication)
            return result, publication
        except BaseException:
            authority.finish_publication(publication)
            raise
        finally:
            if context:
                authority.release_worker_context(context)

    def publish_job(self, result, publication, operation, *, reservation=None):
        authority = self.server.authority
        def commit():
            # This bounded in-memory commit is the publication boundary shared
            # with grant/session revocation. No socket I/O occurs under its lock.
            response = dict(result)
            body = json.dumps(response, ensure_ascii=False).encode("utf-8")
            if len(body) > 6 * 1024 * 1024:
                raise APIError(502, "The result exceeds its publication budget", "worker_output_limit")
            authority.record(publication.principal,
                "read" if operation == "private_read" else "search" if operation == "discover" else operation,
                "completed")
            # Reject malformed/oversize data or failed audit persistence before
            # snapshot mutation. Added fields below are bounded server values.
            if reservation is not None:
                response.update(self.server.snapshots.commit(self.scope_key(publication.principal),
                    reservation, result, publication.grant_revisions))
                body = json.dumps(response, ensure_ascii=False).encode("utf-8")
            return body

        try:
            body = authority.commit_publication(publication, commit)
        finally:
            authority.finish_publication(publication)
        # A response committed before revocation may finish transport after it.
        # Revocation never waits on a slow reader, and purges bound snapshots
        # before its successful response; no new snapshot can commit afterwards.
        self.respond(200, body)

    def pairing_rate_identity(self):
        return self.server.proxy_identity(self.client_address, self.headers)

    def do_POST(self):
        try:
            self.check_host()
            path = urlsplit(self.path).path
            data = self.read_body()
            authority, cfg = self.server.authority, self.server.config
            if path == "/api/session":
                # Verify forwarding authority even for valid owner credentials,
                # but reserve the shared peer bucket for authentication failures.
                # Structural/body/connection limits already ran before this point.
                identity = self.pairing_rate_identity()
                if set(data) - {"owner_token", "device_name", "scope"}:
                    raise APIError(400, "Use the supported device pairing fields", "invalid_request")
                try:
                    paired = authority.pair(data.get("owner_token", ""), cfg.access_token,
                                            data.get("device_name", "Appa device"), data.get("scope", "owner"))
                except AuthorityError as exc:
                    if exc.code == "authentication_required" and exc.status == 401:
                        self.server.rate_check(identity, pairing=True)
                    raise
                self.respond(200, {"session":paired["session"], "csrf_token":paired["csrf_token"]},
                             extra={"Set-Cookie":session_cookie(paired["token"], secure=self.secure_cookie(), max_age=cfg.session_ttl)})
                return
            principal = self.auth()
            scope = self.scope_key(principal)
            if path == "/api/phishing-hashes":
                if (not self.local_peer() or set(data) != {"version"} or
                        type(data["version"]) is not int or not 0 <= data["version"] < 2**40):
                    raise APIError(400, "Invalid URL list request", "invalid_request")
                from engine.appa.path_threats import current
                snapshot = current()
                if snapshot is None:
                    raise APIError(503, "Phishing protection could not refresh", "unavailable")
                reply = {"version": snapshot.version}
                if data["version"] != snapshot.version:
                    reply["hashes"] = snapshot.text
                self.respond(200, reply)
                return
            if path == "/api/live-web-local-protection":
                if (not self.local_peer() or principal.session_id != getattr(self.server, "native_browser_session_id", None)):
                    raise APIError(403, "Only the local Appa desktop session can change Live Web protection", "forbidden")
                if set(data) != {"enabled"} or type(data["enabled"]) is not bool:
                    raise APIError(400, "Choose a valid Live Web protection setting", "invalid_request")
                setting = self.server.browser_proxy.local_protection
                if data["enabled"]:
                    setting.set()
                else:
                    setting.clear()
                self.respond(200, {"enabled": data["enabled"]})
                return
            if path == "/api/site-verdict":
                if (not self.local_peer() or set(data) != {"host"} or
                        not isinstance(data["host"], str) or len(data["host"]) > 254):
                    raise APIError(400, "Use a public hostname", "invalid_request")
                from engine.appa.threat_dns import verdict_record
                native = principal.session_id == getattr(self.server, "native_browser_session_id", None)
                self.respond(200, verdict_record(data["host"],
                             local_protection=native and self.server.browser_proxy.local_protection.is_set()))
                return
            if path in ("/api/session/logout", "/api/grants", "/api/grants/revoke", "/api/sessions/revoke"):
                self.server.rate_check(scope)
                extra = None
                if path == "/api/session/logout":
                    if data:
                        raise APIError(400, "Logout accepts an empty object", "invalid_request")
                    result = authority.revoke_session(principal, principal.session_id)
                    extra = {"Set-Cookie":clear_session_cookie(secure=self.secure_cookie())}
                elif path == "/api/grants":
                    result = {"grant":authority.create_grant(principal, data)}
                elif path == "/api/grants/revoke":
                    if set(data) != {"grant_id"}:
                        raise APIError(400, "Choose one grant to revoke", "invalid_request")
                    result = authority.revoke_grant(principal, data["grant_id"], cleanup=self.server.purge_folder_index)
                else:
                    if set(data) != {"session_id"}:
                        raise APIError(400, "Choose one device session to revoke", "invalid_request")
                    result = authority.revoke_session(principal, data["session_id"])
                    if data["session_id"] == principal.session_id:
                        extra = {"Set-Cookie":clear_session_cookie(secure=self.secure_cookie())}
                self.respond(200, result, extra=extra)
                return
            if path == "/api/cancel" and "request_id" not in data:
                raise APIError(400, "Cancellation needs the original request identifier", "invalid_request")
            job_id = self.request_id(data)
            if path == "/api/cancel":
                cancelled, changed = self.server.jobs.cancel(job_id, owner=scope, report_change=True)
                if changed:
                    authority.record(principal, "cancel", "cancelled")
                self.respond(200, {"accepted":True, "cancelled":cancelled, "request_id":job_id})
                return
            self.server.rate_check(scope)
            if path in ("/api/search", "/api/discover"):
                query = validate_query(data.get("query", ""))
                mode = data.get("mode", "web")
                limit = data.get("limit", DISCOVERY_RESULTS)
                if mode not in ("web", "answer") or isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
                    raise ValueError("Choose web or answer mode and 1 to 50 results")
                operation = "discover" if path == "/api/discover" else "search"
                connector = data.get("connector_id", "public")
                if not isinstance(connector, str):
                    raise ValueError("Choose a configured connector")
                if operation == "search" and connector != "public":
                    raise APIError(400, "Use staged discovery for the selected private connector", "staged_search_required")
                packet = {"operation":operation, "query":query, "mode":mode, "limit":limit}
                if operation == "discover":
                    packet["connector_id"] = connector
                    reservation = self.server.snapshots.reserve(scope)
                    publication = None
                    try:
                        result, publication = self.run_job(packet, job_id, principal)
                        self.publish_job(result, publication, operation, reservation=reservation)
                    finally:
                        self.server.snapshots.release(scope, reservation)
                        if publication:
                            authority.finish_publication(publication)
                else:
                    result, publication = self.run_job(packet, job_id, principal)
                    self.publish_job(result, publication, operation)
            elif path == "/api/answer":
                if any(k not in ("snapshot_id", "source_ids", "request_id") for k in data):
                    raise APIError(400, "Answers accept only a snapshot and its source identifiers", "invalid_source")
                snapshot, inherited_grants = self.server.snapshots.get_with_grants(scope, data.get("snapshot_id"))
                ids = data.get("source_ids", automatic_ids(snapshot, self.server.config))
                known = {r["id"] for r in snapshot["results"]}
                if (not isinstance(ids, list) or not 1 <= len(ids) <= self.server.config.max_sources
                        or any(not isinstance(i, str) or i not in known for i in ids) or len(set(ids)) != len(ids)):
                    raise APIError(400, "Choose source identifiers from this search within its source limit", "invalid_source")
                result, publication = self.run_job({"operation":"answer", "snapshot":snapshot, "source_ids":ids}, job_id, principal,
                                                   inherited_grants=inherited_grants)
                self.publish_job(result, publication, "answer")
            elif path == "/api/read":
                from engine.appa.public import validate_url
                inherited_grants = ()
                if "snapshot_id" in data:
                    snapshot, inherited_grants = self.server.snapshots.get_with_grants(scope, data["snapshot_id"])
                    row = next((r for r in snapshot["results"] if r["id"] == data.get("source_id")), None)
                    if row is None:
                        raise APIError(400, "Choose a source from this search", "invalid_source")
                    connector, resource, url = row.get("connector_id", "public"), row.get("resource_id"), row["url"]
                else:
                    connector, resource, url = data.get("connector_id", "public"), data.get("resource_id"), data.get("url", "")
                if isinstance(connector, str) and connector.startswith("files:"):
                    from engine.private_sources import resource_parts
                    resource_parts(resource)
                    packet = {"operation":"private_read", "connector_id":connector, "resource_id":resource}
                else:
                    if connector not in ("public", "searxng:private") or not isinstance(url, str) or len(url) > 4096:
                        raise ValueError("Choose a public HTTPS source")
                    validate_url(url)
                    packet = {"operation":"read", "url":url}
                result, publication = self.run_job(packet, job_id, principal, inherited_grants=inherited_grants)
                self.publish_job(result, publication, packet["operation"])
            else:
                raise APIError(404, "Endpoint not found", "not_found")
        except (APIError, AuthorityError) as exc:
            self.respond(exc.status, {"error":exc.message, "code":exc.code})
        except (ValueError, TypeError) as exc:
            self.respond(400, {"error":str(exc), "code":"invalid_request"})
        except (OSError, TimeoutError):
            self.respond(408, {"error":"The connection ended before the request completed", "code":"connection_timeout"})
