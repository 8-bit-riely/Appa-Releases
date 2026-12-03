"""Owner sessions, exact grants, and fresh authorization for isolated workers.

Session, CSRF, and worker lease secrets stay in memory. Optional SQLite preserves
only grants and bounded metadata. The narrow worker broker binds literal loopback
and never changes the public reader's guard.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import hmac
import io
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from typing import Callable
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .connection_admission import AdmissionError, ExclusiveWindowsListener, ConnectionAdmission, PrefixReader, http_head

COOKIE_NAME = "appa_session"
CSRF_HEADER = "X-Appa-CSRF"
CAPABILITIES = frozenset({"search", "read", "model_evidence"})
_TOKEN = re.compile(r"[A-Za-z0-9_-]{32,128}\Z")
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_EVENTS = frozenset({"pair", "logout", "session_revoke", "grant_create", "grant_revoke", "authorize", "lease_create", "lease_release", "search", "read", "answer", "cancel"})


class AuthorityError(ValueError):
    def __init__(self, code: str, message: str, status: int = 403):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


@dataclass(frozen=True)
class Principal:
    session_id: str
    owner_id: str
    device_id: str
    device_name: str
    scope: str
    created_at: float
    expires_at: float

    def public(self) -> dict:
        return asdict(self)


@dataclass
class _Session:
    principal: Principal
    token_hash: str
    csrf: str
    deadline: float


@dataclass
class _Lease:
    principal: Principal
    permissions: frozenset[tuple[str, str, str]]
    deadline: float
    secret: str
    grants: dict[tuple[str, str, str], tuple[str, int] | None]


@dataclass(frozen=True)
class Publication:
    token: str
    principal: Principal
    permissions: tuple[tuple[str, str, str], ...]
    grant_revisions: tuple[tuple[str, int], ...]
    deadline: float

    @property
    def owner_id(self):
        return self.principal.owner_id

    @property
    def session_id(self):
        return self.principal.session_id


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _proof(secret: str, direction: str, nonce: str, body: bytes) -> str:
    return hmac.new(secret.encode("ascii"), direction.encode("ascii") + b"\n" + nonce.encode("ascii") + b"\n" + body,
                    hashlib.sha256).hexdigest()


def _equal_secret(left, right) -> bool:
    if not isinstance(left, str) or not isinstance(right, str) or len(left) > 4096 or len(right) > 4096:
        return False
    try:
        return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))
    except UnicodeError:
        return False


def _text(value, maximum: int, field: str, *, empty: bool = False) -> str:
    if (not isinstance(value, str) or (not value and not empty) or len(value) > maximum
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise AuthorityError("invalid_authority_request", "Invalid " + field, 400)
    try:
        value.encode("utf-8")
    except UnicodeError:
        raise AuthorityError("invalid_authority_request", "Invalid " + field, 400) from None
    return value


def _bounded(value, low: int, high: int, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise AuthorityError("invalid_authority_request", "Invalid " + field, 400)
    return value


def cookie_token(header: str | None) -> str:
    if not header or not isinstance(header, str) or len(header) > 8192:
        return ""
    parts = [p.strip() for p in header.split(";") if p.strip().startswith(COOKIE_NAME + "=")]
    if len(parts) != 1:
        return ""
    try:
        cookies = SimpleCookie()
        cookies.load(header)
        value = cookies[COOKIE_NAME].value
    except (KeyError, ValueError, CookieError):
        return ""
    return value if _TOKEN.fullmatch(value) else ""


def session_cookie(token: str, *, secure: bool = False, max_age: int = 28800) -> str:
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        raise ValueError("Invalid session cookie token")
    age = _bounded(max_age, 1, 31536000, "cookie lifetime")
    return (f"{COOKIE_NAME}={token}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict" + ("; Secure" if secure else ""))


def clear_session_cookie(*, secure: bool = False) -> str:
    return f"{COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" + ("; Secure" if secure else "")


def catalog_from_config(config) -> dict:
    """Exact operator resources; changing a root under an alias invalidates grants."""
    from .service_tls import trust_revision
    from .folder_identity import capture, index_id
    bindings = {(name, path): value for name, path, value in getattr(config, "private_root_identities", ())}
    catalog = {}
    model = getattr(config, "ai_url", "") if getattr(config, "ai_provider", "none") != "none" else ""

    def model_revision(resource_revision):
        recipient = [resource_revision, model, getattr(config, "ai_provider", "none"),
            getattr(config, "ai_model", ""), _hash(getattr(config, "ai_key", ""))]
        if trust_revision(config):
            recipient.append(trust_revision(config))
        return _hash(json.dumps(recipient, separators=(",", ":")))

    for alias, root in getattr(config, "private_roots", ()):
        capabilities = {"search": ["local"], "read": ["local"]}
        if model:
            capabilities["model_evidence"] = [model]
        identity = bindings[(alias, root)] if (alias, root) in bindings else capture(root)
        root_revision = index_id("files:" + alias, root, identity) if identity else "folder-unavailable"
        catalog["files:" + alias] = {"capabilities": capabilities, "revision": root_revision, "folder": (str(root), identity),
            "capability_revisions": {"model_evidence": model_revision(root_revision)} if model else {}}
    endpoint = getattr(config, "trusted_searx_url", "")
    if endpoint:
        capabilities = {"search": [endpoint]}
        revision = "private-service\0" + endpoint
        if trust_revision(config, "private_search"):
            revision += "\0" + trust_revision(config, "private_search")
        resource_revision = _hash(revision)
        if model:
            capabilities["model_evidence"] = [model]
        catalog["searxng:private"] = {"capabilities": capabilities, "revision": resource_revision,
            "capability_revisions": {"model_evidence": model_revision(resource_revision)} if model else {}}
    return catalog


class AuthorityStore:
    def __init__(self, state_dir: str = "", session_ttl: int = 28800, catalog: dict | None = None,
                 *, owner_id: str = "owner", max_sessions: int = 64, max_grants: int = 128,
                 max_events: int = 512, max_leases: int = 128,
                 clock: Callable[[], float] = time.time, monotonic: Callable[[], float] | None = None):
        self.session_ttl = _bounded(session_ttl, 1, 31536000, "session lifetime")
        self.max_sessions = _bounded(max_sessions, 1, 4096, "session capacity")
        self.max_grants = _bounded(max_grants, 1, 4096, "grant capacity")
        self.max_events = _bounded(max_events, 1, 10000, "ledger capacity")
        self.max_leases = _bounded(max_leases, 1, 4096, "worker capacity")
        self.owner_id = _text(owner_id, 128, "owner identifier")
        self._clock = clock
        self._mono = monotonic or (time.monotonic if clock is time.time else clock)
        self._lock = threading.RLock()
        self._sessions: dict[str, _Session] = {}
        self._tokens: dict[str, str] = {}
        self._leases: dict[str, _Lease] = {}
        self._publications: dict[str, Publication] = {}
        self._legacy: dict[str, str] = {}
        self._catalog = {}
        self._broker = self._broker_thread = None
        self._closed = False
        self.on_revoke = None
        self.set_catalog(catalog if catalog is not None else {})
        location = ":memory:"
        if state_dir:
            directory = Path(state_dir).expanduser()
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            path = directory / "authority.sqlite3"
            if path.is_symlink():
                raise ValueError("Authority storage must be a regular local database")
            location = str(path)
        self._db = sqlite3.connect(location, check_same_thread=False, timeout=5)
        self._db.row_factory = sqlite3.Row
        if state_dir and os.name == "posix":
            os.chmod(location, 0o600)
        self._db.executescript("""
          CREATE TABLE IF NOT EXISTS grants (
            grant_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, subject_device_id TEXT,
            capability TEXT NOT NULL, resource TEXT NOT NULL, recipient TEXT NOT NULL,
            resource_revision TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL,
            revoked_at REAL, revision INTEGER NOT NULL DEFAULT 1, index_id TEXT);
          CREATE INDEX IF NOT EXISTS grants_owner ON grants(owner_id);
          CREATE TABLE IF NOT EXISTS ledger (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL,
            owner_id TEXT NOT NULL, session_id TEXT NOT NULL, device_id TEXT NOT NULL,
            operation TEXT NOT NULL, outcome TEXT NOT NULL, capability TEXT NOT NULL,
            resource TEXT NOT NULL, recipient TEXT NOT NULL, grant_id TEXT NOT NULL);
        """)
        # Older grants contain only a path hash. Retain their previous derivative
        # ID when provable, but never upgrade them to object-bound permissions.
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            columns = {row[1] for row in self._db.execute("PRAGMA table_info(grants)")}
            if "index_id" not in columns:
                self._db.execute("ALTER TABLE grants ADD COLUMN index_id TEXT")
            self._identify_legacy_indexes()

    def _identify_legacy_indexes(self):
        for resource, (root, _identity) in self._folder_bindings.items():
            self._db.execute("""UPDATE grants SET index_id=? WHERE resource=? AND resource_revision=?
                AND capability IN ('search','read') AND index_id IS NULL""",
                (_hash(resource + "\0" + root), resource, _hash("file-root\0" + root)))

    def _open(self):
        if self._closed:
            raise AuthorityError("authority_unavailable", "Owner authority is unavailable", 503)

    def set_catalog(self, catalog: dict) -> None:
        if not isinstance(catalog, dict) or len(catalog) > 64:
            raise ValueError("Authority catalog must contain at most 64 named resources")
        normalized = {}
        folders = {}
        for resource, entry in catalog.items():
            if (not isinstance(resource, str) or not _IDENTIFIER.fullmatch(resource)
                    or not (resource.startswith("files:") or resource == "searxng:private")):
                raise ValueError("Authority catalog contains an invalid connector identifier")
            if not isinstance(entry, dict):
                raise ValueError("Authority catalog needs exact capability recipients")
            capabilities = entry.get("capabilities", entry)
            revision = entry.get("revision", "") if "capabilities" in entry else ""
            if not isinstance(revision, str) or len(revision) > 128:
                raise ValueError("Authority resource revision is invalid")
            if not isinstance(capabilities, dict) or set(capabilities) - CAPABILITIES:
                raise ValueError("Authority catalog contains an unsupported capability")
            rules = {}
            for capability, recipients in capabilities.items():
                if not isinstance(recipients, (list, tuple, set, frozenset)) or not 1 <= len(recipients) <= 16:
                    raise ValueError("Authority recipients must be a bounded exact list")
                checked = []
                for recipient in recipients:
                    _text(recipient, 2048, "recipient")
                    if "*" in recipient or recipient.strip() != recipient:
                        raise ValueError("Wildcard recipients are not supported")
                    checked.append(recipient)
                rules[capability] = frozenset(checked)
            baseline = revision or _hash(json.dumps({k: sorted(v) for k, v in rules.items()}, sort_keys=True))
            revisions = entry.get("capability_revisions", {}) if "capabilities" in entry else {}
            if not isinstance(revisions, dict) or set(revisions) - CAPABILITIES or any(not isinstance(v, str) or not 1 <= len(v) <= 128 for v in revisions.values()):
                raise ValueError("Capability revision is invalid")
            if resource.startswith("files:") and "folder" in entry:
                root, identity = entry["folder"]
                folders[resource] = (root, identity)
            normalized[resource] = (rules, {capability: revisions.get(capability, baseline) for capability in rules})
        with self._lock:
            self._catalog = normalized
            self._folder_bindings = folders
            if hasattr(self, "_db"):
                with self._db:
                    self._identify_legacy_indexes()

    def _folder_available(self, resource):
        from .folder_identity import capture
        binding = self._folder_bindings.get(resource)
        return binding is None or bool(binding[1] and capture(binding[0]) == binding[1])

    def catalog(self) -> list[dict]:
        with self._lock:
            return [{"resource": resource, "capabilities": {k: sorted(v) for k, v in rules.items()}}
                    for resource, (rules, _) in sorted(self._catalog.items())]

    def _tuple(self, capability, resource, recipient) -> tuple[str, str, str]:
        if not isinstance(capability, str) or capability not in CAPABILITIES:
            raise AuthorityError("invalid_authority_request", "Choose a supported capability", 400)
        _text(resource, 128, "resource")
        _text(recipient, 2048, "recipient")
        entry = self._catalog.get(resource)
        if not entry or recipient not in entry[0].get(capability, ()):
            raise AuthorityError("unsupported_permission", "Choose an exact configured resource and recipient", 403)
        return capability, resource, recipient

    def _prune(self):
        now, mono = self._clock(), self._mono()
        for sid in [sid for sid, s in self._sessions.items() if s.principal.expires_at <= now or s.deadline <= mono]:
            self._drop_session(sid)
        for key in [key for key, lease in self._leases.items() if lease.deadline <= mono]:
            self._leases.pop(key, None)
        for key in [key for key, publication in self._publications.items() if publication.deadline <= mono]:
            self._publications.pop(key, None)
        for key in [key for key, sid in self._legacy.items() if sid not in self._sessions]:
            self._legacy.pop(key, None)

    def _drop_session(self, sid: str):
        old = self._sessions.pop(sid, None)
        if old:
            self._tokens.pop(old.token_hash, None)
        for key in [key for key, lease in self._leases.items() if lease.principal.session_id == sid]:
            self._leases.pop(key, None)
        self._publications = {key: publication for key, publication in self._publications.items()
                              if publication.session_id != sid}

    def _active(self, principal: Principal) -> _Session:
        self._open()
        self._prune()
        if not isinstance(principal, Principal):
            raise AuthorityError("authentication_required", "Pair this device with Appa", 401)
        current = self._sessions.get(principal.session_id)
        if current is None or current.principal != principal:
            raise AuthorityError("session_expired", "This device session expired or was revoked", 401)
        return current

    def pair(self, owner_token: str = "", expected_owner_token: str = "", device_name: str = "Appa device",
             scope: str = "owner", allow_local: bool = False) -> dict:
        if not isinstance(owner_token, str) or len(owner_token) > 4096 or not isinstance(expected_owner_token, str):
            raise AuthorityError("authentication_required", "The Appa owner token is required", 401)
        # Loopback reachability does not authenticate an OS user or process.
        accepted = bool(expected_owner_token) and _equal_secret(owner_token, expected_owner_token)
        if not accepted:
            raise AuthorityError("authentication_required", "The Appa owner token is required", 401)
        name = _text(device_name, 80, "device name")
        if scope not in ("owner", "search"):
            raise AuthorityError("invalid_authority_request", "Choose owner or search device scope", 400)
        with self._lock:
            self._open()
            self._prune()
            if len(self._sessions) >= self.max_sessions:
                raise AuthorityError("session_limit", "Revoke an unused device session before pairing another", 429)
            now = self._clock()
            principal = Principal("s_" + secrets.token_urlsafe(18), self.owner_id,
                                  "d_" + secrets.token_urlsafe(12), name, scope, now, now + self.session_ttl)
            token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            digest = _hash(token)
            self._sessions[principal.session_id] = _Session(principal, digest, csrf, self._mono() + self.session_ttl)
            self._tokens[digest] = principal.session_id
            self._event(principal, "pair", "allowed")
            return {"token": token, "csrf_token": csrf, "session": principal.public()}

    def authenticate(self, token: str) -> Principal:
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            raise AuthorityError("authentication_required", "Pair this device with Appa", 401)
        with self._lock:
            self._open()
            self._prune()
            session = self._sessions.get(self._tokens.get(_hash(token), ""))
            if session is None:
                raise AuthorityError("authentication_required", "Pair this device with Appa", 401)
            return session.principal

    def legacy_principal(self, owner_token: str = "", expected_owner_token: str = "", *, allow_local: bool = False) -> Principal:
        # Never synthesize an owner principal from an empty local credential.
        valid = bool(expected_owner_token) and _equal_secret(owner_token, expected_owner_token)
        if not valid:
            raise AuthorityError("authentication_required", "The Appa owner token is required", 401)
        key = _hash(expected_owner_token or "local compatibility")
        with self._lock:
            self._open()
            self._prune()
            sid = self._legacy.get(key, "")
            if sid in self._sessions:
                return self._sessions[sid].principal
            result = self.pair(owner_token, expected_owner_token, "Legacy API client", allow_local=allow_local)
            principal = self.authenticate(result["token"])
            self._legacy[key] = principal.session_id
            return principal

    def session_info(self, principal: Principal) -> dict:
        with self._lock:
            self._active(principal)
            return {"session": principal.public()}

    def require_csrf(self, principal: Principal, token: str | None) -> None:
        with self._lock:
            session = self._active(principal)
            if (not isinstance(token, str) or len(token) > 128
                    or not _equal_secret(token, session.csrf)):
                raise AuthorityError("csrf_required", "Refresh the Appa session or reconnect this device", 403)

    def require_owner(self, principal: Principal) -> None:
        with self._lock:
            self._active(principal)
            if principal.scope != "owner":
                raise AuthorityError("owner_required", "This operation needs an owner device session", 403)

    def list_sessions(self, principal: Principal) -> list[dict]:
        with self._lock:
            self.require_owner(principal)
            return [s.principal.public() for s in self._sessions.values() if s.principal.owner_id == principal.owner_id]

    def revoke_session(self, principal: Principal, session_id: str) -> dict:
        _text(session_id, 128, "session identifier")
        with self._lock:
            self._active(principal)
            if session_id != principal.session_id:
                self.require_owner(principal)
            victim = self._sessions.get(session_id)
            if not victim or victim.principal.owner_id != principal.owner_id:
                raise AuthorityError("session_not_found", "That device session is unavailable", 404)
            self._event(principal, "logout" if session_id == principal.session_id else "session_revoke", "allowed")
            self._drop_session(session_id)
        if self.on_revoke:
            self.on_revoke(principal.owner_id, session_id=session_id, grant_id=None)
        return {"revoked": True, "session_id": session_id}

    def _grant_status(self, row: dict) -> str:
        if row["revoked_at"] is not None:
            return "revoked"
        if row["expires_at"] is not None and row["expires_at"] <= self._clock():
            return "expired"
        entry = self._catalog.get(row["resource"])
        if (entry is None or entry[1].get(row["capability"]) != row["resource_revision"]
                or not self._folder_available(row["resource"])
                or row["recipient"] not in entry[0].get(row["capability"], ())):
            return "configuration_changed"
        return "active"

    def _public_grant(self, row) -> dict:
        """Explicit client DTO; never serialize internal credential-bound revisions.

        resource_revision is an internal authorization verifier, not grant
        metadata. In particular model_evidence revisions may bind a model key.
        Search-scoped paired devices may inspect owner grants, so removing
        keys only from logs or owner-only endpoints is insufficient.
        """
        status = self._grant_status(row)
        return {
            "grant_id": row["grant_id"],
            "capability": row["capability"],
            "resource": row["resource"],
            "recipient": row["recipient"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "revoked_at": row["revoked_at"],
            "revision": row["revision"],
            "status": status,
            "active": status == "active",
            "scope": "owner" if row["subject_device_id"] is None else "device",
        }

    def list_grants(self, principal: Principal) -> list[dict]:
        with self._lock:
            self._active(principal)
            rows = self._db.execute("SELECT * FROM grants WHERE owner_id=? ORDER BY created_at DESC,grant_id", (principal.owner_id,)).fetchall()
            return [self._public_grant(row) for row in rows
                    if principal.scope == "owner" or row["subject_device_id"] in (None, principal.device_id)]

    def create_grant(self, principal: Principal, data: dict | None = None, **fields) -> dict:
        if data is None:
            data = fields
        elif fields:
            raise AuthorityError("invalid_authority_request", "Use one grant description", 400)
        if not isinstance(data, dict) or set(data) - {"capability", "resource", "recipient", "scope", "expires_in"}:
            raise AuthorityError("invalid_authority_request", "Use a supported exact grant description", 400)
        with self._lock:
            self.require_owner(principal)
            cap, resource, recipient = self._tuple(data.get("capability"), data.get("resource"), data.get("recipient"))
            if not self._folder_available(resource):
                raise AuthorityError("folder_changed", "Reselect the private folder and authorize access again", 409)
            scope = data.get("scope", "device")
            if scope not in ("device", "owner"):
                raise AuthorityError("invalid_authority_request", "Choose this device or owner scope", 400)
            duration = data.get("expires_in")
            if duration is not None:
                _bounded(duration, 1, 31536000, "grant lifetime")
            subject = principal.device_id if scope == "device" else None
            rows = self._db.execute("SELECT * FROM grants WHERE owner_id=?", (principal.owner_id,)).fetchall()
            for row in rows:
                if (row["subject_device_id"], row["capability"], row["resource"], row["recipient"]) == (subject, cap, resource, recipient):
                    if self._grant_status(dict(row)) == "active":
                        return self._public_grant(row)
            active = sum(self._grant_status(dict(row)) == "active" for row in rows)
            if active >= self.max_grants:
                raise AuthorityError("grant_limit", "Revoke an unused grant before adding another", 429)
            inactive = [row["grant_id"] for row in rows if self._grant_status(dict(row)) != "active"]
            excess = max(0, len(rows) + 1 - self.max_grants * 2)
            now = self._clock()
            grant = {"grant_id": "g_" + secrets.token_urlsafe(18), "owner_id": principal.owner_id,
                     "subject_device_id": subject, "capability": cap, "resource": resource,
                     "recipient": recipient, "resource_revision": self._catalog[resource][1][cap],
                     "created_at": now, "expires_at": now + duration if duration is not None else None,
                     "revoked_at": None, "revision": 1,
                     "index_id": self._catalog[resource][1][cap]
                         if resource in self._folder_bindings and cap in ("search", "read") else None}
            with self._db:
                for old in inactive[:excess]:
                    self._db.execute("DELETE FROM grants WHERE grant_id=?", (old,))
                self._db.execute("""INSERT INTO grants (grant_id,owner_id,subject_device_id,capability,
                    resource,recipient,resource_revision,created_at,expires_at,revoked_at,revision,index_id)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""", tuple(grant.values()))
            self._event(principal, "grant_create", "allowed", cap, resource, recipient, grant["grant_id"])
            return self._public_grant(grant)

    def purge_changed_folder_indexes(self, cleanup):
        """A restart applies removed/remapped operator folders before accepting work."""
        with self._lock:
            rows = self._db.execute("""SELECT DISTINCT resource,resource_revision,index_id FROM grants
                WHERE index_id IS NOT NULL AND capability IN ('read','search')""").fetchall()
            for resource, revision, index in rows:
                entry = self._catalog.get(resource)
                if entry is None or entry[1].get("read") != revision or not self._folder_available(resource):
                    cleanup(index)

    def revoke_grant(self, principal: Principal, grant_id: str, *, cleanup=None) -> dict:
        _text(grant_id, 128, "grant identifier")
        with self._lock:
            self.require_owner(principal)
            row = self._db.execute("SELECT * FROM grants WHERE grant_id=? AND owner_id=?", (grant_id, principal.owner_id)).fetchone()
            if row is None:
                raise AuthorityError("grant_not_found", "That grant is unavailable", 404)
            if row["revoked_at"] is None:
                with self._db:
                    self._db.execute("UPDATE grants SET revoked_at=?,revision=revision+1 WHERE grant_id=?", (self._clock(), grant_id))
                self._event(principal, "grant_revoke", "allowed", row["capability"], row["resource"], row["recipient"], grant_id)
            self._publications = {key: publication for key, publication in self._publications.items()
                if not (publication.owner_id == principal.owner_id
                        and any(current == grant_id for current, _revision in publication.grant_revisions))}
        if self.on_revoke:
            self.on_revoke(principal.owner_id, session_id=None, grant_id=grant_id)
        result = {"revoked": True, "grant_id": grant_id}
        if cleanup and row["capability"] in ("search", "read") and row["resource"].startswith("files:"):
            result["local_index_removed"] = bool(row["index_id"] and cleanup(row["index_id"]))
            if not result["local_index_removed"]:
                result["note"] = "Access is revoked. APPA could not confirm removal of the original folder index."
        return result

    def require(self, principal: Principal, capability: str, resource: str, recipient: str, *, record: bool = True) -> dict:
        with self._lock:
            self._active(principal)
            cap, resource, recipient = self._tuple(capability, resource, recipient)
            rows = self._db.execute("SELECT * FROM grants WHERE owner_id=? AND capability=? AND resource=? AND recipient=?",
                                   (principal.owner_id, cap, resource, recipient)).fetchall()
            for row in rows:
                if row["subject_device_id"] in (None, principal.device_id) and self._grant_status(dict(row)) == "active":
                    if record:
                        self._event(principal, "authorize", "allowed", cap, resource, recipient, row["grant_id"])
                    return self._public_grant(row)
            if record:
                self._event(principal, "authorize", "denied", cap, resource, recipient)
            raise AuthorityError("grant_required", "This operation needs a matching owner grant", 403)

    authorize = require

    def can(self, principal: Principal, capability: str, resource: str, recipient: str) -> bool:
        try:
            self.require(principal, capability, resource, recipient, record=False)
            return True
        except AuthorityError:
            return False

    def begin_publication(self, principal: Principal, permissions: list[dict], *, ttl: int = 120,
                          inherited_grants=()) -> Publication:
        """Bind work to the exact grants that authorize it, without publishing it."""
        _bounded(ttl, 1, 3600, "publication lifetime")
        if not isinstance(permissions, list) or len(permissions) > 64:
            raise AuthorityError("invalid_authority_request", "Publish a bounded list of exact operations", 400)
        if not isinstance(inherited_grants, (tuple, list, frozenset)) or len(inherited_grants) > 64:
            raise AuthorityError("invalid_authority_request", "Inherit a bounded list of exact grants", 400)
        with self._lock:
            session = self._active(principal)
            if len(self._publications) >= self.max_leases:
                raise AuthorityError("publication_limit", "Appa has reached its pending result limit", 429)
            grants, requested = [], []
            for binding in inherited_grants:
                if (not isinstance(binding, (tuple, list)) or len(binding) != 2
                        or not isinstance(binding[0], str) or not _IDENTIFIER.fullmatch(binding[0])
                        or isinstance(binding[1], bool) or not isinstance(binding[1], int) or binding[1] < 1):
                    raise AuthorityError("invalid_authority_request", "Inherit exact grant revisions", 400)
                grant_id, revision = binding
                row = self._db.execute("SELECT * FROM grants WHERE grant_id=?", (grant_id,)).fetchone()
                if (row is None or row["owner_id"] != principal.owner_id
                        or row["subject_device_id"] not in (None, principal.device_id)
                        or row["revision"] != revision or self._grant_status(dict(row)) != "active"):
                    raise AuthorityError("publication_revoked", "The source snapshot is no longer authorized; search again", 403)
                pair = (grant_id, revision)
                if pair not in grants:
                    requested.append((row["capability"], row["resource"], row["recipient"]))
                    grants.append(pair)
            for item in permissions:
                if not isinstance(item, dict) or set(item) != {"capability", "resource", "recipient"}:
                    raise AuthorityError("invalid_authority_request", "Publish exact operation tuples", 400)
                permission = self._tuple(item["capability"], item["resource"], item["recipient"])
                grant = self.require(principal, *permission, record=False)
                pair = (grant["grant_id"], grant["revision"])
                if pair not in grants:
                    requested.append(permission)
                    grants.append(pair)
            if len(grants) > 64:
                raise AuthorityError("invalid_authority_request", "Publish at most 64 exact grants", 400)
            publication = Publication(secrets.token_urlsafe(24), principal, tuple(requested), tuple(grants),
                                      min(self._mono() + ttl, session.deadline))
            self._publications[publication.token] = publication
            return publication

    def validate_publication(self, publication: Publication) -> None:
        with self._lock:
            if not isinstance(publication, Publication):
                raise AuthorityError("publication_revoked", "This result is no longer authorized", 403)
            self._active(publication.principal)
            if self._publications.get(publication.token) != publication:
                raise AuthorityError("publication_revoked", "This result expired or was revoked; start new work", 403)
            for permission, (grant_id, revision) in zip(publication.permissions, publication.grant_revisions):
                row = self._db.execute("SELECT * FROM grants WHERE grant_id=?", (grant_id,)).fetchone()
                if (row is None or row["owner_id"] != publication.owner_id
                        or row["subject_device_id"] not in (None, publication.principal.device_id)
                        or row["revision"] != revision or self._grant_status(dict(row)) != "active"
                        or (row["capability"], row["resource"], row["recipient"]) != permission):
                    self._publications.pop(publication.token, None)
                    raise AuthorityError("publication_revoked", "This result is no longer authorized; start new work", 403)

    def commit_publication(self, publication: Publication, publish: Callable):
        """Atomically authorize and commit bounded in-memory output, never network I/O.

        Revocation invalidates any token that has not reached this boundary.
        Already committed immutable response bytes may finish transport later;
        revocation does not wait on a peer or permit a later snapshot commit.
        """
        with self._lock:
            self.validate_publication(publication)
            self._publications.pop(publication.token)
            return publish()

    def finish_publication(self, publication: Publication) -> None:
        with self._lock:
            if (isinstance(publication, Publication)
                    and self._publications.get(publication.token) == publication):
                self._publications.pop(publication.token)

    def _event(self, principal: Principal, operation: str, outcome: str,
               capability: str = "", resource: str = "", recipient: str = "", grant_id: str = ""):
        # Fingerprint endpoint identity without retaining URL paths in the ledger.
        recipient_label = recipient if recipient in ("", "local") else "sha256:" + _hash(recipient)[:20]
        with self._db:
            self._db.execute("INSERT INTO ledger(at,owner_id,session_id,device_id,operation,outcome,capability,resource,recipient,grant_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                             (self._clock(), principal.owner_id, principal.session_id, principal.device_id,
                              operation, outcome, capability, resource, recipient_label, grant_id))
            self._db.execute("DELETE FROM ledger WHERE event_id NOT IN (SELECT event_id FROM ledger ORDER BY event_id DESC LIMIT ?)", (self.max_events,))

    def record(self, principal: Principal, operation: str, outcome: str, *, capability: str = "",
               resource: str = "", recipient: str = "", grant_id: str = "") -> None:
        if operation not in _EVENTS or outcome not in ("allowed", "denied", "completed", "failed", "cancelled"):
            raise AuthorityError("invalid_authority_request", "Use a content-free operation result", 400)
        with self._lock:
            self._active(principal)
            if capability or resource or recipient:
                self._tuple(capability, resource, recipient)
            _text(grant_id, 128, "grant identifier", empty=True)
            self._event(principal, operation, outcome, capability, resource, recipient, grant_id)

    def ledger(self, principal: Principal, limit: int = 100) -> list[dict]:
        _bounded(limit, 1, self.max_events, "ledger result limit")
        with self._lock:
            self.require_owner(principal)
            return [dict(row) for row in self._db.execute("SELECT * FROM ledger WHERE owner_id=? ORDER BY event_id DESC LIMIT ?", (principal.owner_id, limit)).fetchall()]

    def worker_context(self, principal: Principal, permissions: list[dict], ttl: int = 120) -> dict:
        _bounded(ttl, 1, 3600, "worker lease lifetime")
        if not isinstance(permissions, list) or not 1 <= len(permissions) <= 64:
            raise AuthorityError("invalid_authority_request", "Delegate a bounded list of exact operations", 400)
        with self._lock:
            self._active(principal)
            requested, grants = [], {}
            for item in permissions:
                if not isinstance(item, dict) or set(item) != {"capability", "resource", "recipient"}:
                    raise AuthorityError("invalid_authority_request", "Delegate exact operation tuples", 400)
                permission = self._tuple(item["capability"], item["resource"], item["recipient"])
                requested.append(permission)
                try:
                    grant = self.require(principal, *permission, record=False)
                    grants[permission] = (grant["grant_id"], grant["revision"])
                except AuthorityError as exc:
                    if exc.code != "grant_required":
                        raise
                    # Delegation without an active grant conveys no authority,
                    # including if a new grant is created later.
                    grants[permission] = None
            if len(self._leases) >= self.max_leases:
                raise AuthorityError("worker_limit", "Appa has reached its active authority worker limit", 429)
            self._ensure_broker()
            token = secrets.token_urlsafe(32)
            deadline = min(self._mono() + ttl, self._sessions[principal.session_id].deadline)
            self._leases[_hash(token)] = _Lease(principal, frozenset(requested), deadline, token, grants)
            self._event(principal, "lease_create", "allowed")
            return {"url": f"http://127.0.0.1:{self._broker.server_port}/check", "token": token}

    def release_worker_context(self, context: dict) -> None:
        token = context.get("token") if isinstance(context, dict) else None
        if not isinstance(token, str):
            return
        with self._lock:
            lease = self._leases.pop(_hash(token), None)
            if lease and not self._closed:
                self._event(lease.principal, "lease_release", "allowed")

    def _lease_require(self, token: str, data: dict) -> dict:
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            raise AuthorityError("worker_authentication_required", "Worker authorization is unavailable", 401)
        if not isinstance(data, dict) or set(data) != {"capability", "resource", "recipient"}:
            raise AuthorityError("invalid_authority_request", "Use an exact worker operation", 400)
        with self._lock:
            self._open()
            self._prune()
            lease = self._leases.get(_hash(token))
            if lease is None:
                raise AuthorityError("worker_lease_expired", "Worker authorization expired or was revoked", 401)
            permission = self._tuple(data["capability"], data["resource"], data["recipient"])
            if permission not in lease.permissions:
                raise AuthorityError("operation_not_delegated", "This operation was not delegated to this job", 403)
            grant = self.require(lease.principal, *permission)
            if lease.grants.get(permission) != (grant["grant_id"], grant["revision"]):
                raise AuthorityError("grant_required", "This job's grant changed; start new work", 403)
            return {"allowed": True, "grant_id": grant["grant_id"], "revision": grant["revision"], "session_id": lease.principal.session_id}

    def _worker_secret(self, identity: str, nonce: str, signature: str, body: bytes) -> str:
        if (not re.fullmatch(r"[a-f0-9]{64}", identity) or not re.fullmatch(r"[a-f0-9]{32}", nonce)
                or not re.fullmatch(r"[a-f0-9]{64}", signature)):
            raise AuthorityError("worker_authentication_required", "Worker authorization is unavailable", 401)
        with self._lock:
            self._open()
            self._prune()
            lease = self._leases.get(identity)
            if lease is None:
                raise AuthorityError("worker_lease_expired", "Worker authorization expired or was revoked", 401)
            if not hmac.compare_digest(signature, _proof(lease.secret, "request", nonce, body)):
                raise AuthorityError("worker_authentication_required", "Worker authorization is unavailable", 401)
            return lease.secret

    def _ensure_broker(self):
        if self._broker is not None:
            return
        store = self

        class Broker(ExclusiveWindowsListener, ThreadingHTTPServer):
            daemon_threads = True
            block_on_close = False

            def __init__(self, *args, **kwargs):
                self.slots = threading.BoundedSemaphore(16)
                self.prefaces = {}
                super().__init__(*args, **kwargs)
                self.admission = ConnectionAdmission(self.inspect_request, self.authenticated_request,
                    byte_limit=12288, timeout=.75, per_peer=8)

            def process_request(self, request, client_address):
                self.admission.submit(request, client_address)

            def inspect_request(self, data, _address):
                head = http_head(data, maximum=8192, fields=32)
                if head is None:
                    return None
                try:
                    if (head.method != "POST" or head.target != "/check" or head.one("Origin")
                            or head.one("Transfer-Encoding") or head.one("Expect")
                            or head.one("Host") != f"127.0.0.1:{self.server_port}"
                            or head.one("Content-Type").split(";", 1)[0] != "application/json"):
                        raise AdmissionError(message="Invalid worker request")
                    raw_length = head.one("Content-Length")
                    if not raw_length.isascii() or not raw_length.isdecimal() or not 1 <= int(raw_length) <= 4096:
                        raise AdmissionError(message="Worker request exceeded its bounds")
                    authorization = head.one("Authorization")
                    if not authorization.startswith("Lease "):
                        raise AdmissionError(401, "worker_authentication_required", "Worker authorization is unavailable")
                    end = head.end + int(raw_length)
                    if len(data) < end:
                        return None
                    if len(data) != end:
                        raise AdmissionError(message="Worker requests cannot be pipelined")
                    store._worker_secret(authorization[6:], head.one("X-Appa-Worker-Nonce"),
                        head.one("X-Appa-Worker-MAC"), bytes(data[head.end:end]))
                    return True
                except AuthorityError as exc:
                    raise AdmissionError(exc.status, exc.code, exc.message) from None

            def authenticated_request(self, request, client_address, data, _context):
                if not self.slots.acquire(blocking=False):
                    self.shutdown_request(request)
                    return
                self.prefaces[request] = data
                try:
                    super().process_request(request, client_address)
                except BaseException:
                    self.prefaces.pop(request, None)
                    self.slots.release()
                    raise

            def process_request_thread(self, request, client_address):
                try:
                    super().process_request_thread(request, client_address)
                finally:
                    self.prefaces.pop(request, None)
                    self.slots.release()

            def server_close(self):
                self.admission.close()
                super().server_close()

            def handle_error(self, *_args):
                # Request metadata and delegated resource identities stay out
                # of process logs, including during shutdown races.
                pass

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def setup(self):
                super().setup()
                self.rfile.close()
                self.rfile = io.BufferedReader(PrefixReader(self.connection, self.server.prefaces.pop(self.request)))
                self.connection.settimeout(3)

            def do_POST(self):
                secret = nonce = ""
                try:
                    if (self.path != "/check" or self.headers.get("Origin") or self.headers.get("Transfer-Encoding")
                            or self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}"
                            or self.headers.get("Content-Type", "").split(";", 1)[0] != "application/json"
                            or len(self.headers.get_all("Content-Length", [])) != 1):
                        raise AuthorityError("invalid_authority_request", "Invalid worker request", 400)
                    raw_length = self.headers.get("Content-Length", "")
                    if not raw_length.isascii() or not raw_length.isdecimal() or not 1 <= int(raw_length) <= 4096:
                        raise AuthorityError("invalid_authority_request", "Worker request exceeded its bounds", 400)
                    auth = self.headers.get("Authorization", "")
                    if not auth.startswith("Lease "):
                        raise AuthorityError("worker_authentication_required", "Worker authorization is unavailable", 401)
                    raw = self.rfile.read(int(raw_length))
                    if len(raw) != int(raw_length):
                        raise AuthorityError("invalid_authority_request", "Incomplete worker request", 400)
                    nonce = self.headers.get("X-Appa-Worker-Nonce", "")
                    secret = store._worker_secret(auth[6:], nonce, self.headers.get("X-Appa-Worker-MAC", ""), raw)
                    result = store._lease_require(secret, json.loads(raw))
                    status = 200
                except AuthorityError as exc:
                    status, result = exc.status, {"code": exc.code, "error": exc.message}
                except (ValueError, UnicodeError, OSError):
                    status, result = 400, {"code": "invalid_authority_request", "error": "Invalid worker request"}
                except Exception:
                    status, result = 503, {"code": "authority_unavailable", "error": "Worker authorization is unavailable"}
                body = json.dumps(result, separators=(",", ":")).encode()
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(body)))
                    if secret:
                        self.send_header("X-Appa-Worker-MAC", _proof(secret, "response", nonce, body))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

        self._broker = Broker(("127.0.0.1", 0), Handler)
        self._broker_thread = threading.Thread(target=self._broker.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._broker_thread.start()

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._sessions.clear()
            self._tokens.clear()
            self._leases.clear()
            self._publications.clear()
            broker, thread = self._broker, self._broker_thread
        if broker:
            broker.shutdown()
            broker.server_close()
        if thread:
            thread.join(timeout=3)
        with self._lock:
            self._db.close()


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        raise AuthorityError("authority_unavailable", "Worker authority endpoint changed", 503)


class AuthorityClient:
    """Job-scoped client; context arrives only through the trusted worker stdin."""
    def __init__(self, context: dict):
        if not isinstance(context, dict) or set(context) != {"url", "token"}:
            raise AuthorityError("authority_unavailable", "Worker authority context is unavailable", 403)
        url, token = context["url"], context["token"]
        try:
            parsed = urlsplit(url)
            valid = (isinstance(url, str) and parsed.scheme == "http" and parsed.hostname == "127.0.0.1"
                     and parsed.port and parsed.path == "/check" and not parsed.query and not parsed.fragment
                     and not parsed.username and not parsed.password and not any(ord(c) <= 32 for c in url))
        except (ValueError, TypeError):
            valid = False
        if not valid or not isinstance(token, str) or not _TOKEN.fullmatch(token):
            raise AuthorityError("authority_unavailable", "Worker authority context is invalid", 403)
        self._url, self._token = url, token

    def require(self, capability: str, resource: str, recipient: str) -> dict:
        data = json.dumps({"capability": capability, "resource": resource, "recipient": recipient}).encode()
        if len(data) > 4096:
            raise AuthorityError("invalid_authority_request", "Worker operation exceeded its bounds", 400)
        nonce = secrets.token_hex(16)
        request = Request(self._url, data=data, method="POST", headers={
            "Content-Type": "application/json", "Authorization": "Lease " + _hash(self._token),
            "X-Appa-Worker-Nonce": nonce, "X-Appa-Worker-MAC": _proof(self._token, "request", nonce, data)})
        try:
            with build_opener(ProxyHandler({}), _NoRedirect()).open(request, timeout=3) as response:
                body = response.read(8193)
                proof = response.headers.get("X-Appa-Worker-MAC", "")
            if len(body) > 8192:
                raise ValueError("oversized broker result")
            if not _equal_secret(proof, _proof(self._token, "response", nonce, body)):
                raise AuthorityError("authority_unavailable", "Worker authority response could not be verified", 503)
            result = json.loads(body)
            if not isinstance(result, dict) or result.get("allowed") is not True:
                raise ValueError("invalid broker result")
            return result
        except HTTPError as exc:
            try:
                body = exc.read(8193)
                value = json.loads(body) if len(body) <= 8192 else {}
                code = value.get("code", "authority_unavailable")
                message = value.get("error", "Worker authorization failed")
            except (ValueError, TypeError, AttributeError):
                code, message = "authority_unavailable", "Worker authorization failed"
            raise AuthorityError(code, message, exc.code) from None
        except AuthorityError:
            raise
        except Exception:
            raise AuthorityError("authority_unavailable", "Worker authorization could not be verified", 503) from None

    authorize = require
