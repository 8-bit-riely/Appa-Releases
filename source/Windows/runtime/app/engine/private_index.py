"""Incremental private lexical index with protected records and keyed terms.

No source text, filenames, URLs or unkeyed dictionary terms are stored in SQLite.
Equality/frequency metadata is still visible. Every use needs the live connector
grant; current source files are re-opened through the bounded no-follow reader.
"""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import time
from urllib.parse import quote

from .folder_identity import capture, directory as open_directory, index_id


MAX_INDEX_DATABASE_BYTES = 32 * 1024 * 1024
MAX_INDEX_DIRECTORY_BYTES = 128 * 1024 * 1024
MIN_INDEX_FREE_BYTES = 64 * 1024 * 1024
MAX_INDEX_DIRECTORY_FILES = 256
MAX_INDEX_DOCUMENTS = 10000
MAX_INDEX_TERMS = 100000
MAX_DOCUMENT_TERMS = 512
MAX_INDEX_RECORD_BYTES = 16 * 1024
MAX_REFRESH_FILES = 10000
MAX_REFRESH_ENTRIES = 25000
MAX_RECLAIM_RECORDS = 256
INDEX_FILE_OVERHEAD = 64 * 1024


class IndexCapacityError(ValueError):
    code = "private_index_capacity"


def sqlite_capacity_error(error):
    # Extended result-code attributes arrived in Python 3.11. Keep the declared
    # Python 3.10 floor; these two SQLite base result codes/messages are stable.
    code = getattr(error, "sqlite_errorcode", None)
    if isinstance(code, int):
        return code & 255 in (13, 18)  # SQLITE_FULL, SQLITE_TOOBIG
    return str(error) in ("database or disk is full", "string or blob too big")


@contextmanager
def storage_lock(directory, timeout=2):
    """One OS-released writer reservation across every connector and worker."""
    path = Path(directory) / "quota.lock"
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) |
                         getattr(os, "O_BINARY", 0), 0o600)
    acquired = False
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise IndexCapacityError("Protected index storage is not a regular file")
        if os.fstat(descriptor).st_size == 0:
            os.write(descriptor, b"\0")
        until = time.monotonic() + timeout
        while True:
            try:
                if os.name == "posix":
                    import fcntl
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                elif os.name == "nt":
                    import msvcrt
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
                else:
                    raise IndexCapacityError("Protected index reservations are unavailable on this platform")
                acquired = True
                break
            except OSError as exc:
                if time.monotonic() >= until:
                    raise IndexCapacityError("Another protected index update is using the storage reservation") from exc
                time.sleep(0.01)
        yield
    finally:
        try:
            if acquired and os.name == "nt":
                import msvcrt
                os.lseek(descriptor, 0, os.SEEK_SET)
                msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
        finally:
            os.close(descriptor)


def storage_usage(directory):
    """Account all derivative files, including journals and allocation overhead."""
    total, sizes, charges = 0, {}, {}
    with os.scandir(directory) as entries:
        for count, entry in enumerate(entries, 1):
            if count > MAX_INDEX_DIRECTORY_FILES:
                raise IndexCapacityError("Protected index storage has reached its file-count limit")
            info = entry.stat(follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                raise IndexCapacityError("Protected index storage contains an unsupported file type")
            sizes[entry.name] = info.st_size
            charges[entry.name] = max(info.st_size, getattr(info, "st_blocks", 0) * 512) + INDEX_FILE_OVERHEAD
            total += charges[entry.name]
    return total, sizes, charges


def tokens(text):
    values = re.findall(r"\w+", text.casefold())
    for token in tuple(values):
        if any("\u3000" <= char <= "\u9fff" for char in token):
            values.extend(token[i:i + 2] for i in range(len(token) - 1))
    return Counter(v[:80] for v in values[:80000] if v)


def database_path(directory, connector, root, identity=None):
    binding = capture(root) if identity is None else identity
    return Path(directory) / (index_id(connector, root, binding) + ".sqlite3")


class PrivateIndex:
    def __init__(self, directory, connector, root, seal, *, expected_identity=None):
        self.root, self.connector, self.seal = Path(root), connector, seal
        with open_directory(self.root, expected_identity) as (_, identity):
            self.identity = identity
        self.path = database_path(directory, connector, root, self.identity)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db = None
        try:
            with storage_lock(self.path.parent):
                self._storage_allowance()
                descriptor = os.open(self.path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
                try:
                    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                        raise IndexCapacityError("Protected index storage is not a regular file")
                finally:
                    os.close(descriptor)
                self.db = sqlite3.connect(self.path, timeout=2)
                self.db.execute("PRAGMA foreign_keys=ON")
                self.db.execute("PRAGMA secure_delete=ON")
                self.db.execute("PRAGMA temp_store=MEMORY")
                self.db.execute("PRAGMA cache_spill=OFF")
                self.db.execute("PRAGMA cache_size=-2048")
                self.db.execute("PRAGMA mmap_size=0")
                self.db.execute("PRAGMA synchronous=EXTRA")
                self.db.execute("PRAGMA journal_size_limit=0")
                # DELETE retains crash rollback. MEMORY/OFF journals would hide
                # disk use at the cost of corruption after interrupted commits.
                if self.db.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
                    raise IndexCapacityError("Protected indexing requires bounded rollback-journal storage")
                options = {row[0] for row in self.db.execute("PRAGMA compile_options")}
                if (not options.intersection({"TEMP_STORE=1", "TEMP_STORE=2", "TEMP_STORE=3"}) or
                        self.db.execute("PRAGMA temp_store").fetchone()[0] != 2):
                    raise IndexCapacityError("This SQLite build cannot keep temporary query files in memory")
                if (self.db.execute("PRAGMA cache_spill").fetchone()[0] != 0 or
                        self.db.execute("PRAGMA synchronous").fetchone()[0] < 2):
                    raise IndexCapacityError("This SQLite build cannot enforce the protected index journal policy")
                # Optional defense in depth on Python >=3.11. The fixed SQL
                # never uses ATTACH, and every record is independently bounded
                # before insertion and during old-index validation on 3.10 too.
                if set_limit := getattr(self.db, "setlimit", None):
                    set_limit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
                    set_limit(sqlite3.SQLITE_LIMIT_LENGTH, 64 * 1024)
                self._set_page_budget()
                with self.db:
                    self.db.execute("BEGIN IMMEDIATE")
                    self.db.execute("CREATE TABLE IF NOT EXISTS documents(id BLOB PRIMARY KEY, record BLOB NOT NULL, stamp BLOB NOT NULL)")
                    self.db.execute("CREATE TABLE IF NOT EXISTS terms(term BLOB NOT NULL, document BLOB NOT NULL REFERENCES documents(id) ON DELETE CASCADE, frequency INTEGER NOT NULL, PRIMARY KEY(term,document))")
                    self.db.execute("CREATE INDEX IF NOT EXISTS terms_document ON terms(document)")
                    self.db.execute("CREATE TABLE IF NOT EXISTS maintenance(name TEXT PRIMARY KEY, value BLOB NOT NULL)")
                    self._validate_rows()
                    self._validate_storage()
        except BaseException as exc:
            if self.db is not None:
                self.db.close()
            if isinstance(exc, sqlite3.DatabaseError) and sqlite_capacity_error(exc):
                raise IndexCapacityError("Protected index initialization reached its storage quota; existing data was preserved") from exc
            raise

    def close(self):
        self.db.close()

    def _storage_allowance(self):
        total, sizes, charges = storage_usage(self.path.parent)
        size = sizes.get(self.path.name, 0)
        if size > MAX_INDEX_DATABASE_BYTES or total > MAX_INDEX_DIRECTORY_BYTES:
            raise IndexCapacityError("Existing protected index data exceeds its storage quota and has been preserved")
        if sizes.get(self.path.name + "-wal", 0) or sizes.get(self.path.name + "-shm", 0):
            raise IndexCapacityError("An earlier WAL index needs explicit recovery; its files have been preserved")
        additional_files = int(self.path.name not in sizes) + int(self.path.name + "-journal" not in sizes)
        if len(sizes) + additional_files > MAX_INDEX_DIRECTORY_FILES:
            raise IndexCapacityError("Protected index storage cannot reserve another database and rollback journal")
        # A rollback journal contains each old page at most once. Account for
        # eight bytes per smallest supported page, header/alignment, and file
        # allocation overhead. Cache spill is disabled; no WAL, ATTACH or VACUUM
        # can produce an additional database or repeated journal segments here.
        journal_budget = size + (size // 512 + 1) * 8 + 2 * INDEX_FILE_OVERHEAD
        if sizes.get(self.path.name + "-journal", 0) > journal_budget:
            raise IndexCapacityError("An earlier index journal exceeds its recovery budget and has been preserved")
        other = total - charges.get(self.path.name, 0) - charges.get(self.path.name + "-journal", 0)
        allocation_overhead = max(INDEX_FILE_OVERHEAD, charges.get(self.path.name, 0) - size)
        available = min(MAX_INDEX_DATABASE_BYTES,
                        MAX_INDEX_DIRECTORY_BYTES - other - allocation_overhead - journal_budget,
                        shutil.disk_usage(self.path.parent).free - MIN_INDEX_FREE_BYTES - journal_budget + size)
        if available < max(size, 64 * 1024):
            raise IndexCapacityError("Protected indexing has no room for a safe update within its shared disk quota")
        return available

    def _set_page_budget(self):
        page_size = self.db.execute("PRAGMA page_size").fetchone()[0]
        page_limit = self._storage_allowance() // page_size
        applied = self.db.execute("PRAGMA max_page_count=" + str(page_limit)).fetchone()[0]
        if applied > page_limit:
            raise IndexCapacityError("The existing index cannot grow safely within the current disk reservation")

    def _validate_rows(self):
        documents = self.db.execute("SELECT count(*) FROM documents").fetchone()[0]
        terms = self.db.execute("SELECT count(*) FROM terms").fetchone()[0]
        if documents > MAX_INDEX_DOCUMENTS or terms > MAX_INDEX_TERMS:
            raise IndexCapacityError("Existing protected index rows exceed their quota and have been preserved")
        if self.db.execute("SELECT 1 FROM documents WHERE length(record)>? LIMIT 1", (MAX_INDEX_RECORD_BYTES,)).fetchone():
            raise IndexCapacityError("An earlier index exceeds the protected-record budget and has been preserved")
        if self.db.execute("SELECT 1 FROM terms GROUP BY document HAVING count(*)>? LIMIT 1", (MAX_DOCUMENT_TERMS,)).fetchone():
            raise IndexCapacityError("An earlier index exceeds the per-document term budget and has been preserved")
        return documents, terms

    def _validate_storage(self):
        total, sizes, _charges = storage_usage(self.path.parent)
        pages = self.db.execute("PRAGMA page_count").fetchone()[0]
        page_size = self.db.execute("PRAGMA page_size").fetchone()[0]
        if pages * page_size > MAX_INDEX_DATABASE_BYTES or total > MAX_INDEX_DIRECTORY_BYTES:
            raise IndexCapacityError("Protected indexing reached its persistent storage quota")
        if sizes.get(self.path.name + "-wal", 0) or sizes.get(self.path.name + "-shm", 0):
            raise IndexCapacityError("Unexpected index journal mode; existing files have been preserved")

    @contextmanager
    def _transaction(self):
        # The cross-process lock covers capacity calculation through COMMIT,
        # including journal creation/deletion, for all roots in this profile.
        with storage_lock(self.path.parent):
            self._set_page_budget()
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                yield
                self._validate_storage()

    def _reclaim(self, deadline):
        from .private_sources import read_bounded
        removed = 0
        with self._transaction():
            value = self.db.execute("SELECT value FROM maintenance WHERE name='reclaim_cursor'").fetchone()
            cursor = value[0] if value and isinstance(value[0], bytes) and len(value[0]) == 32 else b""
            rows = self.db.execute("SELECT id,record FROM documents WHERE id>? ORDER BY id LIMIT ?", (cursor, MAX_RECLAIM_RECORDS)).fetchall()
            if not rows:
                rows = self.db.execute("SELECT id,record FROM documents ORDER BY id LIMIT ?", (MAX_RECLAIM_RECORDS,)).fetchall()
            for identity, sealed in rows:
                if time.monotonic() >= deadline:
                    break
                cursor = identity
                try:
                    record = json.loads(self.seal.decrypt(sealed))
                    resource = record["resource"]
                    if self.digest("resource", resource) != identity:
                        raise ValueError("Invalid derivative identity")
                    # Verify the live path without reading any document bytes.
                    read_bounded(self.root, resource, expected_identity=self.identity, max_bytes=0)
                except (ValueError, OSError, KeyError, TypeError, UnicodeError):
                    self.db.execute("DELETE FROM documents WHERE id=?", (identity,))
                    removed += 1
            self.db.execute("INSERT OR REPLACE INTO maintenance(name,value) VALUES('reclaim_cursor',?)", (cursor,))
        return removed

    def digest(self, kind, value):
        return hmac.new(self.seal.key, (kind + "\0" + value).encode(), hashlib.sha256).digest()

    def refresh(self, *, seconds=7, max_bytes=32 * 1024 * 1024):
        from .private_sources import _list_directory, _is_reparse, read_bounded, TEXT_EXTENSIONS, SKIP_DIRS
        with open_directory(self.root, self.identity):
            pass
        start = time.monotonic()
        deadline = start + max(0, min(seconds, 60))
        max_bytes = max(0, min(max_bytes, 32 * 1024 * 1024))
        pending, seen = [self.root], set()
        files = read_bytes = updated = skipped = entries = 0
        complete, capacity_limited, terms_limited, rolled_back = True, False, False, False
        reclaimed = extra_reclaimed = 0
        try:
            # Commit a bounded rotating stale pass independently. A subsequent
            # interrupted/failed traversal cannot undo already completed cleanup.
            reclaimed = self._reclaim(min(deadline, start + 1))
            with self._transaction():
                document_count, term_count = self._validate_rows()
                while pending:
                    folder = pending.pop()
                    if time.monotonic() >= deadline or entries >= MAX_REFRESH_ENTRIES or files >= MAX_REFRESH_FILES:
                        complete = False
                        break
                    try:
                        children = []
                        with _list_directory(self.root, self.identity, folder) as stream:
                            for child in stream:
                                if entries >= MAX_REFRESH_ENTRIES or time.monotonic() >= deadline:
                                    complete = False
                                    break
                                entries += 1
                                if child.name.startswith(".") or child.name in SKIP_DIRS or child.is_symlink():
                                    continue
                                try:
                                    info = child.stat(follow_symlinks=False)
                                    if not _is_reparse(info):
                                        children.append((child.name, folder / child.name, info))
                                except OSError:
                                    skipped += 1
                        children.sort(key=lambda child: child[0].casefold())
                    except OSError:
                        skipped += 1
                        complete = False
                        continue
                    directories = []
                    for _name, path, info in children:
                        if time.monotonic() >= deadline:
                            complete = False
                            break
                        if stat.S_ISDIR(info.st_mode):
                            directories.append(path)
                            continue
                        if not stat.S_ISREG(info.st_mode) or path.suffix.casefold() not in TEXT_EXTENSIONS:
                            continue
                        # Enforce the cap within one large directory as well as
                        # between directories, even for unchanged cached files.
                        if files >= MAX_REFRESH_FILES:
                            complete = False
                            break
                        resource = path.relative_to(self.root).as_posix()
                        identity = self.digest("resource", resource)
                        seen.add(identity)
                        files += 1
                        stamp = self.digest("stamp", str((info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_ino, info.st_dev)))
                        prior = self.db.execute("SELECT stamp FROM documents WHERE id=?", (identity,)).fetchone()
                        if prior and prior[0] == stamp:
                            continue
                        if read_bytes >= max_bytes:
                            complete = False
                            break
                        if prior is None and document_count >= MAX_INDEX_DOCUMENTS:
                            capacity_limited, complete = True, False
                            break
                        prior_terms = self.db.execute("SELECT count(*) FROM terms WHERE document=?", (identity,)).fetchone()[0]
                        try:
                            raw, limited, _size = read_bounded(self.root, resource, expected_identity=self.identity, max_bytes=min(256 * 1024, max_bytes - read_bytes))
                            read_bytes += len(raw)
                            text = raw.decode("utf-8", "replace")
                            counts = tokens(text)
                            counts.update({term: count * 6 for term, count in tokens(resource).items()})
                            selected = counts.most_common(MAX_DOCUMENT_TERMS)
                            terms_limited = terms_limited or len(counts) > MAX_DOCUMENT_TERMS
                            if term_count - prior_terms + len(selected) > MAX_INDEX_TERMS:
                                capacity_limited, complete = True, False
                                break
                            record = self.seal.encrypt(json.dumps({"resource": resource, "limited": limited,
                                "sha256": hashlib.sha256(raw).hexdigest()}, ensure_ascii=False).encode())
                            if len(record) > MAX_INDEX_RECORD_BYTES:
                                capacity_limited, complete = True, False
                                break
                            self.db.execute("DELETE FROM documents WHERE id=?", (identity,))
                            self.db.execute("INSERT INTO documents(id,record,stamp) VALUES(?,?,?)", (identity, record, stamp))
                            self.db.executemany("INSERT INTO terms(term,document,frequency) VALUES(?,?,?)",
                                [(self.digest("term", term), identity, min(count, 100)) for term, count in selected])
                            document_count += int(prior is None)
                            term_count += len(selected) - prior_terms
                            updated += 1
                        except (ValueError, OSError):
                            skipped += 1
                            self.db.execute("DELETE FROM documents WHERE id=?", (identity,))
                            document_count -= int(prior is not None)
                            term_count -= prior_terms
                    pending.extend(reversed(directories))
                    if not complete:
                        break
                if complete:
                    stale = [row[0] for row in self.db.execute("SELECT id FROM documents") if row[0] not in seen]
                    self.db.executemany("DELETE FROM documents WHERE id=?", [(value,) for value in stale])
                    extra_reclaimed = len(stale)
            reclaimed += extra_reclaimed
        except IndexCapacityError:
            capacity_limited, complete, rolled_back, updated = True, False, True, 0
        except sqlite3.DatabaseError as exc:
            if not sqlite_capacity_error(exc):
                raise
            capacity_limited, complete, rolled_back, updated = True, False, True, 0
        terms_limited = terms_limited or bool(self.db.execute(
            "SELECT 1 FROM terms GROUP BY document HAVING count(*)>=? LIMIT 1", (MAX_DOCUMENT_TERMS,)).fetchone())
        return {"files": files, "bytes": read_bytes, "updated": updated, "limited": not complete or terms_limited,
                "skipped": skipped, "reclaimed": reclaimed, "capacity_limited": capacity_limited,
                "terms_limited": terms_limited, "rolled_back": rolled_back,
                "method": "protected_incremental_lexical_index"}

    def search(self, query, limit):
        from .private_sources import read_bounded
        from .query import parse_query
        parsed = parse_query(query)
        terms = list(tokens(" ".join(parsed.terms + parsed.phrases)).keys())[:40]
        if not terms:
            raise ValueError("Enter words to search this private folder")
        keys = [self.digest("term", term) for term in terms]
        placeholders = ",".join("?" for _ in keys)
        candidates = self.db.execute("SELECT d.id,d.record,SUM(t.frequency) AS score FROM terms t JOIN documents d ON d.id=t.document WHERE t.term IN (" + placeholders + ") GROUP BY d.id ORDER BY score DESC,d.id LIMIT ?", (*keys, min(200, limit * 12))).fetchall()
        rows, stale = [], []
        for identity, sealed, score in candidates:
            try:
                record = json.loads(self.seal.decrypt(sealed))
                if not isinstance(record, dict) or not isinstance(record.get("resource"), str):
                    raise ValueError("Malformed protected derivative")
                resource = record["resource"]
                if self.digest("resource", resource) != identity:
                    raise ValueError("Invalid derivative identity")
                if parsed.filetypes and Path(resource).suffix.lstrip(".").casefold() not in parsed.filetypes:
                    continue
                if any(term not in Path(resource).name.casefold() for term in parsed.titles):
                    continue
                raw, limited, _size = read_bounded(self.root, resource, expected_identity=self.identity, max_bytes=256 * 1024)
                text = raw.decode("utf-8", "replace")
                folded = text.casefold()
                if any(term.casefold() in folded for term in parsed.excluded_terms):
                    continue
                if any(phrase.casefold() not in folded for phrase in parsed.phrases):
                    continue
                # An index may have changed or reached an update budget; never
                # present a removed term as though it remains in current content.
                if not any(term in folded or term in resource.casefold() for term in terms):
                    continue
                at = min((folded.find(term) for term in terms if term in folded), default=0)
                snippet = re.sub(r"\s+", " ", text[max(0, at - 80):at + 340]).strip()[:420]
                alias = self.connector[6:]
                rows.append({"id": "S" + str(len(rows) + 1), "url": "appa-file://" + alias + "/" + quote(resource, safe="/"),
                    "title": Path(resource).name, "snippet": snippet, "domain": alias, "display_url": alias + "/" + resource,
                    "engines": [self.connector], "evidence": "snippet", "connector_id": self.connector,
                    "resource_id": resource, "data_class": "private", "scan_limited": limited,
                    "ranking": {"method": "local_lexical", "score": score, "reasons": ["Matching local document terms; filename matches carry extra weight"]}})
                if len(rows) >= limit:
                    break
            except (ValueError, OSError, KeyError, TypeError, UnicodeError):
                stale.append((identity,))
        if stale:
            try:
                with self._transaction():
                    self.db.executemany("DELETE FROM documents WHERE id=?", stale)
            except (IndexCapacityError, sqlite3.DatabaseError):
                # Current source verification already excludes these candidates.
                # A later bounded reclaim pass can retry safely with capacity.
                pass
        return rows


def discover(connector, query, limit, config, *, key=None):
    from .private_sources import selected_root, _file_discovery
    from .local_seal import LocalSeal
    from .config import state_directory
    _alias, root, identity = selected_root(connector, config)
    directory = Path(config.state_dir or state_directory()) / "private-index"
    if key is not None:
        import base64
        seal = LocalSeal.from_key(base64.b64decode(key, validate=True))
    else:
        seal = LocalSeal(directory)
    index = PrivateIndex(directory, connector, root, seal, expected_identity=identity)
    try:
        scan = index.refresh(seconds=max(1, min(7, config.read_timeout - 2)))
        rows = index.search(query, limit)
        warnings = []
        if scan["capacity_limited"] or scan["terms_limited"]:
            live = _file_discovery(connector, query, limit, config)
            merged, seen = [], set()
            for row in live["results"] + rows:
                identity = row["resource_id"]
                if identity not in seen:
                    seen.add(identity)
                    merged.append(row)
            rows = merged[:limit]
            for number, row in enumerate(rows, 1):
                row["id"] = "S" + str(number)
            scan["live_fallback"] = live["scan"]
            warnings.extend(live["warnings"])
            warnings.append("Protected indexing reached a storage or keyword-selection limit. Results combine retained index matches with a bounded live folder scan and may cover only part of the folder. Choose a smaller named folder for fuller coverage; direct reading remains available and source files were not changed.")
        if scan["limited"]:
            warnings.append("Index coverage is partial. Matching documents are re-opened before display; some new, changed or unindexed words may not yet be covered.")
        if scan["reclaimed"]:
            warnings.append(str(scan["reclaimed"]) + " unavailable or invalid cached index records were reclaimed. Original source files were not changed.")
        return {"query": query, "results": rows, "answer": None, "warnings": warnings, "scan": scan,
                "providers": [{"name": connector[6:], "status": "ok" if rows else "empty", "count": len(rows)}],
                "search_scope": "private_files", "connector_id": connector}
    finally:
        index.close()


def purge(config, index_id):
    """Remove exactly one recorded index and confirm all SQLite files are absent."""
    from .config import state_directory
    if not isinstance(index_id, str) or not re.fullmatch(r"[a-f0-9]{64}", index_id):
        return False
    directory = Path(config.state_dir or state_directory()) / "private-index"
    try:
        directory.stat()
    except FileNotFoundError:
        return True
    paths = [directory / (index_id + ".sqlite3" + suffix) for suffix in ("", "-journal", "-wal", "-shm")]
    with storage_lock(directory):
        for path in paths:
            path.unlink(missing_ok=True)
        for path in paths:
            try:
                path.lstat()
            except FileNotFoundError:
                continue
            return False
        return True
