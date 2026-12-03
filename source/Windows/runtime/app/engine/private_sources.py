"""Named, owner-selected resources. This route never weakens the public guard.

The HTTP service checks current grants before invoking these worker functions.
No source can choose a filesystem root, endpoint, redirect or model recipient.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import time
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .appa.document import build_appa_document, finalize_document_identity
from .config import EndpointTransportError, model_base_url
from .folder_identity import directory, FolderUnavailable as PrivateSourceError, windows_file_descriptor
from .private_transport import LoopbackHTTPHandler

MAX_FILE_BYTES = 256 * 1024
MAX_SCAN_BYTES = 8 * 1024 * 1024
MAX_SCAN_FILES = 2000
MAX_ENUM_ENTRIES = 10000
TEXT_EXTENSIONS = frozenset({".txt", ".md", ".rst", ".csv", ".json", ".log", ".py", ".js", ".ts", ".tsx", ".jsx", ".html", ".htm", ".css", ".cpp", ".h", ".hpp", ".c", ".xml", ".yaml", ".yml", ".toml", ".ini"})
SKIP_DIRS = frozenset({"node_modules", "__pycache__", ".git", ".venv", "venv"})


def connector_catalog(config) -> list[dict]:
    rows = [{"id": "public", "label": "Web", "kind": "public", "resource": "public",
             "recipient": "public", "requires_grant": False}]
    for alias, _root in config.private_roots:
        rows.append({"id": "files:" + alias, "label": alias.replace("_", " ").replace("-", " ").title(),
                     "kind": "files", "resource": "files:" + alias, "recipient": "local", "requires_grant": True})
    if config.trusted_searx_url:
        rows.append({"id": "searxng:private", "label": "Private SearXNG", "kind": "service",
                     "resource": "searxng:private", "recipient": config.trusted_searx_url, "requires_grant": True})
    return rows


def selected_root(connector_id: str, config) -> tuple[str, Path, str]:
    if not isinstance(connector_id, str) or not connector_id.startswith("files:"):
        raise PrivateSourceError("Choose a configured private folder")
    alias = connector_id[6:]
    roots = dict(config.private_roots)
    if alias not in roots:
        raise PrivateSourceError("This private folder is no longer configured")
    root = Path(roots[alias])
    identity = next((value for name, path, value in config.private_root_identities
                     if name == alias and Path(path) == root), "")
    try:
        with directory(root, identity):
            return alias, root, identity
    except OSError as exc:
        raise PrivateSourceError("The configured private folder is unavailable") from exc


def resource_parts(resource_id: str) -> tuple[str, ...]:
    if (not isinstance(resource_id, str) or not resource_id or len(resource_id) > 2048
            or "\\" in resource_id or ":" in resource_id or any(ord(c) < 32 for c in resource_id)):
        raise PrivateSourceError("Choose a valid relative source identifier")
    parts = tuple(resource_id.split("/"))
    if any(not part or part in (".", "..") or part.startswith(".") for part in parts):
        raise PrivateSourceError("The source is outside the selected readable resources")
    if PurePosixPath(resource_id).is_absolute() or Path(parts[-1]).suffix.casefold() not in TEXT_EXTENSIONS:
        raise PrivateSourceError("This connector reads supported text documents only")
    return parts


def _is_reparse(info) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _verify_root_path(root: Path) -> None:
    """Reject replaced ancestors as well as a linked final root component."""
    if not root.is_absolute() or ".." in root.parts:
        raise PrivateSourceError("The configured private folder is unavailable")
    current = Path(root.anchor)
    try:
        for part in (None, *root.parts[1:]):
            if part is not None:
                current = current / part
            info = current.lstat()
            if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or _is_reparse(info):
                raise PrivateSourceError("The configured private folder is unavailable")
    except OSError as exc:
        raise PrivateSourceError("The configured private folder is unavailable") from exc


@contextmanager
def _list_directory(root, identity, folder):
    with directory(root, identity, folder.relative_to(root).parts) as (parent, _):
        with os.scandir(parent) as children:
            yield children


def _windows_handle_path(fd: int) -> str:
    import ctypes
    import msvcrt
    from ctypes import wintypes
    function = ctypes.windll.kernel32.GetFinalPathNameByHandleW
    function.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    function.restype = wintypes.DWORD
    buffer = ctypes.create_unicode_buffer(32768)
    length = function(msvcrt.get_osfhandle(fd), buffer, len(buffer), 0)
    if not length or length >= len(buffer):
        raise PrivateSourceError("The selected file could not be verified")
    path = buffer.value
    if path.startswith("\\\\?\\UNC\\"):
        path = "\\\\" + path[8:]
    elif path.startswith("\\\\?\\"):
        path = path[4:]
    return path


def _verify_windows_file_handle(fd: int, root: Path) -> None:
    # Config already resolved the owner-selected root. Resolving it again after
    # opening would trust a replacement junction and move the allowed boundary.
    actual = Path(_windows_handle_path(fd))
    if not actual.is_relative_to(root):
        raise PrivateSourceError("The source changed outside its selected folder")
    _verify_root_path(root)


def read_bounded(root: Path, resource_id: str, *, max_bytes: int = MAX_FILE_BYTES,
                 expected_identity=None) -> tuple[bytes, bool, int]:
    """Read through the verified directory object; the opened file pins the data."""
    parts = resource_parts(resource_id)
    descriptor = None
    try:
        with directory(root, expected_identity, parts[:-1]) as (parent, _identity):
            if os.name == "posix":
                descriptor = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            else:
                descriptor = windows_file_descriptor(parent / parts[-1])
                _verify_windows_file_handle(descriptor, root)
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise PrivateSourceError("Choose a regular text document")
        with os.fdopen(descriptor, "rb") as handle:
            descriptor = None
            data = handle.read(max_bytes)
            after = os.fstat(handle.fileno())
        if (info.st_mtime_ns, info.st_size) != (after.st_mtime_ns, after.st_size):
            raise PrivateSourceError("This source changed while reading; try again")
        limited = info.st_size > max_bytes
        if b"\0" in data[:8192]:
            raise PrivateSourceError("This source contains binary data")
        return data, limited, info.st_size
    except PrivateSourceError:
        raise
    except (OSError, RuntimeError) as exc:
        raise PrivateSourceError("This source is unavailable within its selected folder") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)


def read_private(connector_id: str, resource_id: str, config) -> dict:
    alias, root, identity = selected_root(connector_id, config)
    data, limited, file_size = read_bounded(root, resource_id, expected_identity=identity)
    url = "appa-file://" + alias + "/" + quote(resource_id, safe="/")
    digest = hashlib.sha256(data).hexdigest()
    fetched = datetime.now(timezone.utc).isoformat()
    suffix = Path(resource_id).suffix.casefold()
    mime = "text/html" if suffix in {".htm", ".html"} else "text/plain"
    digest_scope = "read_prefix" if limited else "whole_file"
    document = build_appa_document(data, source_url=url, mime_type=mime, charset="utf-8",
                                   content_sha256=digest, digest_scope=digest_scope, fetched_at=fetched)
    document["title"] = document.get("title") or Path(resource_id).name
    document["truncated"] = bool(document.get("truncated") or limited)
    finalize_document_identity(document)
    result = {"document": document, "url": url, "display_url": alias + "/" + resource_id,
              "retrieved": fetched, "content_sha256": digest, "connector_id": connector_id,
              "resource_id": resource_id, "data_class": "private", "file_size": file_size,
              "bytes_read": len(data), "evidence_scope": "selected local text document",
              "digest_scope": digest_scope,
              "extractor_version": document["extractor_version"],
              "extracted_text_sha256": document["extracted_text_sha256"],
              "extracted_text_digest_scope": document["extracted_text_digest_scope"],
              "document_sha256": document["document_sha256"]}
    if document["truncated"]:
        result["extraction_warning"] = "This source reached a read or text-extraction limit; the digest describes only the bytes read."
    return result


def _file_discovery(connector_id: str, query: str, limit: int, config) -> dict:
    from .query import parse_query
    alias, root, identity = selected_root(connector_id, config)
    parsed = parse_query(query)
    terms = list(dict.fromkeys(re.findall(r"\w+", " ".join(parsed.terms + parsed.phrases).casefold())))[:40]
    if not terms:
        raise PrivateSourceError("Enter words to search the selected folder")
    start = time.monotonic()
    deadline = start + min(config.read_timeout, 12)
    candidates = []
    scanned = scanned_bytes = entries = skipped = 0
    bounded = False
    # Explicit sorted traversal keeps the budget and ranking deterministic.
    pending = [root]
    while pending:
        folder = pending.pop()
        if time.monotonic() >= deadline or entries >= MAX_ENUM_ENTRIES:
            bounded = True
            break
        try:
            children = []
            with _list_directory(root, identity, folder) as listing:
                for child in listing:
                    entries += 1
                    if entries > MAX_ENUM_ENTRIES or time.monotonic() >= deadline:
                        bounded = True
                        break
                    if child.name.startswith(".") or child.name in SKIP_DIRS or child.is_symlink():
                        continue
                    try:
                        info = child.stat(follow_symlinks=False)
                        if not _is_reparse(info):
                            children.append((child.name, folder / child.name, info.st_mode))
                    except OSError:
                        skipped += 1
            children.sort(key=lambda row: row[0].casefold())
        except OSError:
            skipped += 1
            continue
        dirs = []
        for _name, path, mode in children:
            if stat.S_ISDIR(mode):
                dirs.append(path)
                continue
            if not stat.S_ISREG(mode) or path.suffix.casefold() not in TEXT_EXTENSIONS:
                continue
            if scanned >= MAX_SCAN_FILES or scanned_bytes >= MAX_SCAN_BYTES or time.monotonic() >= deadline:
                bounded = True
                break
            resource = path.relative_to(root).as_posix()
            if parsed.filetypes and path.suffix.lstrip(".").casefold() not in parsed.filetypes:
                continue
            if any(term not in path.name.casefold() for term in parsed.titles):
                continue
            try:
                body, limited, _size = read_bounded(root, resource, expected_identity=identity, max_bytes=min(MAX_FILE_BYTES, MAX_SCAN_BYTES - scanned_bytes))
                scanned += 1
                scanned_bytes += len(body)
                text = body.decode("utf-8", "replace")
                folded = text.casefold()
                title = path.name
                if any(term.casefold() in folded for term in parsed.excluded_terms):
                    continue
                if any(phrase.casefold() not in folded for phrase in parsed.phrases):
                    continue
                overlaps = [term for term in terms if term in folded or term in resource.casefold()]
                if not overlaps:
                    continue
                score = sum(min(folded.count(t), 12) + 6 * (t in title.casefold()) for t in terms)
                at = min((folded.find(term) for term in overlaps if term in folded), default=0)
                # casefold can change character lengths; this is context, not a claimed exact span.
                snippet = re.sub(r"\s+", " ", text[max(0, at - 100):at + 350]).strip()[:420]
                candidates.append((score, resource, {"url": "appa-file://" + alias + "/" + quote(resource, safe="/"),
                    "title": title, "snippet": snippet, "domain": alias,
                    "display_url": alias + "/" + resource, "engines": [connector_id], "evidence": "snippet",
                    "connector_id": connector_id, "resource_id": resource, "data_class": "private",
                    "scan_limited": limited}))
                if len(candidates) > limit * 3:
                    candidates = sorted(candidates, key=lambda item: (-item[0], item[1]))[:limit]
            except (PrivateSourceError, OSError):
                skipped += 1
        pending.extend(reversed(dirs))
        if bounded:
            break
    selected = [row for _score, _path, row in sorted(candidates, key=lambda item: (-item[0], item[1]))[:limit]]
    for i, row in enumerate(selected, 1):
        row["id"] = f"S{i}"
    warnings = []
    if bounded:
        warnings.append("The folder scan reached its time, file or byte budget; these results cover the scanned portion.")
    if skipped:
        warnings.append(f"{skipped} unavailable or unsupported files were skipped.")
    return {"query": query, "results": selected, "answer": None, "warnings": warnings,
            "providers": [{"name": alias, "status": "ok" if selected else "empty", "count": len(selected)}],
            "search_scope": "private_files", "connector_id": connector_id,
            "scan": {"files": scanned, "bytes": scanned_bytes, "limited": bounded},
            "elapsed_ms": round((time.monotonic() - start) * 1000)}


class NoPrivateRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise PrivateSourceError("The private search endpoint redirected; update its configured address")


def _service_discovery(query: str, limit: int, config) -> dict:
    from .providers import merge_results
    from .service_tls import ServiceTLSError, https_handler
    base = config.trusted_searx_url
    if not base:
        raise PrivateSourceError("No private search service is configured")
    try:
        base = model_base_url(base)
    except EndpointTransportError as exc:
        raise PrivateSourceError("The saved private search connection is paused. " + str(exc)) from exc
    except ValueError as exc:
        raise PrivateSourceError("The saved private search connection is paused. Choose a valid loopback HTTP or HTTPS service address without credentials, query or fragment.") from exc
    try:
        transport = https_handler(config, "private_search")
    except ServiceTLSError as exc:
        raise PrivateSourceError("The saved private search connection is paused. " + str(exc)) from exc
    endpoint = base if urlsplit(base).path.endswith("/search") else base + "/search"
    request = Request(endpoint + "?" + urlencode({"q": query, "format": "json", "categories": "general"}),
                      headers={"Accept": "application/json", "User-Agent": "Appa/0.2"})
    try:
        with build_opener(ProxyHandler({}), LoopbackHTTPHandler(), transport, NoPrivateRedirect()).open(request, timeout=config.read_timeout) as response:
            data = response.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise PrivateSourceError("Private search exceeded its response byte budget")
        decoded = json.loads(data.decode("utf-8"))
        if not isinstance(decoded, dict) or not isinstance(decoded.get("results"), list):
            raise PrivateSourceError("Enable JSON search on the configured SearXNG service")
    except PrivateSourceError:
        raise
    except Exception as exc:
        raise PrivateSourceError("The configured private search service could not complete this request") from exc
    rows = [{"url": row.get("url"), "title": row.get("title"), "snippet": row.get("content")}
            for row in decoded["results"][:60] if isinstance(row, dict)]
    results = merge_results([("searxng:private", rows)], limit)
    for row in results:
        row.update(connector_id="searxng:private", resource_id=row["url"], data_class="public")
    return {"query": query, "results": results, "answer": None, "warnings": [],
            "providers": [{"name": "searxng:private", "status": "ok" if results else "empty", "count": len(results)}],
            "search_scope": "general_web", "connector_id": "searxng:private"}


def discover_private(connector_id: str, query: str, limit: int, config, *, index_key=None) -> dict:
    from .pipeline import validate_query
    query = validate_query(query)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        raise PrivateSourceError("Choose 1 to 50 results")
    if connector_id == "searxng:private":
        return _service_discovery(query, limit, config)
    try:
        from .private_index import discover
        if index_key == "":
            raise ImportError("No scoped protected-index key was delegated")
        return discover(connector_id, query, limit, config, key=index_key)
    except Exception as exc:
        # A protected index is a derivative, never a reason to make the original
        # folder unavailable or persist unprotected contents.
        # Headless/older environments retain the bounded, non-persistent reader.
        result = _file_discovery(connector_id, query, limit, config)
        if getattr(exc, "code", None) == "private_index_capacity":
            result["warnings"].append("Protected indexing reached its capacity or storage-reservation limit; existing index data was preserved. This search used a bounded live folder scan. Choose a smaller named folder for fuller coverage; direct reading remains available and source files were not changed.")
            result["scan"]["index_capacity_limited"] = True
        else:
            result["warnings"].append("Protected indexing is unavailable here; this search used a bounded live folder scan.")
        return result
