"""Run a public research query or open a source with Appa."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from threading import Lock

if __package__:
    from .appa import document, network, search
    from .appa.public import enable_network_guard, validate_url
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from appa import document, network, search
    from appa.public import enable_network_guard, validate_url


def checked_page(url, max_bytes=network.BANAPP_MAX_PAGE_BYTES):
    validate_url(url)
    row = network.fetch_public_http(url, max_bytes=max_bytes)
    if not row["ok"] or row.get("http_status") != 200:
        raise ValueError(row.get("reason") or row.get("status") or "Appa could not open the page")
    if row["mime_type"] not in ("text/html", "application/xhtml+xml", "text/plain", "application/json"):
        raise ValueError("Choose an HTML, plain text or JSON document")
    body = row["_body"]
    digest = hashlib.sha256(body).hexdigest()
    receipt = row["connection_receipt"]
    receipt_digest = "sha256:" + hashlib.sha256(
        json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")
    ).hexdigest()
    if (row["sha256"] != digest or receipt["payload_sha256"] != "sha256:" + digest
            or receipt["bytes_received"] != len(body)
            or row.get("connection_receipt_hash") != receipt_digest):
        raise ValueError("Appa's receipt and response bytes disagree")
    return row


def read(url):
    row = checked_page(url)
    page = document.build_appa_document(row["_body"], source_url=row["url"], mime_type=row["mime_type"],
                                        charset=row["charset"], content_sha256=row["sha256"],
                                        fetched_at=row["fetched_at"])
    return {"document": page, "url": row["url"], "retrieved": row["fetched_at"],
            "content_sha256": row["sha256"], "receipt": row["connection_receipt"],
            "receipt_sha256": row["connection_receipt_hash"], "digest_scope": "fetched_bytes",
            "extractor_version": page["extractor_version"],
            "extracted_text_sha256": page["extracted_text_sha256"],
            "extracted_text_digest_scope": page["extracted_text_digest_scope"],
            "document_sha256": page["document_sha256"]}


def search_web(query):
    if not query.strip() or len(query) > 500:
        raise ValueError("Enter a search query of 1 to 500 characters")
    opened = []
    lock = Lock()

    def fetch(url, *, max_bytes, **_options):
        row = checked_page(url, max_bytes=max_bytes)
        with lock:
            opened.append({"provider_url": row["url"], "content_sha256": row["sha256"],
                           "receipt_sha256": row["connection_receipt_hash"]})
        return row

    hits, providers = search._web_search_multi(query, fetch)
    public_hits = []
    for hit in hits:
        try:
            validate_url(hit["url"])
        except ValueError:
            continue
        public_hits.append(hit)
    return {"query": query, "candidates": public_hits, "provider_hit_counts": providers,
            "opened_search_pages": sorted(opened, key=lambda row: row["provider_url"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("read").add_argument("url")
    commands.add_parser("search").add_argument("query")
    args = parser.parse_args()
    enable_network_guard()
    try:
        result = read(args.url) if args.operation == "read" else search_web(args.query)
    except (ValueError, OSError, UnicodeError, LookupError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if args.operation == "read" or result["candidates"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
