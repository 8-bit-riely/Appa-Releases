from __future__ import annotations
import json
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from html import unescape
from typing import Any, Callable
from urllib.parse import parse_qs, quote, quote_plus, unquote, urlparse


Fetcher = Callable[..., dict[str, Any]]

_WS_RE = re.compile(r"\s+")

_TAG_RE = re.compile(r"<[^>]+>")

_SCRIPT_RE = re.compile(r"<(script|style)\b.*?</\1>", re.S | re.I)

def _ascii(text: Any) -> str:
    """Fold to wire-safe ASCII (the bridge font renders no em-dash/tofu)."""
    s = str(text or "")
    s = s.replace("–", "-").replace("—", "-").replace("’", "'")
    s = s.replace("“", '"').replace("”", '"').replace("…", "...")
    s = s.encode("ascii", "ignore").decode("ascii")
    return _WS_RE.sub(" ", s).strip()

def _compact(text: Any, limit: int) -> str:
    s = _ascii(text)
    if len(s) <= limit:
        return s
    return s[: max(0, limit - 3)].rstrip() + "..."

def _strip_tags(html_text: str) -> str:
    no_script = _SCRIPT_RE.sub(" ", html_text or "")
    return _WS_RE.sub(" ", unescape(_TAG_RE.sub(" ", no_script))).strip()

def _body_text(res: dict[str, Any]) -> str:
    body = res.get("_body")
    if isinstance(body, (bytes, bytearray)):
        return bytes(body).decode("utf-8", "replace")
    if isinstance(body, str):
        return body
    return str(res.get("preview") or "")

_DDG_A_RE = re.compile(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', re.S | re.I)

_DDG_SNIP_RE = re.compile(r'class="result__snippet"[^>]*>(.*?)</a>', re.S | re.I)

def _unwrap_ddg(href: str) -> str:
    if href.startswith("//"):
        href = "https:" + href
    parsed = urlparse(href)
    if "duckduckgo.com" in parsed.netloc and "uddg" in (parsed.query or ""):
        vals = parse_qs(parsed.query).get("uddg")
        if vals:
            return unquote(vals[0])
    return href

_BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"

_SEARXNG_INSTANCES = (
    "https://searx.be",
    "https://baresearch.org",
    "https://priv.au",
    "https://search.rhscz.eu",
    "https://searx.tiekoetter.com",
    "https://opnxng.com",
)

def _norm_url_key(u: str) -> str:
    """Dedup key across engines: host + path, no scheme/www/trailing-slash/fragment."""
    try:
        p = urlparse(u)
        host = p.netloc.lower()
        if host.startswith("www."):
            host = host[4:]
        return host + p.path.rstrip("/")
    except Exception:
        return (u or "").strip().lower()

def _search_ddg_html(query: str, fetch: Fetcher) -> list[dict[str, str]]:
    try:
        res = fetch("https://html.duckduckgo.com/html/?q=" + quote_plus(query), max_bytes=512 * 1024, include_body=True, operation="lookup")
    except Exception:
        return []
    body = _body_text(res)
    snippets = [_strip_tags(s) for s in _DDG_SNIP_RE.findall(body)]
    out: list[dict[str, str]] = []
    for i, (href, title_html) in enumerate(_DDG_A_RE.findall(body)):
        url = _unwrap_ddg(href)
        title = _strip_tags(title_html)
        if url.startswith(("http://", "https://")) and title:
            out.append({"title": _compact(title, 150), "url": url, "snippet": _compact(snippets[i] if i < len(snippets) else "", 240)})
        if len(out) >= 10:
            break
    return out

def _search_ddg_api(query: str, fetch: Fetcher) -> list[dict[str, str]]:
    """DuckDuckGo Instant Answer API — clean JSON abstract + related links, no bot wall
    (works with any UA). Answers many topical queries the SERP scrape misses."""
    try:
        res = fetch("https://api.duckduckgo.com/?format=json&no_html=1&t=jim-aios&q=" + quote_plus(query), max_bytes=256 * 1024, include_body=True, operation="lookup")
        data = json.loads(_body_text(res) or "{}")
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    out: list[dict[str, str]] = []
    abstract = _compact(data.get("AbstractText") or data.get("Abstract"), 400)
    aurl = str(data.get("AbstractURL") or "")
    if abstract and aurl.startswith("http"):
        out.append({"title": _compact(data.get("Heading") or query, 150), "url": aurl, "snippet": abstract})

    def _walk(topics: Any) -> None:
        for t in topics or []:
            if not isinstance(t, dict):
                continue
            if isinstance(t.get("Topics"), list):
                _walk(t["Topics"])
                continue
            u = str(t.get("FirstURL") or "")
            txt = _compact(t.get("Text"), 240)
            if u.startswith("http") and txt:
                out.append({"title": txt[:150], "url": u, "snippet": txt})

    _walk(data.get("RelatedTopics"))
    return out[:10]

def _search_searxng(query: str, fetch: Fetcher) -> list[dict[str, str]]:
    for base in _SEARXNG_INSTANCES:
        try:
            res = fetch(base + "/search?format=json&safesearch=0&q=" + quote_plus(query), max_bytes=512 * 1024, include_body=True, operation="lookup", user_agent=_BROWSER_UA)
            data = json.loads(_body_text(res) or "{}")
        except Exception:
            continue
        results = data.get("results") if isinstance(data, dict) else None
        if not results:
            continue
        out: list[dict[str, str]] = []
        for r in results[:12]:
            if not isinstance(r, dict):
                continue
            u = str(r.get("url") or "")
            title = _compact(r.get("title"), 150)
            if u.startswith(("http://", "https://")) and title:
                out.append({"title": title, "url": u, "snippet": _compact(r.get("content"), 240)})
        if out:
            return out  # first instance that answers wins
    return []

def _search_wikipedia(query: str, fetch: Fetcher) -> list[dict[str, str]]:
    """Wikipedia full-text search API — clean JSON, reliably reachable over Tor (the
    research pipeline already depends on it), so it anchors the metasearch when the
    bot-walled SERPs give nothing."""
    try:
        res = fetch("https://en.wikipedia.org/w/api.php?action=query&list=search&format=json&srlimit=8&srsearch=" + quote_plus(query), max_bytes=256 * 1024, include_body=True, operation="lookup")
        data = json.loads(_body_text(res) or "{}")
    except Exception:
        return []
    hits = ((data.get("query") or {}).get("search")) if isinstance(data, dict) else None
    out: list[dict[str, str]] = []
    for h in hits or []:
        if not isinstance(h, dict):
            continue
        title = _compact(h.get("title"), 150)
        if not title:
            continue
        url = "https://en.wikipedia.org/wiki/" + quote(title.replace(" ", "_"))
        out.append({"title": title, "url": url, "snippet": _compact(_strip_tags(str(h.get("snippet") or "")), 240)})
    return out

def _web_search_multi(query: str, fetch: Fetcher, limit: int = 8) -> "tuple[list[dict[str, Any]], dict[str, int]]":
    """JIM's own metasearch: query several engines over Appa concurrently, then
    aggregate + dedupe + rank. Resilient — if one engine walls Tor, the others carry it."""
    engines = [
        ("DuckDuckGo", _search_ddg_html),
        ("DuckDuckGo-IA", _search_ddg_api),
        ("SearxNG(Google/Bing/Yahoo)", _search_searxng),
        ("Wikipedia", _search_wikipedia),
    ]
    per: dict[str, list[dict[str, str]]] = {}
    with ThreadPoolExecutor(max_workers=len(engines)) as pool:
        futures = {pool.submit(fn, query, fetch): name for name, fn in engines}
        for fut in as_completed(futures):
            name = futures[fut]
            try:
                per[name] = fut.result() or []
            except Exception:
                per[name] = []
    merged: dict[str, dict[str, Any]] = {}
    for name, results in per.items():
        for rank, r in enumerate(results[:10]):
            key = _norm_url_key(r.get("url", ""))
            if not key:
                continue
            e = merged.get(key)
            if e is None:
                e = {"title": r.get("title", ""), "url": r["url"], "snippet": r.get("snippet", ""), "engines": set(), "score": 0.0}
                merged[key] = e
            e["engines"].add(name)
            e["score"] += 1.0 / (rank + 1)
            if len(r.get("snippet", "")) > len(e["snippet"]):
                e["snippet"] = r["snippet"]
            if not e["title"] and r.get("title"):
                e["title"] = r["title"]
    ranked = sorted(merged.values(), key=lambda e: (len(e["engines"]), e["score"]), reverse=True)
    for e in ranked:
        e["engines"] = sorted(e["engines"])
    contrib = {name: len(res) for name, res in per.items() if res}
    return ranked[:limit], contrib
