"""New Unicode-preserving adapters. Called inside the guarded subprocess."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from html import unescape
from html.parser import HTMLParser
import json
import re
from urllib.parse import parse_qs, quote, unquote_plus, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .appa.public import validate_url
from .config import DISCOVERY_RESULTS
from .query import parse_query, refine_results
from .appa.network import BanappPolicyError, resolve_public_host

CAP = 1024 * 1024
TRACKING = {"fbclid", "gclid", "dclid", "msclkid", "mc_cid", "mc_eid"}

# Describes reviewed provider terms, not an assertion about the owner's plan.
# Never infer purchased rights from the mere presence of an API key.
PROVIDER_POLICIES = {
    "brave": {"reviewed_on": "2026-11-29", "result_storage": "custom_rights_required",
              "ai_evaluation": "custom_rights_required", "attribution": "optional",
              "terms_url": "https://api-dashboard.search.brave.com/terms-of-service"},
    "mojeek": {"reviewed_on": "2026-11-29", "result_storage": "plan_dependent",
               "without_storage_rights_cache_seconds": 3600, "ai_evaluation": "permitted_under_terms",
               "search_index": "not_granted", "attribution": "optional",
               "terms_url": "https://www.mojeek.com/about/legal/api-terms.html"},
    "wikipedia": {"result_storage": "source_license_applies", "attribution": "source_license_applies",
                  "terms_url": "https://foundation.wikimedia.org/wiki/Policy:Terms_of_Use"},
    "duckduckgo": {"result_storage": "provider_terms_apply", "attribution": "provider_terms_apply",
                   "terms_url": "https://duckduckgo.com/terms"},
    "searxng": {"result_storage": "instance_and_upstream_terms_apply",
                "attribution": "instance_and_upstream_terms_apply",
                "terms_url": "https://docs.searxng.org/user/about.html"},
}


class ProviderError(ValueError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ProviderError("The configured search endpoint redirected; update its server configuration")


def fetch_bytes(url: str, headers: dict | None = None) -> bytes:
    validate_url(url)
    p = urlsplit(url)
    try:
        resolve_public_host(p.hostname, 443)
    except BanappPolicyError as exc:
        reason = "Search provider DNS lookup failed" if "DNS lookup failed" in str(exc) else "Search provider did not resolve entirely to public internet addresses"
        raise ProviderError(reason) from exc
    req = Request(url, headers={"User-Agent": "AppaMobile/0.1 (public search reader)",
                                "Accept": "application/json,text/html;q=0.9", **(headers or {})})
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(req, timeout=6) as response:
            body = response.read(CAP + 1)
            if len(body) > CAP:
                raise ProviderError("Search response exceeded its byte budget")
            return body
    except ProviderError:
        raise
    except Exception as exc:
        # Do not return exception URLs, headers, API keys or raw server bodies.
        status = getattr(exc, "code", None)
        raise ProviderError(f"Search provider returned HTTP {status}" if status else "Search provider could not be reached within its budget") from exc


def fetch_json(url: str, headers: dict | None = None) -> dict:
    try:
        result = json.loads(fetch_bytes(url, headers).decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ProviderError("Search provider returned an unreadable response") from exc
    if not isinstance(result, dict):
        raise ProviderError("Search provider returned an unsupported response")
    return result


def clean(text, limit=500) -> str:
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]*>", " ", str(text or "")))).strip()[:limit]


def canonical_url(url: str) -> str:
    """Drop only named tracking parameters; preserve content-bearing values/order."""
    if not isinstance(url, str) or len(url) > 4096:
        raise ValueError("Choose a public HTTPS document URL of at most 4096 characters")
    validate_url(url)
    p = urlsplit(url)
    parts = []
    for pair in p.query.split("&") if p.query else []:
        key = unquote_plus(pair.split("=", 1)[0]).lower()
        if not key.startswith("utm_") and key not in TRACKING:
            parts.append(pair)
    host = p.hostname.lower().rstrip(".")
    if ":" in host:
        host = "[" + host + "]"
    return urlunsplit(("https", host, p.path or "/", "&".join(parts), ""))


class DDGParser(HTMLParser):
    VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows, self.current, self.capture, self.stack = [], None, None, []

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        classes = (attr.get("class") or "").split()
        if tag == "a" and "result__a" in classes:
            href = attr.get("href") or ""
            if href.startswith("//"):
                href = "https:" + href
            elif href.startswith("/l/"):
                href = urljoin("https://duckduckgo.com", href)
            try:
                parsed = urlsplit(href)
                host = (parsed.hostname or "").lower().rstrip(".")
                if host == "duckduckgo.com" or host.endswith(".duckduckgo.com"):
                    # parse_qs decodes once; another unquote changes encoded URLs.
                    href = parse_qs(parsed.query).get("uddg", [href])[0]
            except ValueError:
                self.current, self.capture, self.stack = None, None, []
                return
            self.current = {"url": href, "title": "", "snippet": ""}
            self.rows.append(self.current)
            self.capture, self.stack = "title", [tag]
        elif "result__snippet" in classes and self.current is not None:
            self.capture, self.stack = "snippet", [tag]
        elif self.capture and tag == "br":
            self.handle_data(" ")
        elif self.capture and tag not in self.VOID_TAGS:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if self.capture and tag not in self.VOID_TAGS and tag in self.stack:
            index = len(self.stack) - 1 - self.stack[::-1].index(tag)
            del self.stack[index:]
            if not self.stack:
                self.capture = None

    def handle_data(self, data):
        if self.capture and self.current is not None:
            self.current[self.capture] += data


def duckduckgo(query: str, config: dict) -> list[dict]:
    data = fetch_bytes("https://html.duckduckgo.com/html/?" + urlencode({"q": query})).decode("utf-8", "replace")
    parser = DDGParser()
    parser.feed(data)
    if not parser.rows and any(x in data.lower() for x in ("anomaly", "captcha", "bot challenge")):
        raise ProviderError("DuckDuckGo requested a browser challenge; choose a configured search provider")
    return parser.rows


def wikipedia(query: str, config: dict) -> list[dict]:
    data = fetch_json("https://en.wikipedia.org/w/api.php?" + urlencode({"action":"query", "list":"search", "srsearch":query, "srlimit":min(50, config.get("result_limit", 12)), "format":"json", "utf8":1}))
    rows = data.get("query", {}).get("search", [])
    if not isinstance(rows, list):
        raise ProviderError("Wikipedia returned an unsupported response")
    return [{"url":"https://en.wikipedia.org/wiki/" + quote(str(r.get("title", "")).replace(" ", "_"), safe=""),
             "title":r.get("title", ""), "snippet":r.get("snippet", "")} for r in rows if isinstance(r, dict)]


def brave(query: str, config: dict) -> list[dict]:
    data = fetch_json("https://api.search.brave.com/res/v1/web/search?" + urlencode({"q": query, "count": min(20, config.get("result_limit", 12))}),
                      {"X-Subscription-Token":config["brave_key"]})
    return [{"url":r.get("url", ""), "title":r.get("title", ""), "snippet":r.get("description", "")} for r in data.get("web", {}).get("results", []) if isinstance(r, dict)]


def mojeek(query: str, config: dict) -> list[dict]:
    key = config.get("mojeek_key", "")
    if not key:
        raise ProviderError("Add your Mojeek API key in Settings to use this provider")
    # The documented API accepts its key as a query parameter. fetch_bytes never
    # includes request URLs, exception text or response bodies in its errors.
    data = fetch_json("https://api.mojeek.com/search?" + urlencode({
        "q":query, "api_key":key, "fmt":"json", "t":min(30, config.get("result_limit", 10))}))
    response = data.get("response")
    if not isinstance(response, dict) or response.get("status") != "OK":
        raise ProviderError("Mojeek could not complete this search; check your key and account limits")
    rows = response.get("results")
    if not isinstance(rows, list):
        raise ProviderError("Mojeek returned an unsupported results format")
    return [{"url":r.get("url", ""), "title":r.get("title", ""), "snippet":r.get("desc", "")}
            for r in rows[:30] if isinstance(r, dict)]


def searxng(query: str, config: dict) -> list[dict]:
    base = config["searx_url"]
    endpoint = base if urlsplit(base).path.endswith("/search") else base + "/search"
    data = fetch_json(endpoint + "?" + urlencode({"q":query, "format":"json", "categories": {"web":"general", "news":"news", "images":"images", "video":"videos", "research":"science", "docs":"files", "code":"it"}.get(config.get("vertical"), "general")}))
    if not isinstance(data.get("results"), list):
        raise ProviderError("SearXNG JSON search is unavailable; enable JSON on the configured instance")
    return [{"url":r.get("url", ""), "title":r.get("title", ""), "snippet":r.get("content", "")} for r in data["results"] if isinstance(r, dict)]


def merge_results(groups: list[tuple[str, list[dict]]], limit: int) -> list[dict]:
    merged = {}
    for name, rows in groups:
        for rank, row in enumerate(rows[:30], 1):
            if not isinstance(row, dict) or row.get("is_ad") is True or row.get("sponsored") is True:
                continue
            try:
                url = canonical_url(str(row.get("url", "")))
            except (ValueError, TypeError):
                continue
            title = clean(row.get("title"), 240)
            if not title:
                continue
            entry = merged.setdefault(url, {"url":url, "title":title, "snippet":clean(row.get("snippet")),
                                            "domain":urlsplit(url).hostname, "engines":[], "provider_ranks":{}, "score":0.0,
                                            "evidence":"snippet"})
            if name not in entry["engines"]:
                entry["engines"].append(name)
                entry["provider_ranks"][name] = rank
                entry["score"] += 1.0 / (60 + rank)
            if len(clean(row.get("snippet"))) > len(entry["snippet"]):
                entry["snippet"] = clean(row.get("snippet"))
    selected = sorted(merged.values(), key=lambda r:(-r["score"], r["url"]))[:limit]
    for i, row in enumerate(selected, 1):
        row["id"] = f"S{i}"
        row["ranking"] = {"method":"reciprocal_rank_fusion", "constant":60, "score":row.pop("score")}
    return selected


def search(query: str, config: dict, limit: int = DISCOVERY_RESULTS) -> dict:
    interpreted = parse_query(query)
    query = interpreted.provider_query
    config = {**config, "vertical": interpreted.vertical, "result_limit":limit}
    provider = config["provider"]
    if provider not in ("public", "wikipedia", "brave", "mojeek", "searxng"):
        raise ProviderError("Choose a supported search provider in Settings")
    choices = [("duckduckgo", duckduckgo), ("wikipedia", wikipedia)] if provider == "public" else [(provider, globals()[provider])]
    groups, warnings, states = [], [], []
    # Futures are collected in configured order so completion timing never ranks.
    with ThreadPoolExecutor(max_workers=len(choices)) as pool:
        futures = [(name, pool.submit(fn, query, config)) for name, fn in choices]
        for name, future in futures:
            try:
                rows = future.result()
                groups.append((name, rows))
                states.append({"name":name, "status":"ok" if rows else "empty", "count":len(rows)})
            except Exception as exc:
                message = str(exc) if isinstance(exc, ProviderError) else "Search provider returned an unsupported response"
                warnings.append(f"{name}: {message}")
                states.append({"name":name, "status":"unavailable", "count":0})
    candidates = merge_results(groups, 60)
    rows, filtered = refine_results(candidates, interpreted)
    rows = rows[:limit]
    if interpreted.vertical != "web" and provider != "searxng":
        warnings.append("This provider returns web links; the selected vertical is available with a SearXNG connection. No media or specialist coverage is implied.")
    discovered_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    for row in rows:
        row["discovered_at"] = discovered_at
    if provider == "public" and rows and all(r["engines"] == ["wikipedia"] for r in rows):
        warnings.append("These results come only from Wikipedia; general web coverage is unavailable for this query.")
    available = sum(state["status"] != "unavailable" for state in states)
    general_available = any(state["name"] != "wikipedia" and state["status"] != "unavailable" for state in states)
    scope = "encyclopedia" if not general_available or (rows and all(r["engines"] == ["wikipedia"] for r in rows)) else "general_web"
    return {"query_interpretation": interpreted.receipt(), "filtered_results":filtered, "results":rows, "warnings":warnings, "providers":states, "discovered_at":discovered_at,
            "provider_policies":{name:dict(PROVIDER_POLICIES[name]) for name, _ in choices},
            "coverage_state":"unavailable" if not available else "partial" if available < len(states) else "available",
            "search_scope":scope if available else "unavailable"}
