"""Portable, explicit query interpretation and inspectable result lenses.

User text is never corrected silently. Provider dates and phrase semantics are
reported as provider-dependent; discovery snippets are not the fetched document.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
import re
from urllib.parse import urlsplit, unquote

TOKEN = re.compile(r'(?:[^\s"\\]|\\.|"(?:[^"\\]|\\.)*")+')
LENSES = {"balanced", "diverse", "focused"}
VERTICALS = {"web", "news", "images", "video", "research", "docs", "code"}


def domain(value):
    value = value.strip().casefold().rstrip(".")
    if not value or any(c in value for c in "/:@?#\\"):
        raise ValueError("Use site: followed by a domain, without a path or credentials")
    try:
        encoded = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("The site domain is invalid") from exc
    if len(encoded) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in encoded.split(".")):
        raise ValueError("The site domain is invalid")
    return encoded


def host_matches(host, expected):
    try:
        host = (host or "").encode("idna").decode("ascii").casefold().rstrip(".")
    except UnicodeError:
        return False
    return host == expected or host.endswith("." + expected)


@dataclass
class Query:
    original: str
    provider_query: str
    terms: list[str] = field(default_factory=list)
    sites: list[str] = field(default_factory=list)
    excluded_sites: list[str] = field(default_factory=list)
    filetypes: list[str] = field(default_factory=list)
    titles: list[str] = field(default_factory=list)
    phrases: list[str] = field(default_factory=list)
    excluded_terms: list[str] = field(default_factory=list)
    before: str = ""
    after: str = ""
    lens: str = "balanced"
    vertical: str = "web"

    def receipt(self):
        return {"submitted": self.original, "provider_query": self.provider_query,
            "lens": self.lens, "vertical": self.vertical,
            "applied_locally": {"site": self.sites, "exclude_site": self.excluded_sites,
                                "filetype": self.filetypes, "title": self.titles},
            "forwarded_to_provider": {"phrases": self.phrases, "exclude_terms": self.excluded_terms,
                                      "before": self.before, "after": self.after},
            "limitations": "Date, phrase and term-exclusion interpretation depends on the provider. File type checks use the result URL; MIME type is checked when read."}


def parse_query(text):
    if not isinstance(text, str) or not 1 <= len(text.strip()) <= 500:
        raise ValueError("Enter a query between 1 and 500 characters")
    if any(ord(c) < 32 and c not in "\n\t" for c in text):
        raise ValueError("Remove control characters from the query")
    original = re.sub(r"\s+", " ", text.strip())
    tokens = TOKEN.findall(original)
    # A dangling quote must not make the parser discard part of a user's query.
    if " ".join(tokens) != original:
        raise ValueError("Close the quotation marks in the query")
    query = Query(original, "")
    forwarded = []
    for token in tokens:
        key, separator, value = token.partition(":")
        lower = key.casefold()
        plain = value.strip('"')
        if separator and lower in ("site", "-site"):
            (query.sites if lower == "site" else query.excluded_sites).append(domain(value))
        elif separator and lower == "filetype":
            if not re.fullmatch(r"[a-zA-Z0-9]{1,12}", value):
                raise ValueError("Use filetype: followed by a file extension")
            query.filetypes.append(value.casefold())
        elif separator and lower == "intitle":
            if not plain:
                raise ValueError("Add a word or quoted phrase after intitle:")
            query.titles.append(plain.casefold())
        elif separator and lower in ("before", "after"):
            try:
                parsed = date.fromisoformat(value)
                if parsed.isoformat() != value:
                    raise ValueError()
            except ValueError as exc:
                raise ValueError("Use a real date in YYYY-MM-DD format after " + lower + ":") from exc
            if getattr(query, lower):
                raise ValueError("Use only one " + lower + ": date")
            setattr(query, lower, value)
        elif separator and lower == "lens":
            if value not in LENSES:
                raise ValueError("Choose lens:balanced, lens:diverse or lens:focused")
            query.lens = value
            continue
        elif separator and lower == "type":
            if value not in VERTICALS:
                raise ValueError("Choose type:web, news, images, video, research, docs or code")
            query.vertical = value
            continue
        elif token.startswith('"') and token.endswith('"'):
            query.phrases.append(token[1:-1])
            query.terms.extend(re.findall(r"\w+", token.casefold()))
        elif token.startswith("-") and len(token) > 1:
            query.excluded_terms.append(token[1:].strip('"'))
        else:
            query.terms.extend(re.findall(r"\w+", token.casefold()))
        forwarded.append(token)
    if query.before and query.after and query.after >= query.before:
        raise ValueError("The after: date must be earlier than the before: date")
    if not forwarded:
        raise ValueError("Add words or a site to search")
    query.provider_query = " ".join(forwarded)
    query.terms = list(dict.fromkeys(query.terms))[:40]
    return query


def refine_results(rows, query):
    """Apply observable metadata constraints, then a transparent, stable lens."""
    accepted, filtered, counts = [], 0, {}
    for source in rows:
        row = dict(source)
        parsed = urlsplit(row.get("url", ""))
        if ((query.sites and not any(host_matches(parsed.hostname, s) for s in query.sites))
                or any(host_matches(parsed.hostname, s) for s in query.excluded_sites)
                or (query.filetypes and unquote(parsed.path).rsplit(".", 1)[-1].casefold() not in query.filetypes)
                or any(t not in row.get("title", "").casefold() for t in query.titles)):
            filtered += 1
            continue
        host = parsed.hostname or ""
        repetition = counts.get(host, 0)
        counts[host] = repetition + 1
        score = float(row.get("ranking", {}).get("score", 0))
        reasons = ["Provider rank fusion"]
        if query.lens == "diverse":
            score /= 1 + repetition * 0.65
            if repetition:
                reasons.append("Repeated domain balanced against other domains")
        elif query.lens == "focused":
            matches = sum(t in row.get("title", "").casefold() for t in query.terms)
            score *= 1 + min(matches, 5) * 0.12
            if matches:
                reasons.append("Query words in the result title")
        row["ranking"] = {**row.get("ranking", {}), "lens": query.lens, "lens_score": score, "reasons": reasons}
        accepted.append(row)
    if query.lens != "balanced":
        accepted.sort(key=lambda r: (-r["ranking"]["lens_score"], r["url"]))
    # Mark duplicate descriptions without silently removing the user's choices.
    snippets = {}
    for row in accepted:
        fingerprint = re.sub(r"\W+", " ", row.get("snippet", "").casefold()).strip()
        if len(fingerprint) >= 80:
            snippets.setdefault(fingerprint, []).append(row)
    for group in snippets.values():
        if len(group) > 1:
            for row in group:
                row["duplicate_description_count"] = len(group)
    for index, row in enumerate(accepted, 1):
        row["id"] = f"S{index}"
    return accepted, filtered
