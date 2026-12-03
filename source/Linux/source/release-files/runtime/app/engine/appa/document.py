"""Bounded, AIOS-owned page document model for Appa.

The network layer supplies bytes.  This module turns those bytes into a small,
serializable semantic document that Appa surfaces can render without handing
browser ownership to the native host.  It deliberately does not execute
JavaScript, submit forms, load subresources, or retain the raw response body.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from html import parser as _html_parser
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse


APPA_DOCUMENT_SCHEMA = "jim-aios-appa-document-v1"
APPA_EXTRACTOR_VERSION = "appa-text-v2"
APPA_TEXT_DIGEST_SCOPE = "block_text_utf8_lf_v1"


@dataclass(frozen=True)
class AppaDocumentLimits:
    max_blocks: int = 180
    max_links: int = 120
    max_images: int = 48
    max_forms: int = 12
    max_fields_per_form: int = 32
    max_text_chars: int = 30_000
    max_parse_bytes: int = 8 * 1024 * 1024
    max_parse_events: int = 100_000
    max_depth: int = 128
    max_active_blocks: int = 64
    max_active_links: int = 16
    max_active_forms: int = 8
    max_tag_attributes: int = 128
    max_attribute_chars: int = 64 * 1024
    max_start_tag_chars: int = 64 * 1024


DEFAULT_LIMITS = AppaDocumentLimits()
# Reuse the running stdlib's tag grammar with a bounded regex end position.
# Newer HTMLParser versions start their locator after '<'; older ones include it.
_START_TAG_LOCATOR = getattr(_html_parser, "locatetagend", None)
_START_TAG_OFFSET = 1 if _START_TAG_LOCATOR is not None else 0
if _START_TAG_LOCATOR is None:
    _START_TAG_LOCATOR = _html_parser.locatestarttagend_tolerant
_IGNORED_TAGS = {"script", "style", "noscript", "template", "svg", "canvas"}
# Flow containers separate blocks. Inline elements never invent separators:
# inter<span>oper</span>ability and <a>word</a>. retain their original spelling.
_FLOW_TAGS = {
    "div", "section", "nav", "header", "footer", "article", "aside", "main",
    "summary", "form", "table", "tr", "ul", "ol", "dl",
}
_BLOCK_TAGS = {
    "h1": "heading",
    "h2": "heading",
    "h3": "heading",
    "h4": "heading",
    "h5": "heading",
    "h6": "heading",
    "p": "paragraph",
    "li": "list_item",
    "blockquote": "quote",
    "pre": "code",
    "dt": "term",
    "dd": "definition",
    "figcaption": "caption",
}

# Reader-mode: page chrome that should never become content blocks. Subtrees under
# these are skipped entirely (their text, links, and images are dropped).
_SKIP_TAGS = {"nav", "aside", "footer"}
_SKIP_ROLES = {
    "navigation", "banner", "contentinfo", "complementary", "search",
    "menu", "menubar", "dialog", "alertdialog", "tablist", "toolbar",
}
# The semantic "this is the real content" regions; when one yields real content we
# keep only it and drop everything else.
_MAIN_TAGS = {"main", "article"}
# Void elements never have a closing tag, so they must not be pushed on the open stack.
_VOID_TAGS = {"br", "img", "input", "meta", "link", "hr", "area", "base", "col", "embed", "source", "track", "wbr"}
# Common chrome class/id token prefixes (leading word boundary, then prefix match).
# Distinctive tokens only — short/ambiguous ones like "ad" are omitted on purpose.
_SKIP_IDENT_RE = re.compile(
    r"(?:^|[-_ ])(?:"
    r"nav|menu|sidebar|masthead|cookie|consent|gdpr|banner|breadcrumb|"
    r"social|share|sharing|disqus|comment|promo|newsletter|subscrib|signup|"
    r"related|recommend|popup|modal|overlay|skip-|jump|widget|pagination|pager|"
    r"sr-only|screen-reader|visually-hidden|offscreen|advert"
    r")",
    re.I,
)


def _should_skip(tag: str, attributes: dict[str, str]) -> bool:
    """True if `tag` opens a page-chrome subtree (nav/menu/footer/cookie/etc.)."""
    if tag in {"html", "head", "body"}:
        # Never skip the document root — its own class flags (e.g. Wikipedia's
        # "vector-feature-main-menu-pinned-disabled") can match the chrome pattern
        # by accident and would drop the whole page.
        return False
    if tag in _SKIP_TAGS:
        return True
    if attributes.get("role", "").strip().lower() in _SKIP_ROLES:
        return True
    if attributes.get("aria-hidden", "").strip().lower() == "true":
        return True
    ident = (attributes.get("class", "") + " " + attributes.get("id", "")).strip()
    return bool(ident) and bool(_SKIP_IDENT_RE.search(ident))


def _compact(value: Any, limit: int) -> str:
    text = re.sub(r"\s+", " ", str(value or "").strip())
    return text if len(text) <= limit else text[: max(0, limit - 3)].rstrip() + "..."


def _line_endings(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _block_text(text: str, *, preformatted: bool) -> str:
    """Serialize already separated HTML text without punctuation rewriting.

    Ordinary HTML source whitespace is collapsed by handle_data, so the LF
    characters left here represent explicit breaks. Nonbreaking spaces retain
    their meaning. Preformatted text keeps all indentation and line breaks.
    """
    text = _line_endings(text)
    if preformatted:
        return text
    text = re.sub(r"[ \t\f\v]+", " ", text)
    text = re.sub(r" *\n *", "\n", text)
    return text.strip(" \t\n\f\v")


def extracted_text(blocks: list[dict[str, Any]]) -> str:
    """Canonical display-text digest input; block boundaries are two LFs."""
    return "\n\n".join(_line_endings(block["text"]) for block in blocks
                       if isinstance(block, dict) and isinstance(block.get("text"), str))


def finalize_document_identity(document: dict[str, Any]) -> dict[str, Any]:
    """Seal a newly assembled document after its title/limit metadata is set.

    Persisted documents are read as stored, never passed through this helper to
    relabel an older extraction with the current serializer version.
    """
    document["extracted_text_sha256"] = hashlib.sha256(
        extracted_text(document["blocks"]).encode("utf-8")).hexdigest()
    document["extracted_text_digest_scope"] = APPA_TEXT_DIGEST_SCOPE
    document.pop("document_sha256", None)
    document["document_sha256"] = hashlib.sha256(
        json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    return document


def _decode(body: bytes, charset: str) -> tuple[str, str]:
    requested = (_compact(charset, 40) or "utf-8").lower()
    if requested in {"utf-8", "utf8"}:
        return body.decode("utf-8", errors="replace"), "utf-8"
    # Headers frequently lie about legacy charsets on UTF-8 bodies, which
    # renders as mojibake ("FranÃ§ais"). A strict UTF-8 decode succeeding is
    # near-proof of UTF-8; prefer it over an unverifiable legacy charset.
    try:
        return body.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        pass
    try:
        return body.decode(requested, errors="replace"), requested
    except LookupError:
        return body.decode("utf-8", errors="replace"), "utf-8"


def _safe_reference(base_url: str, value: str) -> str:
    raw = _compact(value, 2_048)
    if not raw or raw.startswith(("#", "javascript:", "data:", "vbscript:")):
        return ""
    resolved = urljoin(base_url, raw)
    parsed = urlparse(resolved)
    return resolved if parsed.scheme.lower() in {"http", "https", "aios"} else ""


class _ParseBudgetExceeded(ValueError):
    """Stop at a structural budget; never restart in the fallback parser."""


class _AppaHtmlDocumentParser(HTMLParser):
    def __init__(self, source_url: str, limits: AppaDocumentLimits, reader_mode: bool = True) -> None:
        super().__init__(convert_charrefs=True)
        self.source_url = source_url
        self.limits = limits
        # reader_mode=False disables chrome-skipping entirely: the fallback pass for
        # pages where skipping yielded nothing (truncated mid-chrome, odd markup).
        self.reader_mode = reader_mode
        self.title = ""
        self.language = ""
        self.description = ""
        self.canonical_url = ""
        self.blocks: list[dict[str, Any]] = []
        self.links: list[dict[str, Any]] = []
        self.images: list[dict[str, Any]] = []
        self.forms: list[dict[str, Any]] = []
        self.text_chars = 0
        self.truncated = False
        self.budget_exhausted = False
        self.parse_events = 0
        self._input_chars = 0
        self._finalized = False
        self._ignored_depth = 0
        self._title_depth = 0
        self._title_parts: list[str] = []
        self._block_stack: list[dict[str, Any]] = []
        self._loose_parts: list[str] = []
        self._link_stack: list[dict[str, Any]] = []
        self._form_stack: list[dict[str, Any]] = []
        self._open_tags: list[str] = []
        self._skip_from = -1  # open-stack index where a skipped subtree began; -1 = not skipping

    def _exhaust(self) -> None:
        self.truncated = True
        self.budget_exhausted = True
        raise _ParseBudgetExceeded("The document reached its parsing budget")

    def _event(self) -> None:
        if self.budget_exhausted or self.parse_events >= self.limits.max_parse_events:
            self._exhaust()
        self.parse_events += 1

    def feed(self, data: str) -> None:
        if self.budget_exhausted:
            return
        remaining = max(0, self.limits.max_parse_bytes - self._input_chars)
        piece = data[:remaining]
        self._input_chars += len(piece)
        super().feed(piece)
        if len(data) > len(piece):
            self._exhaust()

    def check_for_whole_start_tag(self, i: int) -> int:
        # Bound the locator itself before HTMLParser copies the tag or builds
        # attrs. A limit checked in handle_starttag is already too late.
        raw = self.rawdata
        boundary = min(len(raw), i + self.limits.max_start_tag_chars)
        match = _START_TAG_LOCATOR.match(raw, i + _START_TAG_OFFSET, boundary)
        if match is None:
            self._exhaust()
        # Only copy this tag and the locator's two-character terminator probe,
        # never the document prefix or a full-size window for every small tag.
        # The stdlib retains ownership of quoted/malformed-tag completion rules.
        self.rawdata = raw[i:min(boundary, match.end() + 2)]
        try:
            end = super().check_for_whole_start_tag(0)
        finally:
            self.rawdata = raw
        if end < 0:
            if len(raw) - i >= self.limits.max_start_tag_chars:
                self._exhaust()
            return -1
        return i + end

    def handle_comment(self, data: str) -> None:
        self._event()

    def handle_decl(self, decl: str) -> None:
        self._event()

    def handle_pi(self, data: str) -> None:
        self._event()

    def unknown_decl(self, data: str) -> None:
        self._event()

    @staticmethod
    def _attrs(attrs: list[tuple[str, str | None]]) -> dict[str, str]:
        return {str(key).lower(): str(value or "") for key, value in attrs}

    def _compact_field(self, value: Any, limit: int) -> str:
        """Keep field bounds while reporting loss anywhere in the extraction."""
        text = re.sub(r"\s+", " ", str(value or "").strip())
        if len(text) > limit:
            self.truncated = True
        return _compact(text, limit)

    def _reference(self, value: str) -> str:
        # A shortened URL can name a different document. Omit it instead.
        raw = re.sub(r"\s+", " ", str(value or "").strip())
        if len(raw) > 2_048:
            self.truncated = True
            return ""
        return _safe_reference(self.source_url, raw)

    def _append_text(self, parts: list[str], data: str) -> None:
        if not data or self.text_chars >= self.limits.max_text_chars:
            if data:
                self.truncated = True
            return
        remaining = self.limits.max_text_chars - self.text_chars
        piece = data[:remaining]
        parts.append(piece)
        self.text_chars += len(piece)
        if len(piece) < len(data):
            self.truncated = True

    def _append_label_text(self, link: dict[str, Any], data: str) -> None:
        # One running counter, and no empty fragments after the label is full.
        remaining = max(0, 512 - link.get("label_chars", 0))
        piece = data[:remaining]
        if piece:
            link["parts"].append(piece)
            link["label_chars"] = link.get("label_chars", 0) + len(piece)
        if len(data) > remaining:
            self.truncated = True

    def _emit_block(self, frame: dict[str, Any]) -> None:
        text = _block_text("".join(frame["parts"]), preformatted=frame["type"] == "code")
        if not text.strip():
            return
        if len(text) > 4_000:
            self.truncated = True
            text = text[:3_997] + "..."
        if len(self.blocks) >= self.limits.max_blocks:
            self.truncated = True
            return
        block: dict[str, Any] = {
            "id": f"block-{len(self.blocks) + 1}",
            "type": frame["type"],
            "text": text,
        }
        if frame["tag"].startswith("h") and frame["tag"][1:].isdigit():
            block["level"] = int(frame["tag"][1:])
        block["_in_main"] = any(t in _MAIN_TAGS for t in self._open_tags)
        self.blocks.append(block)

    def _flow_boundary(self) -> None:
        if self._block_stack:
            frame = self._block_stack[-1]
            if frame["type"] != "code" and frame["parts"]:
                self._append_text(frame["parts"], "\n")
        else:
            self._flush_loose_text()

    def _flush_loose_text(self) -> None:
        if not self._loose_parts:
            return
        parts = self._loose_parts
        self._loose_parts = []
        self._emit_block({"tag": "p", "type": "paragraph", "parts": parts})

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._event()
        if (len(attrs) > self.limits.max_tag_attributes
                or sum(len(key) + len(value or "") for key, value in attrs) > self.limits.max_attribute_chars):
            self._exhaust()
        tag = tag.lower()
        if (tag not in _VOID_TAGS and len(self._open_tags) >= self.limits.max_depth
                or self._ignored_depth >= self.limits.max_depth
                or tag in _BLOCK_TAGS and len(self._block_stack) >= self.limits.max_active_blocks
                or tag == "a" and len(self._link_stack) >= self.limits.max_active_links
                or tag == "form" and len(self._form_stack) >= self.limits.max_active_forms):
            self._exhaust()
        attributes = self._attrs(attrs)
        if tag in _IGNORED_TAGS:
            self._ignored_depth += 1
            return
        if self._ignored_depth:
            return

        # Reader-mode: skip page-chrome subtrees (nav/menu/footer/cookie/etc.) so
        # they never become content blocks. Skip state is tied to the open-element
        # stack depth so it is robust to nesting and recovers on the region's close.
        skipping = self._skip_from >= 0
        if not skipping and self.reader_mode and tag not in _VOID_TAGS and _should_skip(tag, attributes):
            # Only non-void tags open a skip region — a void element has no closing
            # tag, so a skip started on it would never end (runaway skip).
            self._skip_from = len(self._open_tags)
            skipping = True
        if not skipping and tag in _FLOW_TAGS:
            # Flush loose pre-main text BEFORE <main> opens so it is attributed to the
            # (non-main) context and dropped by the main-only filter, not fused in.
            self._flow_boundary()
        if tag not in _VOID_TAGS:
            self._open_tags.append(tag)
        if skipping:
            return

        if tag == "html":
            self.language = self._compact_field(attributes.get("lang"), 24)
        elif tag == "title":
            self._title_depth += 1
        elif tag == "meta":
            name = attributes.get("name", "").lower()
            prop = attributes.get("property", "").lower()
            if name == "description" or prop == "og:description":
                self.description = self.description or self._compact_field(attributes.get("content"), 500)
        elif tag == "link" and "canonical" in attributes.get("rel", "").lower().split():
            self.canonical_url = self._reference(attributes.get("href", ""))

        if tag in _BLOCK_TAGS:
            self._flush_loose_text()
            # Flush preceding parent text before emitting a nested block. This
            # retains reading order in quotations and nested lists.
            if self._block_stack and self._block_stack[-1]["parts"]:
                parent = self._block_stack[-1]
                self._emit_block(parent)
                parent["parts"] = []
            self._block_stack.append({"tag": tag, "type": _BLOCK_TAGS[tag], "parts": []})
        elif tag == "br":
            target = self._block_stack[-1]["parts"] if self._block_stack else self._loose_parts
            self._append_text(target, "\n")
            if self._link_stack:
                self._append_label_text(self._link_stack[-1], "\n")

        if tag == "a":
            self._link_stack.append(
                {
                    "href": self._reference(attributes.get("href", "")),
                    "title": self._compact_field(attributes.get("title"), 180),
                    "parts": [],
                }
            )
        elif tag == "img" and len(self.images) < self.limits.max_images:
            src = self._reference(attributes.get("src", ""))
            if src:
                self.images.append(
                    {
                        "id": f"image-{len(self.images) + 1}",
                        "src": src,
                        "alt": self._compact_field(attributes.get("alt"), 240),
                        "title": self._compact_field(attributes.get("title"), 180),
                    }
                )
        elif tag == "img":
            self.truncated = True

        if tag == "form":
            if len(self.forms) >= self.limits.max_forms:
                self.truncated = True
                self._form_stack.append({"discard": True})
            else:
                self._form_stack.append(
                    {
                        "id": f"form-{len(self.forms) + 1}",
                        "action": self._reference(attributes.get("action", "")) or self.source_url,
                        "method": self._compact_field(attributes.get("method", "get"), 12).lower() or "get",
                        "name": self._compact_field(attributes.get("name") or attributes.get("id"), 120),
                        "fields": [],
                    }
                )
        elif tag in {"input", "textarea", "select", "button"} and self._form_stack:
            form = self._form_stack[-1]
            fields = form.get("fields")
            if isinstance(fields, list) and len(fields) < self.limits.max_fields_per_form:
                fields.append(
                    {
                        "type": self._compact_field(attributes.get("type", tag), 32).lower() or tag,
                        "name": self._compact_field(attributes.get("name"), 120),
                        "label": self._compact_field(
                            attributes.get("aria-label") or attributes.get("placeholder") or attributes.get("title"),
                            180,
                        ),
                        "required": "required" in attributes,
                    }
                )
            elif isinstance(fields, list):
                self.truncated = True

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() not in {"meta", "link", "img", "input", "br", "hr"}:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        self._event()
        tag = tag.lower()
        if tag in _IGNORED_TAGS:
            self._ignored_depth = max(0, self._ignored_depth - 1)
            return
        if self._ignored_depth:
            return
        was_skipping = self._skip_from >= 0
        if not was_skipping and tag in _FLOW_TAGS:
            # Flush while the content-region stack still describes this text.
            self._flow_boundary()
        if tag not in _VOID_TAGS and tag in self._open_tags:
            while self._open_tags:
                if self._open_tags.pop() == tag:
                    break
            if self._skip_from >= 0 and len(self._open_tags) <= self._skip_from:
                self._skip_from = -1
        if was_skipping:
            return
        if tag == "title" and self._title_depth:
            self._title_depth -= 1
            self.title = self._compact_field("".join(self._title_parts), 180)

        if tag in {"td", "th"}:
            target = self._block_stack[-1]["parts"] if self._block_stack else self._loose_parts
            if target and not target[-1].endswith((" ", "\n", "\t")):
                self._append_text(target, " ")

        if tag in _BLOCK_TAGS:
            for index in range(len(self._block_stack) - 1, -1, -1):
                if self._block_stack[index]["tag"] == tag:
                    frame = self._block_stack.pop(index)
                    self._emit_block(frame)
                    break

        if tag == "a" and self._link_stack:
            link = self._link_stack.pop()
            href = link.get("href", "")
            label = self._compact_field("".join(link["parts"]), 240) or link.get("title", "") or href
            if href and len(self.links) < self.limits.max_links:
                self.links.append(
                    {
                        "id": f"link-{len(self.links) + 1}",
                        "label": label,
                        "url": href,
                        "title": link.get("title", ""),
                    }
                )
            elif href:
                self.truncated = True

        if tag == "form" and self._form_stack:
            form = self._form_stack.pop()
            if not form.get("discard") and len(self.forms) < self.limits.max_forms:
                self.forms.append(form)
            else:
                self.truncated = True

    def handle_data(self, data: str) -> None:
        self._event()
        if self._ignored_depth or self._skip_from >= 0 or not data:
            return
        if self._title_depth:
            self._append_text(self._title_parts, data)
            return
        target = self._block_stack[-1]["parts"] if self._block_stack else self._loose_parts
        preformatted = bool(self._block_stack and self._block_stack[-1]["type"] == "code")
        # Keep whitespace-only nodes: they may separate adjacent inline words.
        # Only ASCII HTML whitespace collapses; NBSP and other Unicode spacing
        # are source content, not formatting to guess at.
        value = _line_endings(data) if preformatted else re.sub(r"[ \t\r\n\f]+", " ", data)
        self._append_text(target, value)
        if self._link_stack:
            self._append_label_text(self._link_stack[-1], data)

    def close(self) -> None:
        if self._finalized:
            return
        try:
            if not self.budget_exhausted:
                super().close()
        except _ParseBudgetExceeded:
            pass
        self._finalized = True
        self.rawdata = ""
        frames, self._block_stack = self._block_stack, []
        for frame in frames:
            self._emit_block(frame)
        self._flush_loose_text()
        # If a <main>/<article> region produced real content, keep only it (drops any
        # chrome that slipped through outside the main region); otherwise keep all
        # blocks (already boilerplate-filtered). Then strip the internal marker.
        main_blocks = [b for b in self.blocks if b.get("_in_main")]
        if len(main_blocks) >= 3:
            self.blocks = main_blocks
        for block in self.blocks:
            block.pop("_in_main", None)


def _plain_text_blocks(text: str, limits: AppaDocumentLimits) -> tuple[list[dict[str, Any]], bool]:
    blocks: list[dict[str, Any]] = []
    truncated = len(text) > limits.max_text_chars
    bounded = _line_endings(text[: limits.max_text_chars])
    for raw in re.split(r"\n\s*\n", bounded):
        # Plain text/JSON has no HTML whitespace-collapse rule. Preserve its
        # meaningful newlines and indentation just as in a preformatted block.
        value = raw.strip("\n")
        if len(value) > 4_000:
            truncated = True
            value = value[:3_997] + "..."
        if not value.strip():
            continue
        if len(blocks) >= limits.max_blocks:
            truncated = True
            break
        blocks.append({"id": f"block-{len(blocks) + 1}", "type": "paragraph", "text": value})
    return blocks, truncated


def build_appa_document(
    body: bytes,
    *,
    source_url: str,
    mime_type: str,
    charset: str = "utf-8",
    content_sha256: str = "",
    digest_scope: str = "fetched_bytes",
    fetched_at: str = "",
    limits: AppaDocumentLimits = DEFAULT_LIMITS,
) -> dict[str, Any]:
    """Build a bounded semantic document from one guarded Appa response."""

    input_limited = len(body) > limits.max_parse_bytes
    text, decoded_charset = _decode(bytes(body[:limits.max_parse_bytes]), charset)
    normalized_mime = _compact(mime_type, 120).lower() or "application/octet-stream"
    digest = content_sha256 or hashlib.sha256(body).hexdigest()
    title = ""
    language = ""
    description = ""
    canonical_url = ""
    links: list[dict[str, Any]] = []
    images: list[dict[str, Any]] = []
    forms: list[dict[str, Any]] = []

    if "html" in normalized_mime or normalized_mime == "application/xhtml+xml":
        def _parse(reader_mode: bool) -> _AppaHtmlDocumentParser:
            p = _AppaHtmlDocumentParser(source_url, limits, reader_mode=reader_mode)
            try:
                p.feed(text)
            except _ParseBudgetExceeded:
                pass
            except Exception:
                p.truncated = True
            finally:
                try:
                    p.close()
                except Exception:
                    p.truncated = True
            p.truncated = p.truncated or input_limited
            return p

        parser = _parse(True)
        # NEVER show an empty page: if reader-mode skipping produced nothing (page
        # truncated mid-chrome, or unusual markup where everything looked like chrome),
        # re-parse with skipping OFF rather than losing the content entirely.
        if not parser.blocks and not parser.budget_exhausted and not input_limited:
            fallback = _parse(False)
            if fallback.blocks:
                parser = fallback
        title = parser.title
        language = parser.language
        description = parser.description
        canonical_url = parser.canonical_url
        blocks = parser.blocks
        links = parser.links
        images = parser.images
        forms = parser.forms
        truncated = parser.truncated
    elif normalized_mime.startswith("text/") or normalized_mime in {
        "application/json",
        "application/xml",
        "application/javascript",
    }:
        blocks, truncated = _plain_text_blocks(text, limits)
    else:
        blocks = []
        truncated = False

    document: dict[str, Any] = {
        "schema": APPA_DOCUMENT_SCHEMA,
        "extractor_version": APPA_EXTRACTOR_VERSION,
        "source": {
            "url": source_url,
            "mime_type": normalized_mime,
            "charset": decoded_charset,
            "content_sha256": digest,
            "digest_scope": digest_scope,
            "fetched_at": fetched_at,
        },
        "title": title,
        "language": language,
        "description": description,
        "canonical_url": canonical_url,
        "blocks": blocks,
        "links": links,
        "images": images,
        "forms": forms,
        "truncated": truncated or input_limited,
        "stats": {
            "blocks": len(blocks),
            "links": len(links),
            "images": len(images),
            "forms": len(forms),
            "source_bytes": len(body),
        },
    }
    return finalize_document_identity(document)


def local_appa_document(url: str, title: str, text: str, *, fetched_at: str = "") -> dict[str, Any]:
    body = text.encode("utf-8")
    document = build_appa_document(
        body,
        source_url=url,
        mime_type="text/x-aios",
        charset="utf-8",
        content_sha256=hashlib.sha256(body).hexdigest(),
        digest_scope="local_text_utf8",
        fetched_at=fetched_at,
    )
    document["title"] = title
    return finalize_document_identity(document)


__all__ = [
    "APPA_DOCUMENT_SCHEMA",
    "APPA_EXTRACTOR_VERSION",
    "APPA_TEXT_DIGEST_SCOPE",
    "AppaDocumentLimits",
    "DEFAULT_LIMITS",
    "build_appa_document",
    "extracted_text",
    "finalize_document_identity",
    "local_appa_document",
]
