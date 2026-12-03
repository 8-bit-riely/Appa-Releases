"""Bounded search, source reading and optional model synthesis."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import copy
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from . import ai
from .config import ANSWER_READERS, AUTO_ANSWER_SOURCES, MAX_ANSWER_SOURCES
from .process_io import communicate_bounded, OutputLimitError
from .worker_contract import model_evidence_resources

ROOT = Path(__file__).resolve().parent.parent


class PipelineError(ValueError):
    pass


def validate_query(value) -> str:
    if not isinstance(value, str):
        raise ValueError("Enter a text query")
    value = value.strip()
    if not 1 <= len(value) <= 500 or any(ord(c) < 32 and c not in "\n\t" for c in value):
        raise ValueError("Enter a query between 1 and 500 characters")
    from .query import parse_query
    return parse_query(value).original


def guarded_call(operation: str, config, **values) -> dict:
    provider = {"provider":config.provider,
                "brave_key":config.brave_key if operation == "search" and config.provider == "brave" else "",
                "mojeek_key":config.mojeek_key if operation == "search" and config.provider == "mojeek" else "",
                "searx_url":config.searx_url}
    payload = {"operation":operation, "config":provider, **values}
    # Secrets travel over stdin, never argv; the child inherits its job's group.
    # Isolated mode ignores Python encoding environment variables; set the pipe protocol explicitly.
    process = subprocess.Popen([sys.executable, "-I", "-B", "-X", "utf8", str(ROOT / "engine/guarded_worker.py")],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                               env={k:v for k,v in os.environ.items() if k in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TZ", "APPA_PEER_FEED", "APPA_PHISH_HOST_CACHE")})
    try:
        stdout, _stderr = communicate_bounded(process, json.dumps(payload).encode(), timeout=config.read_timeout)
    except subprocess.TimeoutExpired as exc:
        process.kill()
        raise PipelineError("The source operation reached its time budget") from exc
    except OutputLimitError as exc:
        raise PipelineError("The source worker exceeded its output budget") from exc
    if process.returncode or len(stdout) > 5 * 1024 * 1024:
        raise PipelineError("The source worker did not return a usable response")
    try:
        data = json.loads(stdout)
    except (ValueError, UnicodeError) as exc:
        raise PipelineError("The source worker returned unreadable data") from exc
    if not data.get("ok"):
        raise PipelineError(str(data.get("error", "The public source could not be read"))[:240])
    return data["result"]


def read_source(url: str, config) -> dict:
    from .appa.public import validate_url
    if not isinstance(url, str) or len(url) > 4096:
        raise ValueError("Choose a public HTTPS document")
    validate_url(url)
    return guarded_call("read", config, url=url)


def select_passages(query: str, blocks: list[dict], source_id: str, budget: int = 5500,
                    *, identity: dict | None = None) -> list[dict]:
    """Select bounded exact slices across the extraction, retaining block offsets."""
    terms = set(re.findall(r"\w+", query.casefold()))
    # CJK queries often contain no word separators. Bigrams give partial matches
    # without rewriting the submitted query or transliterating source text.
    for token in tuple(terms):
        if any("\u3000" <= ch <= "\u9fff" for ch in token):
            terms.update(token[i:i + 2] for i in range(len(token) - 1))
    candidates = []
    remaining = 30000
    for index, block in enumerate(blocks[:180]):
        if not isinstance(block, dict) or not isinstance(block.get("text"), str):
            continue
        text = block["text"][:remaining]
        remaining -= len(text)
        for offset in range(0, len(text), 1000):
            value = text[offset:offset + 1000]
            if not value.strip():
                continue
            lowered = value.casefold()
            score = sum(min(lowered.count(term), 3) * min(len(term), 12) for term in terms if term)
            score += 20 if query.casefold() in lowered else 0
            candidates.append((score, index, offset, value))
        if remaining <= 0:
            break
    chosen, used = [], 0
    for score, index, offset, value in sorted(candidates, key=lambda p:(-p[0], p[1], p[2])):
        allowance = budget - used - (2 if chosen else 0)
        if allowance <= 0 or len(chosen) >= 6:
            break
        value = value[:allowance]
        block_id = blocks[index].get("id")
        if not isinstance(block_id, str) or not block_id or len(block_id) > 120:
            block_id = f"B{index + 1}"
        chosen.append({"id":f"{source_id}.B{index + 1}.C{offset}", "block_id":block_id,
                       "block_index":index, "start":offset, "end":offset + len(value), "text":value,
                       "selection_score":score, "offset_unit":"unicode_code_points", **(identity or {})})
        used += len(value) + (2 if len(chosen) > 1 else 0)
    return sorted(chosen, key=lambda p:(p["block_index"], p["start"]))


def excerpts(query: str, sources: list[dict]) -> dict:
    claims = []
    for source in sources:
        passages = source.get("passages", [])
        if passages:
            best = max(passages, key=lambda p:p.get("selection_score", 0))
            text, ids = best["text"], [best["id"]]
        else:
            text, ids = source.get("excerpt", ""), []
        if not text.strip():
            continue
        trimmed = text[:600]
        if len(text) > 600:
            trimmed += "…"
        claims.append({"text":trimmed, "source_ids":[source["id"]], "passage_ids":ids})
    return {"text":"\n\n".join(c["text"] + f" [{c['source_ids'][0]}]" for c in claims),
            "claims":claims, "citations":[c["source_ids"][0] for c in claims], "mode":"extractive",
            "evidence_basis":"fetched_pages", "validation":"Selected source passages; no AI synthesis."}


def execute_discover(query: str, limit: int, config) -> dict:
    start = time.monotonic()
    query = validate_query(query)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        raise ValueError("Result limit must be between 1 and 50")
    discovered = guarded_call("search", config, query=query, limit=limit)
    return {"query":query, "results":discovered["results"], "answer":None,
            "warnings":discovered.get("warnings", []) + config.connection_warnings(), "providers":discovered.get("providers", []),
            "search_scope":discovered.get("search_scope", "general_web"),
            "coverage_state":discovered.get("coverage_state", "unknown"),
            "discovered_at":discovered.get("discovered_at", ""),
            "provider_policies":discovered.get("provider_policies", {}),
            "query_interpretation":discovered.get("query_interpretation", {}),
            "filtered_results":discovered.get("filtered_results", 0),
            "elapsed_ms":round((time.monotonic() - start) * 1000)}


def require_worker_permission(context, capability, resource, recipient):
    if not context:
        raise PipelineError("This private operation needs an active owner grant")
    from .authority import AuthorityClient
    try:
        AuthorityClient(context).require(capability, resource, recipient)
    except Exception as exc:
        raise PipelineError("This private operation is no longer authorized") from exc


def read_result(row: dict, config, authority_context=None) -> dict:
    if row.get("connector_id", "").startswith("files:"):
        require_worker_permission(authority_context, "read", row["connector_id"], "local")
        from .private_sources import read_private
        return read_private(row["connector_id"], row["resource_id"], config)
    return read_source(row["url"], config)


def automatic_ids(snapshot, config):
    count = min(AUTO_ANSWER_SOURCES, config.max_sources)
    return [row["id"] for row in snapshot["results"][:count]]


def execute_answer(snapshot: dict, source_ids: list[str], config, authority_context=None, allow_model=True) -> dict:
    start = time.monotonic()
    response = copy.deepcopy(snapshot)
    query, results = validate_query(response["query"]), response["results"]
    by_id = {row["id"]:row for row in results}
    if (not isinstance(source_ids, list) or not 1 <= len(source_ids) <= min(config.max_sources, MAX_ANSWER_SOURCES)
            or any(not isinstance(i, str) or i not in by_id for i in source_ids)
            or len(set(source_ids)) != len(source_ids)):
        raise ValueError("Choose distinct source identifiers from this search within its source limit")
    response["warnings"] = list(response.get("warnings", []))
    response["answer"], response["evidence"] = None, []
    sources = []
    private_resources = model_evidence_resources(snapshot, source_ids)

    def authorize_model():
        for resource in private_resources:
            require_worker_permission(authority_context, "model_evidence", resource, config.ai_url)

    if private_resources and (config.ai_provider != "none" or not allow_model):
        try:
            if not allow_model:
                raise PipelineError("Model access was not granted")
            authorize_model()
        except PipelineError:
            allow_model = False
            response["warnings"].append("Private evidence was not sent to the model because this destination has no active evidence grant. Showing source excerpts.")
    # Split the ordinary three-page text allowance fairly. Even the last
    # selection gets a useful passage. Keep full receipts for each excerpt.
    budget = min(5500, 16500 // len(source_ids))
    truncated, shortened, unread = [], [], []
    with ThreadPoolExecutor(max_workers=min(ANSWER_READERS, len(source_ids))) as pool:
        reads = [(by_id[i], pool.submit(read_result, by_id[i], config, authority_context)) for i in source_ids]
        for row, future in reads:
            try:
                page = future.result()
                document = page["document"]
                blocks = document.get("blocks", [])
                # Preserve the identity supplied by this exact extraction. Do
                # not stamp a current version onto older/unversioned snapshots.
                identity = {key:document[key] for key in (
                    "extractor_version", "document_sha256", "extracted_text_sha256",
                    "extracted_text_digest_scope") if isinstance(document.get(key), str)}
                passages = select_passages(query, blocks, row["id"], budget=budget, identity=identity)
                text = "\n\n".join(p["text"] for p in passages)
                if not text.strip():
                    raise PipelineError("No readable text was extracted from this source")
                total = sum(len(b.get("text", "")) for b in blocks if isinstance(b, dict) and isinstance(b.get("text", ""), str))
                limited = sum(len(p["text"]) for p in passages) < total
                final_url = page.get("url", row["url"])
                row.update(evidence="read", retrieved=page["retrieved"], content_sha256=page["content_sha256"],
                           final_url=final_url, answer_excerpt_limited=limited, **identity)
                source = {"id":row["id"], "title":row["title"], "url":row["url"], "final_url":final_url,
                          "retrieved":page["retrieved"], "content_sha256":page["content_sha256"],
                          "excerpt":text, "passages":passages, **identity}
                sources.append(source)
                response["evidence"].append({"source_id":row["id"], **{k:v for k,v in source.items() if k not in ("id", "excerpt")},
                    "receipt_sha256":page.get("receipt_sha256"), "extraction_truncated":bool(page["document"].get("truncated")),
                    "answer_excerpt_limited":limited, "digest_scope":page.get("digest_scope", "fetched_bytes"),
                    "connector_id":row.get("connector_id", "public"), "data_class":row.get("data_class", "public")})
                if page["document"].get("truncated"):
                    truncated.append(row["id"])
                if limited:
                    shortened.append(row["id"])
            except (ValueError, OSError) as exc:
                row["read_error"] = str(exc)[:240]
                unread.append(row["id"])
    if unread:
        response["warnings"].append("Could not read " + ", ".join(unread) + ". Their search snippets were excluded.")
    if truncated:
        response["warnings"].append("Extraction reached its limit for " + ", ".join(truncated) + ".")
    if shortened:
        response["warnings"].append("Selected passages were used for " + ", ".join(shortened) + ".")
    if sources:
        response["answer"] = excerpts(query, sources)
        if config.ai_provider != "none" and allow_model:
            try:
                authorize_model()
                response["answer"] = ai.synthesize(query, sources, config,
                    authorize=authorize_model if private_resources else None)
            except (ai.ModelError, PipelineError) as exc:
                response["warnings"].append(str(exc) + ". Showing source excerpts instead.")
        elif config.ai_provider == "none" and allow_model:
            response["warnings"].append("No AI model is connected. These are source excerpts, selected without a language model.")
    else:
        response["answer"] = {"text":"The sources could not be read, so Appa has no grounded answer for this search.",
                               "claims":[], "citations":[], "mode":"unavailable", "evidence_basis":"none"}
    response["elapsed_ms"] = round((time.monotonic() - start) * 1000)
    return response


def execute_search(query: str, mode: str, limit: int, config) -> dict:
    if mode not in ("web", "answer"):
        raise ValueError("Choose web or answer mode")
    response = execute_discover(query, limit, config)
    if mode == "answer" and response["results"]:
        return execute_answer(response, automatic_ids(response, config), config)
    return response
