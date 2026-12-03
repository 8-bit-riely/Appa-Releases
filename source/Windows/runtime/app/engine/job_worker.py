"""One killable service job; no request state survives its process."""
from pathlib import Path
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from engine.config import Config, DISCOVERY_RESULTS
from engine.pipeline import execute_search, execute_discover, execute_answer, read_source, require_worker_permission


def main():
    try:
        raw = sys.stdin.buffer.read(512 * 1024 + 1)
        if len(raw) > 512 * 1024:
            raise ValueError("The service job exceeds its input budget")
        request = json.loads(raw)
        if not isinstance(request, dict):
            raise ValueError("Use a structured service job")
        config = Config(**request.pop("_config")) if "_config" in request else Config.from_env()
        if "_phishing_cache" in request:
            from engine.appa import path_threats
            path_threats.configure(Path(request.pop("_phishing_cache")))
        if request["operation"] == "search":
            result = execute_search(request["query"], request.get("mode", "web"), request.get("limit", DISCOVERY_RESULTS), config)
        elif request["operation"] == "discover":
            connector = request.get("connector_id", "public")
            if connector == "public":
                result = execute_discover(request["query"], request.get("limit", DISCOVERY_RESULTS), config)
            else:
                recipient = "local" if connector.startswith("files:") else config.trusted_searx_url
                require_worker_permission(request.get("authority_context"), "search", connector, recipient)
                from engine.private_sources import discover_private
                result = discover_private(connector, request["query"], request.get("limit", DISCOVERY_RESULTS), config, index_key=request.get("_index_key"))
                result.setdefault("query", request["query"])
                result.setdefault("answer", None)
        elif request["operation"] == "answer":
            result = execute_answer(request["snapshot"], request["source_ids"], config, request.get("authority_context"), request.get("allow_model", True))
        elif request["operation"] == "private_read":
            require_worker_permission(request.get("authority_context"), "read", request["connector_id"], "local")
            from engine.private_sources import read_private
            result = read_private(request["connector_id"], request["resource_id"], config)
        elif request["operation"] == "read":
            result = read_source(request["url"], config)
        else:
            raise ValueError("Unsupported operation")
        print(json.dumps({"ok":True, "result":result}, ensure_ascii=False))
    except (ValueError, TypeError, KeyError, OSError) as exc:
        print(json.dumps({"ok":False, "error":str(exc)[:300]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
