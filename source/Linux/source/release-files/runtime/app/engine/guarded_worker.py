"""One isolated public-research operation. Never import this into the server."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from engine.appa.public import enable_network_guard
from engine.config import DISCOVERY_RESULTS
from engine import appa_read, providers


def main():
    try:
        from engine.appa.worker_limits import apply_worker_limits
        apply_worker_limits()
        request = sys.stdin.read(16385)
        if len(request) > 16384:
            raise ValueError("The source request exceeded its input limit")
        try:
            data = json.loads(request)
        except (ValueError, UnicodeError) as exc:
            raise ValueError("The source request must contain valid JSON") from exc
        if not isinstance(data, dict):
            raise ValueError("The source request must be an object")
        enable_network_guard()
        if data["operation"] == "search":
            result = providers.search(data["query"], data["config"], data.get("limit", DISCOVERY_RESULTS))
        elif data["operation"] == "read":
            result = appa_read.read(data["url"])
            result["evidence_scope"] = "fetched document"
            if result["document"].get("truncated"):
                result["extraction_warning"] = "The extracted text reached a display limit; the source receipt describes the fetched bytes."
        else:
            raise ValueError("Unsupported source operation")
        print(json.dumps({"ok":True, "result":result}, ensure_ascii=False))
    except Exception as exc:
        print(json.dumps({"ok":False, "error":str(exc)[:240] if isinstance(exc, ValueError) else "The public source could not be read"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
