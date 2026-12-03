"""Start a local Appa research service for its owning desktop process."""
import json
from pathlib import Path
import secrets
import sys
import threading

# Isolated Python mode deliberately omits the invoking script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from engine.browser_proxy import BrowserProxy
from engine.appa import path_threats, phish_hosts, threat_dns
from engine.config import Config
from engine.appa.net_lists import start_peer_refresh
from server import AppaServer


def startup():
    raw = sys.stdin.buffer.readline(16385)
    if len(raw) > 16384 or not raw.endswith(b"\n"):
        raise ValueError("Invalid launcher request")
    args = json.loads(raw)
    if not isinstance(args, dict) or set(args) != {"profile", "site_profile", "state_dir", "smoke"}:
        raise ValueError("Invalid launcher fields")
    if type(args["smoke"]) is not bool or not all(isinstance(args[k], str) for k in ("profile", "site_profile", "state_dir")):
        raise ValueError("Invalid launcher data")
    profile = Path(args["profile"])
    state = Path(args["state_dir"])
    root = profile.parent
    expected_state = (root if args["site_profile"] else profile) / "state"
    if (not profile.is_absolute() or not profile.is_dir() or not profile.name.startswith("run-")
            or state != expected_state or (args["site_profile"] and Path(args["site_profile"]) != root / "sites" / "personal")
            or (args["smoke"] and args["site_profile"])):
        raise ValueError("Unexpected launcher directories")
    # No private folder, AI endpoint, provider key or shell environment is inherited by Config().
    owner = secrets.token_urlsafe(48)
    config = Config(host="127.0.0.1", port=0, allowed_hosts=("127.0.0.1",),
                    state_dir=str(state), access_token=owner, session_ttl=60 * 60 * 24 * 7)
    service = AppaServer(("127.0.0.1", 0), config, serve_static=False)
    threat_dns.enable_desktop_proxy_fallback()
    path_threats.configure(state / path_threats.FILE_NAME, writer=True, prefetch=not args["smoke"])
    peer_stop = start_peer_refresh(profile, state)
    host_stop = phish_hosts.start(state)
    worker = None
    try:
        paired = service.authority.pair(owner, owner, "Appa desktop", "search")
        service.native_browser_session_id = paired["session"]["session_id"]
        service.browser_proxy = BrowserProxy()
        proxy = service.browser_proxy.info()
        worker = threading.Thread(target=service.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        worker.start()
        reply = dict(args, protocol=3, url="", origin=f"http://127.0.0.1:{service.server_port}",
                     session_token=paired["token"], csrf_token=paired["csrf_token"],
                     proxy_url=proxy["proxy_url"], proxy_username=proxy["proxy_username"],
                     proxy_password=proxy["proxy_password"])
        print(json.dumps(reply, separators=(",", ":")), flush=True)
        sys.stdin.buffer.read(1)
    finally:
        host_stop.set()
        peer_stop.set()
        if worker and worker.is_alive():
            service.shutdown()
            worker.join(3)
        service.server_close()


if __name__ == "__main__":
    try:
        startup()
    except (Exception, KeyboardInterrupt):
        # Child stdout is an exclusive bootstrap channel. Never print credentials.
        sys.exit(1)
