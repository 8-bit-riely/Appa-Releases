"""Reduce each worker's configuration to its requested capability set."""
from dataclasses import asdict


def model_evidence_resources(snapshot, source_ids):
    """Preserve the query's private origin independently of selected page URLs.

    Private SearXNG returns public pages, but its query was entrusted only to
    that search recipient. A public row (or an empty selection) must not erase
    that boundary. Row provenance also covers older snapshots without the
    top-level connector marker.
    """
    selected = set(source_ids)
    resources = set()
    origin = snapshot.get("connector_id", "public")
    if isinstance(origin, str) and (origin.startswith("files:") or origin == "searxng:private"):
        resources.add(origin)
    for row in snapshot.get("results", []):
        connector = row.get("connector_id", "public")
        if connector == "searxng:private" or (isinstance(connector, str)
                and connector.startswith("files:") and row.get("id") in selected):
            resources.add(connector)
    return tuple(sorted(resources))


def configuration(config, packet):
    value = asdict(config)
    operation = packet.get("operation")
    connector = packet.get("connector_id", "public")
    discover = operation in ("search", "discover") and connector == "public"
    private_disclosure = (operation == "answer" and model_evidence_resources(
        packet.get("snapshot", {}), packet.get("source_ids", [])))
    # A private answer receives model credentials only after an explicit server
    # decision and delegation. Omitted allow_model must not turn into consent.
    model_allowed = (packet.get("allow_model") is True and bool(packet.get("authority_context"))
                     if private_disclosure else packet.get("allow_model", True) is True)
    model = (config.ai_provider in ("ollama", "openai-compatible")
             and (operation == "answer" or operation == "search" and packet.get("mode") == "answer")
             and model_allowed)
    resources = {connector} if isinstance(connector, str) and connector.startswith("files:") else set()
    if operation == "answer":
        selected = set(packet.get("source_ids", []))
        resources = {row.get("connector_id", "") for row in packet.get("snapshot", {}).get("results", []) if row.get("id") in selected}
    value["private_roots"] = [(alias, root) for alias, root in config.private_roots if "files:" + alias in resources]
    value["private_root_identities"] = [(alias, root, identity) for alias, root, identity
                                        in config.private_root_identities if "files:" + alias in resources]
    value["access_token"] = ""
    # Proxy authentication admits inbound requests to the server; no worker
    # operation needs that authority or the server's trusted peer identities.
    value["trusted_proxy_token"] = ""
    value["trusted_proxy_addresses"] = ()
    value["public_origin"] = ""
    value["allowed_hosts"] = ("127.0.0.1",)
    value["brave_key"] = config.brave_key if discover and config.provider == "brave" else ""
    value["mojeek_key"] = config.mojeek_key if discover and config.provider == "mojeek" else ""
    value["searx_url"] = config.searx_url if discover and config.provider == "searxng" else ""
    private_search = operation == "discover" and connector == "searxng:private"
    value["trusted_searx_url"] = config.trusted_searx_url if private_search else ""
    if not private_search:
        value.update(trusted_searx_ca_file="", trusted_searx_ca_sha256="")
    value["ai_key"] = config.ai_key if model else ""
    if not model:
        value.update(ai_ca_file="", ai_ca_sha256="", ai_key_ca_sha256="")
    if not model:
        value.update(ai_provider="none", ai_model="", ai_url="", ai_key="")
    if not (operation == "discover" and resources):
        value["state_dir"] = ""
    return value
