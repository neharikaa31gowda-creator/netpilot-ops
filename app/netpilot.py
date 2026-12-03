"""NetPilot integration for NetPilot Ops Center.

IMPORTANT — the integration runs in ONE direction only, verified against
the real NetPilot account (Plus plan):

* NetPilot exposes NO API key/token and NO MCP endpoint of its own on
  this plan. External-agent access (ChatGPT/Claude/Muse connectors) is
  a Pro/Max feature.
* What DOES exist is the opposite direction: NetPilot's chat has
  Options > Connectors > "Add connector", which lets NetPilot's agent
  read from YOUR external MCP servers (fields: Provider, Label,
  Server URL, API token).

So this app exposes its own MCP server (see app/mcp_server.py) at
POST /mcp, and this module only holds:
* the honest integration note shown on the NetPilot page,
* the connector setup steps for pasting into NetPilot,
* the topology export (plain-English prompt + JSON) for NetPilot chat,
* small helpers (token masking, status shaping) for the API.

There is intentionally NO client that calls a NetPilot MCP endpoint —
no such endpoint exists for this plan, and faking one would be a lie.
"""

INTEGRATION_NOTE = (
    "NetPilot does not expose an API key or an MCP endpoint on the Plus "
    "plan, so this app cannot call NetPilot. The integration runs the "
    "other way: add this app as a connector inside NetPilot "
    "(chat > Options > Connectors > Add connector) using the MCP URL and "
    "API token below, and NetPilot's agent can then read this app's "
    "topology, RIBs, probes, configs and alerts."
)

CONNECTOR_STEPS = [
    "In NetPilot chat, open Options > Connectors > Add connector.",
    "Provider: choose any (e.g. NetBox) — the label is yours to pick.",
    "Label: NetPilot Ops Center.",
    "Server URL: paste the MCP URL shown below (this app's public URL + /mcp).",
    "API token: paste the token shown below (reveal it first).",
    "Save, then ask NetPilot's agent about this network — it will query this app's MCP tools.",
]

TOKEN_ENV_VAR = "NETPILOT_OPS_MCP_TOKEN"


def mask_token(token: str | None) -> str:
    """Mask an MCP token for display, e.g. 'abcd••••••••wxyz'."""
    if not token:
        return "—"
    if len(token) <= 8:
        return "•" * max(len(token) - 2, 0) + token[-2:]
    return token[:4] + "•" * 8 + token[-4:]


def integration_status(mcp_url: str, token_configured: bool,
                       token_preview: str, self_test: dict) -> dict:
    """Shape the NetPilot status payload served by the API."""
    return {
        "direction": "netpilot-connects-to-us",
        "note": INTEGRATION_NOTE,
        "steps": CONNECTOR_STEPS,
        "mcp_url": mcp_url,
        "token_configured": token_configured,
        "token_preview": token_preview,
        "self_test": self_test,
    }


def export_prompt(topology: dict) -> dict:
    """Build a plain-English prompt for pasting into app.netpilot.io.

    Describes the digital twin from ``topology`` (nodes, links, ASes,
    OSPF areas, vendors) and asks NetPilot to build that lab. Pure
    function — no network. Returns ``{"prompt": str, "topology": dict}``.
    """
    nodes = topology.get("nodes", []) or []
    links = topology.get("links", []) or []

    ases = sorted({n.get("as") for n in nodes if n.get("as") is not None})
    areas = sorted({
        area
        for n in nodes
        for area in (n.get("ospf_areas") or [])
    })
    vendors = sorted({n.get("vendor") for n in nodes if n.get("vendor")})

    node_lines = []
    for n in nodes:
        parts = [f"{n.get('name', n.get('id', '?'))} ({n.get('type', 'node')})"]
        if n.get("vendor"):
            parts.append(f"vendor {n['vendor']}")
            if n.get("model"):
                parts.append(n["model"])
        if n.get("as") is not None:
            parts.append(f"AS {n['as']}")
        if n.get("ospf_areas"):
            parts.append(
                "OSPF area(s) " + ", ".join(str(a) for a in n["ospf_areas"]))
        if n.get("router_id"):
            parts.append(f"router-id {n['router_id']}")
        if n.get("mgmt_ip"):
            parts.append(f"management IP {n['mgmt_ip']}")
        node_lines.append("- " + ", ".join(parts))

    link_lines = []
    for link in links:
        a = link.get("a", "?")
        b = link.get("b", "?")
        desc = f"- {a} <-> {b}"
        if link.get("network"):
            desc += f" on {link['network']}"
        if link.get("kind"):
            desc += f" ({link['kind']})"
        if link.get("cost") is not None:
            desc += f", OSPF cost {link['cost']}"
        link_lines.append(desc)

    lines = [
        "Please build the following network lab in NetPilot, matching this "
        "topology exactly:",
        "",
        "Nodes:",
        *(node_lines or ["- (no nodes defined)"]),
        "",
        "Links:",
        *(link_lines or ["- (no links defined)"]),
        "",
    ]
    if ases:
        lines.append(
            "Autonomous systems: " + ", ".join(f"AS {a}" for a in ases) + ".")
    if areas:
        lines.append(
            "OSPF areas in use: " + ", ".join(str(a) for a in areas) + ".")
    if vendors:
        lines.append("Vendors: " + ", ".join(vendors) + ".")
    lines += [
        "",
        "Configure iBGP within each AS and eBGP between ASes, enable OSPF "
        "in the areas listed above, and assign the interface addresses "
        "shown in the topology. Confirm each device's configuration and "
        "report any device or feature NetPilot cannot provision, rather "
        "than substituting a different topology.",
    ]
    return {"prompt": "\n".join(lines), "topology": topology}
