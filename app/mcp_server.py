"""MCP server for NetPilot Ops Center (Streamable HTTP, transport-agnostic).

NetPilot exposes no API key or MCP endpoint on the user's Plus plan, so
the direction is reversed: *this* app exposes an MCP server that
NetPilot's agent connects TO (NetPilot Options > Connectors >
Add connector, with this server's URL + bearer token).

Every tool returns real data computed by the existing app modules
(topology, routing, probing, alerts, configs, flows); nothing is
faked. ``run_probe`` executes a REAL probe via ``app.probing``.

The FastAPI route that serves this handler over HTTP is wired by the
coordinator in ``main.py``; this module is transport-agnostic and can
be tested in-process via :func:`handle_mcp_request`.
"""

import asyncio
import json
import logging
import os
import secrets
import uuid

from fastapi import Response
from fastapi.responses import JSONResponse

from app import alerts as alerts_mod
from app.alerts import list_alerts as _db_list_alerts
from app.configs import render_config
from app.database import SessionLocal, init_db
from app.flows import flows_summary
from app.models import Alert, Target  # noqa: F401  (register models)
from app.probing import run_dns, run_ping, run_tcp_check
from app.routing import compute_rib
from app.topology import LINKS, NODES, get_node, link_is_up, routers, topology_snapshot

logger = logging.getLogger(__name__)

__all__ = [
    "TOOLS",
    "MCP_TOKEN",
    "execute_tool",
    "get_mcp_token",
    "handle_mcp_request",
    "self_test",
    "verify_bearer",
]

# ---------------------------------------------------------------------------
# Token auth
# ---------------------------------------------------------------------------

MCP_TOKEN = None  # module-level cache for the generated ephemeral token


def get_mcp_token() -> str:
    """Return the MCP bearer token.

    Uses ``NETPILOT_OPS_MCP_TOKEN`` when set; otherwise generates one
    ephemeral token once per process and logs a warning telling the
    operator to set the env var to fix it.
    """
    global MCP_TOKEN
    env_token = os.environ.get("NETPILOT_OPS_MCP_TOKEN")
    if env_token:
        return env_token
    if MCP_TOKEN is None:
        MCP_TOKEN = secrets.token_urlsafe(32)
        logger.warning(
            "NETPILOT_OPS_MCP_TOKEN is not set; using an ephemeral "
            "generated MCP token (it changes on every restart). Set "
            "NETPILOT_OPS_MCP_TOKEN to a fixed value to keep NetPilot "
            "connected."
        )
    return MCP_TOKEN


def verify_bearer(auth_header: str | None) -> bool:
    """True only if the header is exactly ``Bearer <get_mcp_token()>``."""
    if not auth_header or not isinstance(auth_header, str):
        return False
    return auth_header == f"Bearer {get_mcp_token()}"


# ---------------------------------------------------------------------------
# Tool definitions
# ---------------------------------------------------------------------------

TOOLS = [
    {
        "name": "list_topology",
        "description": (
            "Return the digital-twin network topology snapshot: all nodes "
            "(routers, switches, firewall, hosts), links with live up/down "
            "state, originated prefixes, the OSPF area summary and BGP "
            "sessions. The twin is simulated data, labelled as such."
        ),
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "get_device",
        "description": (
            "Return one twin node's full details by device id (e.g. 'R1') "
            "or name (e.g. 'core-1')."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": {
                    "type": "string",
                    "description": "Node id (e.g. 'R1') or name (e.g. 'core-1').",
                },
            },
            "required": ["device_id"],
        },
    },
    {
        "name": "get_rib",
        "description": (
            "Return the computed Routing Information Base (RIB) for a "
            "router, from the real OSPF Dijkstra + BGP best-path engine."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "router": {
                    "type": "string",
                    "description": "Router id, e.g. 'R2'.",
                },
            },
            "required": ["router"],
        },
    },
    {
        "name": "run_probe",
        "description": (
            "Run a REAL live probe against a host: 'ping' (system ping, "
            "real RTTs), 'tcp' (real TCP connect, default port 80) or "
            "'dns' (real resolver lookup). Returns the measured result, "
            "never invented data."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Hostname or IP to probe.",
                },
                "kind": {
                    "type": "string",
                    "enum": ["ping", "tcp", "dns"],
                    "description": "Probe kind; default 'ping'.",
                },
                "port": {
                    "type": "integer",
                    "description": "TCP port for kind 'tcp'; default 80.",
                },
            },
            "required": ["host"],
        },
    },
    {
        "name": "list_alerts",
        "description": (
            "List alerts recorded in the database, newest first, "
            "optionally filtered by status ('active', 'acknowledged' or "
            "'resolved'). Alerts are only ever created from real probe "
            "samples, link changes or BGP flaps."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "description": "Optional status filter.",
                },
            },
            "required": [],
        },
    },
    {
        "name": "generate_config",
        "description": (
            "Render a router's startup config in a vendor's native syntax "
            "('cisco', 'arista', 'juniper' or 'nokia'), generated from the "
            "real twin data."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {
                    "type": "string",
                    "description": "Router id, e.g. 'R1'.",
                },
                "vendor": {
                    "type": "string",
                    "description": "Vendor syntax: cisco, arista, juniper or nokia.",
                },
            },
            "required": ["device", "vendor"],
        },
    },
    {
        "name": "list_flows",
        "description": (
            "Return simulated traffic-flow analytics for the twin "
            "(top talkers, protocol breakdown, bandwidth series). "
            "SIMULATED data, labelled as such in the result."
        ),
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "get_lab_status",
        "description": (
            "Live status of the NetPilot Ops Center service, computed now: "
            "router/link counts from the twin, active-alert and target "
            "counts from the database."
        ),
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
]

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _alert_to_dict(alert: Alert) -> dict:
    """Serialise an Alert row to a JSON-safe dict."""
    return {
        "id": alert.id,
        "rule": alert.rule,
        "severity": alert.severity,
        "message": alert.message,
        "source": alert.source,
        "status": alert.status,
        "created_at": alert.created_at.isoformat() if alert.created_at else None,
        "resolved_at": alert.resolved_at.isoformat() if alert.resolved_at else None,
    }


def _require(arguments: dict, field: str) -> str:
    """Return a required string argument, or raise ValueError."""
    value = arguments.get(field)
    if value is None or (isinstance(value, str) and not value.strip()):
        raise ValueError(f"Missing required argument: {field}")
    return value


# ---------------------------------------------------------------------------
# Tool implementations
# ---------------------------------------------------------------------------


async def execute_tool(name: str, arguments: dict) -> dict:
    """Dispatch one tool call and return a plain JSON-serialisable dict.

    Raises ValueError for unknown tools and for bad/missing arguments;
    the caller turns that into an MCP ``isError`` tool result.
    """
    arguments = arguments or {}
    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be an object")

    if name == "list_topology":
        return topology_snapshot()

    if name == "get_device":
        device_id = _require(arguments, "device_id")
        node = get_node(device_id)
        if node is None:
            # Also accept the human-readable node name (e.g. 'core-1').
            node = next((n for n in NODES if n.get("name") == device_id), None)
        if node is None:
            raise ValueError(f"Unknown device: {device_id!r}")
        return dict(node)

    if name == "get_rib":
        router = _require(arguments, "router")
        # compute_rib raises ValueError for an unknown router.
        return {"router": router, "routes": compute_rib(router)}

    if name == "run_probe":
        host = _require(arguments, "host")
        kind = (arguments.get("kind") or "ping").lower()
        if kind not in ("ping", "tcp", "dns"):
            raise ValueError(
                f"Unsupported probe kind: {kind!r}; use 'ping', 'tcp' or 'dns'"
            )
        port = arguments.get("port")
        if kind == "tcp":
            if port is None:
                port = 80
            try:
                port = int(port)
            except (TypeError, ValueError):
                raise ValueError(f"Invalid port: {port!r}")
            # Real TCP connect, run off the event loop (blocking socket).
            detail = await asyncio.to_thread(run_tcp_check, host, port)
        elif kind == "dns":
            detail = await asyncio.to_thread(run_dns, host)
        else:
            detail = await asyncio.to_thread(run_ping, host)
        return {"host": host, "kind": kind, "port": port, **detail}

    if name == "list_alerts":
        status = arguments.get("status")
        init_db()
        db = SessionLocal()
        try:
            rows = _db_list_alerts(db, status=status)
            alert_dicts = [_alert_to_dict(a) for a in rows]
        finally:
            db.close()
        return {"alerts": alert_dicts, "count": len(alert_dicts), "status": status}

    if name == "generate_config":
        device = _require(arguments, "device")
        vendor = _require(arguments, "vendor")
        # render_config raises ValueError for unknown device/vendor.
        config = render_config(device, vendor)
        return {"device": device, "vendor": vendor, "config": config}

    if name == "list_flows":
        return flows_summary()

    if name == "get_lab_status":
        init_db()
        db = SessionLocal()
        try:
            active_alerts = db.query(Alert).filter(Alert.status == "active").count()
            targets = db.query(Target).count()
        finally:
            db.close()
        links = topology_snapshot()["links"]
        return {
            "service": "netpilot-ops",
            "routers": len(routers()),
            "links_up": sum(1 for l in links if l.get("up")),
            "links_total": len(LINKS),
            "active_alerts": active_alerts,
            "targets": targets,
            "simulated": True,
        }

    raise ValueError(f"Unknown tool: {name}")


# ---------------------------------------------------------------------------
# JSON-RPC 2.0 surface
# ---------------------------------------------------------------------------

_PROTOCOL_VERSION = "2024-11-05"
_SERVER_INFO = {"name": "netpilot-ops", "version": "0.1.0"}


def _respond(response: dict, accept: str, session_id: str | None,
             status_code: int = 200) -> Response:
    """Serialise a JSON-RPC response as JSON or SSE, with session header."""
    headers = {}
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    if "text/event-stream" in (accept or ""):
        body = f"event: message\ndata: {json.dumps(response)}\n\n"
        return Response(content=body, media_type="text/event-stream",
                        headers=headers, status_code=status_code)
    return JSONResponse(content=response, headers=headers,
                        status_code=status_code)


def _error_response(req_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id,
            "error": {"code": code, "message": message}}


def _result_response(req_id, result) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


async def handle_mcp_request(payload: dict, accept: str = "application/json",
                             auth_header: str | None = None,
                             session_id: str | None = None) -> Response:
    """Handle one MCP (JSON-RPC 2.0) request; never raises for bad input.

    ``session_id`` is the incoming ``mcp-session-id`` header value when
    the HTTP route has one; it is echoed back in the ``Mcp-Session-Id``
    response header, or generated fresh on ``initialize``.
    """
    req_id = payload.get("id") if isinstance(payload, dict) else None
    try:
        # Resolve the session id: explicit arg first, then a session id
        # carried inside the payload (tolerated for non-standard clients).
        if session_id is None and isinstance(payload, dict):
            maybe = payload.get("mcp-session-id")
            if isinstance(maybe, str) and maybe:
                session_id = maybe

        # Auth FIRST.
        if not verify_bearer(auth_header):
            return _respond(
                _error_response(req_id, -32001,
                                "Unauthorized: missing or invalid MCP bearer token"),
                accept, session_id, status_code=401)

        # Malformed payload (not a dict / missing "method").
        if not isinstance(payload, dict) or not payload.get("method"):
            return _respond(_error_response(req_id, -32600, "Invalid Request"),
                            accept, session_id)

        method = payload["method"]

        # Notifications carry no "id" and get no JSON-RPC response.
        if method.startswith("notifications/"):
            return Response(content="", status_code=202,
                            headers={"Mcp-Session-Id": session_id} if session_id else {})

        if method == "initialize":
            if not session_id:
                session_id = uuid.uuid4().hex
            return _respond(_result_response(req_id, {
                "protocolVersion": _PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": dict(_SERVER_INFO),
            }), accept, session_id)

        if method == "ping":
            return _respond(_result_response(req_id, {}), accept, session_id)

        if method == "tools/list":
            return _respond(_result_response(req_id, {"tools": TOOLS}),
                            accept, session_id)

        if method == "tools/call":
            params = payload.get("params") or {}
            if not isinstance(params, dict):
                return _respond(
                    _error_response(req_id, -32602, "Invalid params: expected an object"),
                    accept, session_id)
            tool_name = params.get("name")
            tool_args = params.get("arguments") or {}
            try:
                result = await execute_tool(tool_name, tool_args)
            except ValueError as exc:
                # Tool-level failure: MCP convention is a result with
                # isError true, not a protocol error.
                return _respond(_result_response(req_id, {
                    "content": [{"type": "text",
                                 "text": json.dumps({"error": str(exc),
                                                     "code": -32602})}],
                    "isError": True,
                }), accept, session_id)
            return _respond(_result_response(req_id, {
                "content": [{"type": "text", "text": json.dumps(result)}],
                "isError": False,
            }), accept, session_id)

        return _respond(_error_response(req_id, -32601, "Method not found"),
                        accept, session_id)
    except Exception as exc:  # catch-all: never raise for client input
        logger.exception("MCP handler internal error: %s", exc)
        return _respond(_error_response(req_id, -32603,
                                        f"Internal error: {exc}"),
                        accept, session_id)


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

async def self_test() -> dict:
    """In-process health check of our own MCP server.

    Runs an ``initialize`` followed by ``tools/list`` through the real
    handler with the real bearer token.
    """
    auth = f"Bearer {get_mcp_token()}"
    server = None
    error = None
    tools = 0
    try:
        init_resp = await handle_mcp_request(
            {"jsonrpc": "2.0", "id": "self-test-init", "method": "initialize",
             "params": {"protocolVersion": _PROTOCOL_VERSION,
                        "capabilities": {}, "clientInfo": {"name": "self-test",
                                                           "version": "0.1.0"}}},
            auth_header=auth)
        init_body = json.loads(init_resp.body.decode("utf-8"))
        if init_resp.status_code != 200 or "error" in init_body:
            error = (init_body.get("error") or {}).get("message") or (
                f"initialize returned HTTP {init_resp.status_code}")
            return {"ok": False, "tools": 0, "error": error, "server": None}
        server = init_body.get("result")

        list_resp = await handle_mcp_request(
            {"jsonrpc": "2.0", "id": "self-test-list", "method": "tools/list"},
            auth_header=auth)
        list_body = json.loads(list_resp.body.decode("utf-8"))
        if list_resp.status_code != 200 or "error" in list_body:
            error = (list_body.get("error") or {}).get("message") or (
                f"tools/list returned HTTP {list_resp.status_code}")
            return {"ok": False, "tools": 0, "error": error, "server": server}
        tools = len((list_body.get("result") or {}).get("tools") or [])
        return {"ok": tools == len(TOOLS), "tools": tools,
                "error": None if tools == len(TOOLS) else
                f"expected {len(TOOLS)} tools, got {tools}",
                "server": server}
    except Exception as exc:  # pragma: no cover - defensive
        return {"ok": False, "tools": tools, "error": str(exc), "server": server}
