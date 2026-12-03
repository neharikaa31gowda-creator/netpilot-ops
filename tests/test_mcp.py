"""Tests for the NetPilot Ops Center MCP server (app.mcp_server).

The token env var must be set BEFORE importing app.mcp_server, so it is
set at the top of this module. Tests call handle_mcp_request directly
with dicts and inspect the returned Response (.body / .status_code /
.headers); they do not depend on main.py.
"""
import json
import os

os.environ["NETPILOT_OPS_MCP_TOKEN"] = "test-token-123"

import pytest

from app.mcp_server import execute_tool, handle_mcp_request, self_test

AUTH = "Bearer test-token-123"
WRONG_AUTH = "Bearer wrong-token"


def _body(response):
    return json.loads(response.body.decode("utf-8"))


def _initialize_payload(req_id="1"):
    return {"jsonrpc": "2.0", "id": req_id, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                       "clientInfo": {"name": "test", "version": "0.1.0"}}}


def _call_payload(tool, arguments=None, req_id="2"):
    return {"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments or {}}}


# ---------------------------------------------------------------- initialize

@pytest.mark.asyncio
async def test_initialize_returns_protocol_and_echoes_session_id():
    session_id = "test-session-abc-123"
    resp = await handle_mcp_request(_initialize_payload(), auth_header=AUTH,
                                    session_id=session_id)
    assert resp.status_code == 200
    body = _body(resp)
    assert body["result"]["protocolVersion"] == "2024-11-05"
    assert body["result"]["serverInfo"]["name"] == "netpilot-ops"
    assert body["result"]["capabilities"] == {"tools": {}}
    # The client's session id is echoed in the response header.
    assert resp.headers["Mcp-Session-Id"] == session_id


@pytest.mark.asyncio
async def test_initialize_generates_session_id_when_none_given():
    resp = await handle_mcp_request(_initialize_payload(), auth_header=AUTH)
    assert resp.status_code == 200
    assert resp.headers.get("Mcp-Session-Id")


# ------------------------------------------------------- notifications/ping

@pytest.mark.asyncio
async def test_notifications_initialized_returns_202_empty():
    resp = await handle_mcp_request(
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        auth_header=AUTH)
    assert resp.status_code == 202
    assert resp.body == b""


@pytest.mark.asyncio
async def test_ping_returns_empty_result():
    resp = await handle_mcp_request(
        {"jsonrpc": "2.0", "id": "p1", "method": "ping"}, auth_header=AUTH)
    assert resp.status_code == 200
    assert _body(resp)["result"] == {}


# ------------------------------------------------------------- tools/list

@pytest.mark.asyncio
async def test_tools_list_returns_all_eight_tools():
    resp = await handle_mcp_request(
        {"jsonrpc": "2.0", "id": "l1", "method": "tools/list"},
        auth_header=AUTH)
    assert resp.status_code == 200
    names = [t["name"] for t in _body(resp)["result"]["tools"]]
    assert names == ["list_topology", "get_device", "get_rib", "run_probe",
                     "list_alerts", "generate_config", "list_flows",
                     "get_lab_status"]


# ------------------------------------------------------------- tools/call

@pytest.mark.asyncio
async def test_tools_call_list_topology_contains_core_1():
    resp = await handle_mcp_request(_call_payload("list_topology"),
                                    auth_header=AUTH)
    assert resp.status_code == 200
    result = _body(resp)["result"]
    assert result["isError"] is False
    data = json.loads(result["content"][0]["text"])
    assert "core-1" in result["content"][0]["text"]
    assert data["nodes"]
    assert any(n["name"] == "core-1" for n in data["nodes"])
    assert data["links"]


@pytest.mark.asyncio
async def test_tools_call_get_rib_r2_contains_summary_prefix():
    resp = await handle_mcp_request(
        _call_payload("get_rib", {"router": "R2"}), auth_header=AUTH)
    result = _body(resp)["result"]
    assert result["isError"] is False
    data = json.loads(result["content"][0]["text"])
    prefixes = [r["prefix"] for r in data["routes"]]
    assert "192.168.0.0/19" in prefixes


@pytest.mark.asyncio
async def test_tools_call_run_probe_tcp_refused_is_real_measurement():
    # Nothing listens on 127.0.0.1:59998, so a real TCP connect must fail.
    resp = await handle_mcp_request(
        _call_payload("run_probe", {"host": "127.0.0.1", "kind": "tcp",
                                    "port": 59998}),
        auth_header=AUTH)
    result = _body(resp)["result"]
    assert result["isError"] is False
    data = json.loads(result["content"][0]["text"])
    assert data["ok"] is False
    assert data["host"] == "127.0.0.1"


@pytest.mark.asyncio
async def test_tools_call_unknown_tool_returns_is_error():
    resp = await handle_mcp_request(
        _call_payload("no_such_tool", {}), auth_header=AUTH)
    assert resp.status_code == 200
    result = _body(resp)["result"]
    assert result["isError"] is True
    assert "Unknown tool" in result["content"][0]["text"]


@pytest.mark.asyncio
async def test_tools_call_unknown_device_returns_is_error():
    resp = await handle_mcp_request(
        _call_payload("get_device", {"device_id": "R99"}), auth_header=AUTH)
    result = _body(resp)["result"]
    assert result["isError"] is True


@pytest.mark.asyncio
async def test_execute_tool_unknown_raises_value_error():
    with pytest.raises(ValueError, match="Unknown tool"):
        await execute_tool("no_such_tool", {})


@pytest.mark.asyncio
async def test_tools_call_get_lab_status_fields():
    resp = await handle_mcp_request(_call_payload("get_lab_status"),
                                    auth_header=AUTH)
    result = _body(resp)["result"]
    assert result["isError"] is False
    data = json.loads(result["content"][0]["text"])
    assert data["service"] == "netpilot-ops"
    assert data["routers"] == 6
    assert data["links_total"] == 17
    assert data["links_up"] == 17
    assert isinstance(data["active_alerts"], int)
    assert isinstance(data["targets"], int)
    assert data["simulated"] is True


# --------------------------------------------------------------------- auth

@pytest.mark.asyncio
async def test_unauthenticated_request_returns_401():
    resp = await handle_mcp_request(_initialize_payload())
    assert resp.status_code == 401
    assert _body(resp)["error"]["code"] == -32001


@pytest.mark.asyncio
async def test_wrong_token_returns_401():
    resp = await handle_mcp_request(_initialize_payload(),
                                    auth_header=WRONG_AUTH)
    assert resp.status_code == 401
    assert _body(resp)["error"]["code"] == -32001


# ------------------------------------------------- errors / malformed input

@pytest.mark.asyncio
async def test_unknown_method_returns_method_not_found():
    resp = await handle_mcp_request(
        {"jsonrpc": "2.0", "id": "x", "method": "resources/list"},
        auth_header=AUTH)
    assert _body(resp)["error"]["code"] == -32601


@pytest.mark.asyncio
async def test_malformed_payload_returns_invalid_request():
    resp = await handle_mcp_request({"jsonrpc": "2.0", "id": "x"},
                                    auth_header=AUTH)
    assert _body(resp)["error"]["code"] == -32600
    resp = await handle_mcp_request("not a dict", auth_header=AUTH)
    assert _body(resp)["error"]["code"] == -32600


# ---------------------------------------------------------------------- SSE

@pytest.mark.asyncio
async def test_sse_initialize_returns_event_stream():
    resp = await handle_mcp_request(
        _initialize_payload(), accept="text/event-stream", auth_header=AUTH)
    assert resp.media_type == "text/event-stream"
    text = resp.body.decode("utf-8")
    data_line = next(line for line in text.splitlines()
                     if line.startswith("data: "))
    body = json.loads(data_line[len("data: "):])
    assert body["result"]["protocolVersion"] == "2024-11-05"
    assert body["result"]["serverInfo"]["name"] == "netpilot-ops"
    assert resp.headers.get("Mcp-Session-Id")


# ----------------------------------------------------------------- self-test

@pytest.mark.asyncio
async def test_self_test_ok_and_eight_tools():
    result = await self_test()
    assert result["ok"] is True
    assert result["tools"] == 8
    assert result["error"] is None
    assert result["server"]["serverInfo"]["name"] == "netpilot-ops"
