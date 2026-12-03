"""API integration tests for NetPilot Ops Center (FastAPI TestClient).

Uses a throwaway SQLite DB (DATABASE_URL set before importing app.main)
so the real data/netpilot_ops.db is never touched.
"""
import json
import os

os.environ["DATABASE_URL"] = "sqlite:////tmp/test_api_netpilot.db"
if os.path.exists("/tmp/test_api_netpilot.db"):
    os.remove("/tmp/test_api_netpilot.db")

import pytest
from fastapi.testclient import TestClient

from app.main import app

DEMO = {"username": "demo@netpilot-ops.app", "password": "demo1234"}


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def token(client):
    r = client.post("/api/auth/login", data=DEMO)
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.fixture(scope="module")
def auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_health_no_auth(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_login_wrong_password(client):
    r = client.post("/api/auth/login",
                    data={"username": DEMO["username"], "password": "wrong"})
    assert r.status_code == 401


def test_protected_requires_token(client):
    assert client.get("/api/topology").status_code == 401


def test_me(token, client):
    r = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200 and r.json()["email"] == DEMO["username"]


def test_topology(client, auth):
    r = client.get("/api/topology", headers=auth)
    assert r.status_code == 200
    data = r.json()
    assert len(data["nodes"]) == 14 and len(data["links"]) == 17
    assert data["simulated"] is True


def test_topology_link_toggle(client, auth):
    r = client.post("/api/topology/links/L1/toggle", json={"up": False}, headers=auth)
    assert r.status_code == 200 and r.json()["up"] is False
    r = client.post("/api/topology/links/L1/toggle", json={"up": True}, headers=auth)
    assert r.status_code == 200 and r.json()["up"] is True
    r = client.post("/api/topology/links/NOPE/toggle", json={"up": True}, headers=auth)
    assert r.status_code == 404


def test_ospf_and_bgp(client, auth):
    r = client.get("/api/routing/ospf", headers=auth)
    assert r.status_code == 200 and "0" in str(r.json().get("areas", {}))
    r = client.get("/api/routing/bgp", headers=auth)
    assert r.status_code == 200 and len(r.json()["routers"]) == 6


def test_rib_lookup_trace_cli(client, auth):
    r = client.get("/api/routing/rib/R2", headers=auth)
    assert r.status_code == 200
    prefixes = [x["prefix"] for x in r.json()["routes"]]
    assert "192.168.0.0/19" in prefixes
    r = client.post("/api/routing/lookup", json={"router": "R3", "dest": "192.168.10.10"}, headers=auth)
    assert r.status_code == 200 and r.json()["matched_prefix"] == "192.168.10.0/24"
    r = client.post("/api/routing/trace", json={"src": "H1", "dst": "H3"}, headers=auth)
    assert r.status_code == 200 and r.json()["reachable"] is True
    assert r.json()["hops"][0] == "H1" and r.json()["hops"][-1] == "H3"
    r = client.get("/api/routing/cli/R1?cmd=show%20ip%20route", headers=auth)
    assert r.status_code == 200 and "192.168" in r.json()["output"]
    r = client.get("/api/routing/cli/R1?cmd=bogus", headers=auth)
    assert r.status_code == 400


def test_targets_crud(client, auth):
    r = client.get("/api/probes/targets", headers=auth)
    assert r.status_code == 200 and len(r.json()["targets"]) >= 3  # seeded
    r = client.post("/api/probes/targets",
                    json={"name": "Localhost", "host": "127.0.0.1", "kind": "ping"},
                    headers=auth)
    assert r.status_code == 200
    tid = r.json()["id"]
    r = client.delete(f"/api/probes/targets/{tid}", headers=auth)
    assert r.status_code == 200


def test_probe_run_adhoc_tcp_closed_port(client, auth):
    # Real measurement: nothing listens on 127.0.0.1:59998, so ok must be False.
    r = client.post("/api/probes/run",
                    json={"host": "127.0.0.1", "kind": "tcp", "port": 59998},
                    headers=auth)
    assert r.status_code == 200 and r.json()["ok"] is False


def test_flows_simulated(client, auth):
    r = client.get("/api/flows", headers=auth)
    assert r.status_code == 200
    assert r.json()["simulated"] is True
    assert len(r.json()["top_talkers"]) > 0


def test_pcap_upload_sample(client, auth):
    with open("data/sample.pcap", "rb") as f:
        r = client.post("/api/pcap/upload", files={"file": ("sample.pcap", f)},
                        headers=auth)
    assert r.status_code == 200
    assert r.json()["packets"] >= 40
    assert any(q["name"] == "google.com" for q in r.json()["dns_queries"])
    r = client.get("/api/pcap/sample", headers=auth)
    assert r.status_code == 200 and len(r.content) > 1000


def test_configs(client, auth):
    r = client.get("/api/configs/devices", headers=auth)
    assert r.status_code == 200 and len(r.json()["devices"]) == 6
    for vendor in ("cisco", "arista", "juniper", "nokia"):
        r = client.get(f"/api/configs/R1?vendor={vendor}", headers=auth)
        assert r.status_code == 200 and "core-1" in r.json()["config"]
    r = client.get("/api/configs/R1?vendor=unknown", headers=auth)
    assert r.status_code == 404


def test_alerts_rules_and_flow(client, auth):
    r = client.get("/api/alerts/rules", headers=auth)
    assert r.status_code == 200 and "latency_high" in r.json()["rules"]
    r = client.get("/api/alerts", headers=auth)
    assert r.status_code == 200


def test_change_run_link_cost(client, auth):
    r = client.post("/api/changes/run",
                    json={"type": "link_cost", "params": {"link_id": "L2", "new_cost": 25}},
                    headers=auth)
    assert r.status_code == 200
    assert r.json()["verdict"] in ("PASS", "FAIL")
    assert "rib_diff" in r.json()["report"]
    # Restore baseline so later checks see the original twin.
    client.post("/api/changes/run",
                json={"type": "link_cost", "params": {"link_id": "L2", "new_cost": 20}},
                headers=auth)
    r = client.get("/api/changes", headers=auth)
    assert r.status_code == 200 and len(r.json()["reports"]) >= 1


def test_netpilot_status_direction(client, auth):
    # NetPilot exposes no API key / MCP endpoint on Plus: the integration
    # runs the other way — NetPilot connects to OUR MCP server.
    r = client.get("/api/netpilot/status", headers=auth)
    assert r.status_code == 200
    data = r.json()
    assert data["direction"] == "netpilot-connects-to-us"
    assert data["mcp_url"].endswith("/mcp")
    assert "does not expose an API key" in data["note"]
    assert data["self_test"]["ok"] is True
    assert data["self_test"]["tools"] == 8


def test_netpilot_test_and_tools_call(client, auth):
    r = client.post("/api/netpilot/test", headers=auth)
    assert r.status_code == 200 and r.json()["self_test"]["ok"] is True
    r = client.post("/api/netpilot/tools/call",
                    json={"tool": "list_topology", "arguments": {}},
                    headers=auth)
    assert r.status_code == 200
    result = r.json()["result"]
    text = result["content"][0]["text"]
    assert "core-1" in text
    r = client.post("/api/netpilot/tools/call",
                    json={"tool": "no_such_tool", "arguments": {}},
                    headers=auth)
    assert r.status_code == 200 and r.json()["result"]["isError"] is True


def test_netpilot_token_reveal(client, auth):
    r = client.get("/api/netpilot/token", headers=auth)
    assert r.status_code == 200
    assert isinstance(r.json()["token"], str) and len(r.json()["token"]) >= 8
    # Unauthenticated reveal must fail.
    assert client.get("/api/netpilot/token").status_code == 401


def test_netpilot_export(client, auth):
    r = client.post("/api/netpilot/export", headers=auth)
    assert r.status_code == 200
    assert "core-1" in r.json()["prompt"] and "65001" in r.json()["prompt"]


def test_labs_crud(client, auth):
    r = client.post("/api/netpilot/labs",
                    json={"name": "test-lab", "vendor": "cisco", "status": "planned"},
                    headers=auth)
    assert r.status_code == 200
    lid = r.json()["id"]
    r = client.get("/api/netpilot/labs", headers=auth)
    assert any(l["id"] == lid for l in r.json()["labs"])
    r = client.delete(f"/api/netpilot/labs/{lid}", headers=auth)
    assert r.status_code == 200


def test_frontend_served(client):
    r = client.get("/")
    assert r.status_code == 200 and "NetPilot" in r.text
    r = client.get("/static/app.js")
    assert r.status_code == 200 and len(r.content) > 1000


def test_websocket_live(client, token):
    with client.websocket_connect(f"/ws/live?token={token}") as ws:
        ws.send_text("ping")
        # No message expected immediately; just verify the connection stays up.
    # A bogus token must be rejected with a close (WebSocketDisconnect).
    with pytest.raises(Exception):
        with client.websocket_connect("/ws/live?token=bogus"):
            pass
