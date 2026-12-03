"""Tests for app/auth.py and app/netpilot.py.

NetPilot runs the OTHER way round from a normal client: NetPilot
exposes no API key or MCP endpoint on the Plus plan, so this app
exposes its own MCP server (see app/mcp_server.py) and this module
only holds the integration note, the export prompt and small helpers.
There is intentionally no NetPilot client to test here.
"""
import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import auth
from app.database import Base
from app.models import User
from app.netpilot import (INTEGRATION_NOTE, export_prompt,
                          integration_status, mask_token)


# ---------------------------------------------------------------- helpers
@pytest.fixture()
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine)
    session = TestingSession()
    yield session
    session.close()
    engine.dispose()


SAMPLE_TOPOLOGY = {
    "nodes": [
        {"id": "R1", "name": "core-1", "type": "router", "vendor": "cisco",
         "model": "ISR 4451-X", "as": 65001, "ospf_areas": [0, 1],
         "router_id": "10.0.0.1", "mgmt_ip": "10.0.0.1"},
        {"id": "R2", "name": "core-2", "type": "router", "vendor": "arista",
         "model": "vEOS 7280", "as": 65001, "ospf_areas": [0],
         "router_id": "10.0.0.2", "mgmt_ip": "10.0.0.2"},
        {"id": "R5", "name": "peer-1", "type": "router", "vendor": "cisco",
         "model": "ASR 1001-X", "as": 65002, "ospf_areas": [0],
         "router_id": "10.0.0.5", "mgmt_ip": "10.0.0.5"},
    ],
    "links": [
        {"id": "L1", "a": "R1", "b": "R2", "network": "10.0.12.0/30",
         "cost": 10, "kind": "ospf"},
        {"id": "L5", "a": "R2", "b": "R5", "network": "10.0.25.0/30",
         "cost": 10, "kind": "ebgp"},
    ],
}


# ---------------------------------------------------------------- auth
def test_hash_verify_round_trip():
    hashed = auth.hash_password("demo1234")
    assert hashed != "demo1234"
    assert auth.verify_password("demo1234", hashed) is True


def test_verify_wrong_password_fails():
    hashed = auth.hash_password("demo1234")
    assert auth.verify_password("not-the-password", hashed) is False


def test_create_decode_token_round_trip():
    token = auth.create_access_token({"sub": "demo@netpilot-ops.app"})
    assert isinstance(token, str) and token
    payload = auth.decode_token(token)
    assert payload is not None
    assert payload["sub"] == "demo@netpilot-ops.app"


def test_expired_token_returns_none():
    token = auth.create_access_token(
        {"sub": "demo@netpilot-ops.app"}, expires_minutes=-1)
    assert auth.decode_token(token) is None


def test_decode_bad_token_returns_none():
    assert auth.decode_token("not-a-token") is None
    assert auth.decode_token("") is None


def test_seed_demo_user_creates_user(db):
    user = auth.seed_demo_user(db)
    assert user.email == "demo@netpilot-ops.app"
    assert auth.verify_password("demo1234", user.password_hash) is True
    assert db.query(User).filter(
        User.email == "demo@netpilot-ops.app").count() == 1


def test_seed_demo_user_is_idempotent(db):
    first = auth.seed_demo_user(db)
    second = auth.seed_demo_user(db)
    assert first.id == second.id
    assert db.query(User).filter(
        User.email == "demo@netpilot-ops.app").count() == 1


@pytest.mark.asyncio
async def test_get_current_user_rejects_bad_token(db):
    with pytest.raises(HTTPException) as exc_info:
        await auth.get_current_user(token="bad-token", db=db)
    assert exc_info.value.status_code == 401


@pytest.mark.asyncio
async def test_get_current_user_accepts_valid_token(db):
    auth.seed_demo_user(db)
    token = auth.create_access_token({"sub": "demo@netpilot-ops.app"})
    user = await auth.get_current_user(token=token, db=db)
    assert user.email == "demo@netpilot-ops.app"


# ---------------------------------------------------------------- netpilot
def test_export_prompt_includes_nodes_and_as_numbers():
    out = export_prompt(SAMPLE_TOPOLOGY)
    assert out["topology"] == SAMPLE_TOPOLOGY
    prompt = out["prompt"]
    assert "core-1" in prompt
    assert "core-2" in prompt
    assert "peer-1" in prompt
    assert "65001" in prompt
    assert "65002" in prompt
    assert "cisco" in prompt
    assert "arista" in prompt
    assert "NetPilot" in prompt


def test_integration_note_states_the_direction_honestly():
    assert "does not expose an API key" in INTEGRATION_NOTE
    assert "Add connector" in INTEGRATION_NOTE


def test_mask_token_keeps_ends_hidden_middle():
    masked = mask_token("abcdefghijklmnop")
    assert masked.startswith("abcd") and masked.endswith("mnop")
    assert "efghijkl" not in masked
    assert mask_token(None) == "—"
    assert mask_token("") == "—"


def test_integration_status_shape():
    self_test = {"ok": True, "tools": 8, "error": None, "server": {}}
    status = integration_status("https://example.com/mcp", True,
                                "abcd••••••••wxyz", self_test)
    assert status["direction"] == "netpilot-connects-to-us"
    assert status["mcp_url"] == "https://example.com/mcp"
    assert status["token_configured"] is True
    assert status["self_test"]["tools"] == 8
    assert len(status["steps"]) >= 4
