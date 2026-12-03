"""Tests for simulated traffic flows (app.flows) and the real alerting
engine (app.alerts)."""
import os

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import alerts as alerts_mod
from app.alerts import (
    ack_alert,
    check_link_state,
    evaluate_sample,
    get_rules,
    list_alerts,
    report_bgp_flap,
    resolve_alert,
)
from app.database import Base
from app.flows import (
    bandwidth_series,
    flows_summary,
    generate_flows,
    protocol_breakdown,
    top_talkers,
)
from app.models import Alert, Incident, Target  # noqa: F401  (register models)

TEST_DB = "/tmp/test_flows_alerts.db"


@pytest.fixture()
def db():
    """Fresh temp SQLite DB per test."""
    if os.path.exists(TEST_DB):
        os.remove(TEST_DB)
    engine = create_engine(f"sqlite:///{TEST_DB}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    yield session
    session.close()
    engine.dispose()
    if os.path.exists(TEST_DB):
        os.remove(TEST_DB)


@pytest.fixture()
def target(db):
    t = Target(name="web-1", host="192.168.10.10", kind="ping")
    db.add(t)
    db.commit()
    db.refresh(t)
    return t


# ---------------------------------------------------------------- flows

def test_generate_flows_deterministic():
    a = generate_flows(n=200, seed=42)
    b = generate_flows(n=200, seed=42)
    assert a == b
    c = generate_flows(n=200, seed=7)
    assert a != c


def test_flows_fields_and_consistency():
    flows = generate_flows(n=200, seed=42)
    assert len(flows) == 200
    for f in flows:
        assert set(f) >= {"src", "dst", "src_port", "dst_port", "protocol",
                          "bytes", "packets", "duration_s", "simulated"}
        assert f["simulated"] is True
        assert f["src"] != f["dst"]
        assert f["protocol"] in ("TCP", "UDP", "ICMP")
        assert f["bytes"] > 0 and f["packets"] >= 1
        assert f["duration_s"] > 0
        # bytes/packets must be a realistic average packet size (800-1500).
        ratio = f["bytes"] / f["packets"]
        assert 800 <= ratio <= 1500
        assert f["src_port"] >= 0 and f["dst_port"] >= 0
    # Heavy talkers dominate: H1 + H3 carry over half the bytes.
    heavy = sum(f["bytes"] for f in flows
                if f["src"] in ("192.168.10.10", "192.168.20.10"))
    assert heavy > 0.5 * sum(f["bytes"] for f in flows)


def test_top_talkers_sorted_and_sums_match():
    flows = generate_flows(n=200, seed=42)
    talkers = top_talkers(flows, n=10)
    assert len(talkers) <= 10
    byte_list = [t["bytes"] for t in talkers]
    assert byte_list == sorted(byte_list, reverse=True)
    assert all(t["simulated"] is True for t in talkers)
    # Per-IP sums match the raw flows, and totals reconcile.
    assert sum(t["bytes"] for t in talkers) <= sum(f["bytes"] for f in flows)
    assert sum(t["flows"] for t in talkers) <= len(flows)
    top = talkers[0]
    assert top["bytes"] == sum(f["bytes"] for f in flows if f["src"] == top["ip"])
    assert top["packets"] == sum(f["packets"] for f in flows if f["src"] == top["ip"])
    assert top["flows"] == sum(1 for f in flows if f["src"] == top["ip"])


def test_protocol_breakdown_pct_sums_to_100():
    flows = generate_flows(n=200, seed=42)
    breakdown = protocol_breakdown(flows)
    assert breakdown
    assert all(b["simulated"] is True for b in breakdown)
    assert abs(sum(b["pct"] for b in breakdown) - 100.0) <= 0.5
    assert sum(b["bytes"] for b in breakdown) == sum(f["bytes"] for f in flows)
    assert sum(b["flows"] for b in breakdown) == len(flows)


def test_bandwidth_series_points_and_non_negative():
    flows = generate_flows(n=200, seed=42)
    series = bandwidth_series(flows, points=30)
    assert len(series) == 30
    assert [p["t"] for p in series] == list(range(30))
    assert all(p["bps"] >= 0 for p in series)
    assert all(p["simulated"] is True for p in series)
    assert any(p["bps"] > 0 for p in series)
    assert len(bandwidth_series(flows, points=12)) == 12


def test_flows_summary_all_simulated():
    summary = flows_summary(n=200, seed=42)
    assert summary["simulated"] is True
    assert summary["total_bytes"] == sum(f["bytes"] for f in summary["flows"])
    assert len(summary["flows"]) == 200
    assert all(f["simulated"] is True for f in summary["flows"])
    assert all(t["simulated"] is True for t in summary["top_talkers"])
    assert all(p["simulated"] is True for p in summary["protocols"])
    assert all(p["simulated"] is True for p in summary["bandwidth"])


# ---------------------------------------------------------------- alerts

def test_evaluate_sample_target_down(db, target):
    created = evaluate_sample(db, target, {"ok": False, "rtt_ms": None, "loss_pct": None})
    assert len(created) == 1
    alert = created[0]
    assert alert.rule == "target_down"
    assert alert.severity == "critical"
    assert alert.message == "web-1 is down"
    assert alert.source == "web-1"
    assert alert.status == "active"


def test_evaluate_sample_latency_high(db, target):
    created = evaluate_sample(db, target, {"ok": True, "rtt_ms": 500, "loss_pct": 0.0})
    assert len(created) == 1
    assert created[0].rule == "latency_high"
    assert created[0].severity == "warning"


def test_evaluate_sample_loss_high(db, target):
    created = evaluate_sample(db, target, {"ok": True, "rtt_ms": 12.0, "loss_pct": 25.0})
    assert len(created) == 1
    assert created[0].rule == "loss_high"


def test_evaluate_sample_healthy_no_alert(db, target):
    created = evaluate_sample(db, target, {"ok": True, "rtt_ms": 12.0, "loss_pct": 0.0})
    assert created == []
    assert db.query(Alert).count() == 0


def test_evaluate_sample_dedup(db, target):
    bad = {"ok": False, "rtt_ms": None, "loss_pct": None}
    first = evaluate_sample(db, target, bad)
    second = evaluate_sample(db, target, bad)
    assert len(first) == 1
    assert second == []  # dedup: no new alert created
    active = db.query(Alert).filter(
        Alert.rule == "target_down", Alert.status == "active").all()
    assert len(active) == 1


def test_ack_and_resolve_transitions(db, target):
    evaluate_sample(db, target, {"ok": False, "rtt_ms": None, "loss_pct": None})
    alert = list_alerts(db)[0]
    assert alert.status == "active"

    acked = ack_alert(db, alert.id)
    assert acked.status == "acknowledged"

    resolved = resolve_alert(db, alert.id)
    assert resolved.status == "resolved"
    assert resolved.resolved_at is not None

    assert ack_alert(db, 999999) is None
    assert resolve_alert(db, 999999) is None


def test_list_alerts_order_and_filter(db, target):
    evaluate_sample(db, target, {"ok": True, "rtt_ms": 500, "loss_pct": 0.0})
    evaluate_sample(db, target, {"ok": True, "rtt_ms": 10.0, "loss_pct": 50.0})
    all_alerts = list_alerts(db)
    assert len(all_alerts) == 2
    assert all_alerts[0].created_at >= all_alerts[1].created_at
    assert len(list_alerts(db, status="active")) == 2
    assert list_alerts(db, status="resolved") == []
    rules = get_rules()
    assert rules["latency_high"]["threshold_ms"] == 200
    assert rules["loss_high"]["threshold_pct"] == 10
    assert rules["target_down"]["severity"] == "critical"


def test_check_link_state_down_then_up(db):
    alert = check_link_state(db, "L1", up=False)
    assert alert is not None
    assert alert.rule == "link_down"
    assert alert.severity == "critical"
    assert alert.message == "Link L1 is down"
    assert alert.status == "active"
    assert db.query(Incident).filter(Incident.kind == "link_down").count() == 1

    # Second down report dedups the alert.
    again = check_link_state(db, "L1", up=False)
    assert again.id == alert.id
    assert db.query(Alert).filter(
        Alert.rule == "link_down", Alert.status == "active").count() == 1

    resolved = check_link_state(db, "L1", up=True)
    assert resolved is not None
    assert resolved.status == "resolved"
    assert resolved.resolved_at is not None
    assert db.query(Incident).filter(Incident.kind == "link_up").count() == 1
    assert list_alerts(db, status="active") == []

    # Link up with nothing open returns None.
    assert check_link_state(db, "L2", up=True) is None


def test_report_bgp_flap(db):
    alert = report_bgp_flap(db, "R2", "R5")
    assert alert.rule == "bgp_flap"
    assert alert.severity == "warning"
    assert alert.message == "BGP session R2 <-> R5 flapped"
    assert alert.status == "active"
    assert db.query(Incident).filter(Incident.kind == "bgp_flap").count() == 1
    assert alerts_mod.RULES["bgp_flap"]["severity"] == "warning"
