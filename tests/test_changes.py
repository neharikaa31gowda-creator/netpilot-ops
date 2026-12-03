"""Tests for app.changes — change validation against the live twin.

State isolation: every test restores the twin (link costs, ORIGINATED,
BGP_POLICY) afterwards, because a PASSed change stays applied by design.
Persistence uses a throwaway SQLite file at /tmp/test_changes.db.
"""
import copy
import os

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import changes as changes_mod
from app.changes import get_templates, run_change
from app.database import Base
from app.models import ChangeReport
from app.routing import compute_bgp_table, compute_rib
from app.topology import BGP_POLICY, LINKS, ORIGINATED, get_link

DB_PATH = "/tmp/test_changes.db"


@pytest.fixture(autouse=True)
def restore_twin():
    """Snapshot the mutable twin state; restore it after each test."""
    link_costs = {link["id"]: link["cost"] for link in LINKS}
    originated = copy.deepcopy(ORIGINATED)
    bgp_policy = copy.deepcopy(BGP_POLICY)
    yield
    for link in LINKS:
        link["cost"] = link_costs[link["id"]]
    ORIGINATED.clear()
    ORIGINATED.update(copy.deepcopy(originated))
    BGP_POLICY.clear()
    BGP_POLICY.update(copy.deepcopy(bgp_policy))


@pytest.fixture()
def db():
    """Throwaway SQLite session for ChangeReport persistence."""
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    engine = create_engine(f"sqlite:///{DB_PATH}")
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()
    engine.dispose()


def _reports(db, change_type):
    return (db.query(ChangeReport)
            .filter_by(change_type=change_type)
            .order_by(ChangeReport.id).all())


# ------------------------------------------------------------------ templates
def test_templates_have_three_entries_with_expected_ids():
    templates = get_templates()
    assert [t["id"] for t in templates] == ["link_cost", "new_prefix", "bgp_policy"]
    assert templates[0]["params"][0]["options"] == [
        "L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8", "L9"]
    assert templates[1]["params"][0]["options"] == [
        "R1", "R2", "R3", "R4", "R5", "R6"]
    assert templates[2]["params"][0]["options"] == ["R2-R5", "R1-R6", "R4-R5"]
    # get_templates() returns a deep copy: mutating it must not leak.
    templates[0]["params"][0]["options"].append("L99")
    assert "L99" not in get_templates()[0]["params"][0]["options"]


def test_unknown_change_type_raises(db):
    with pytest.raises(ValueError):
        run_change(db, "explode_everything", {})


# ----------------------------------------------------------------- link cost
def test_link_cost_change_passes_and_rib_diff_shows_changes(db):
    result = run_change(db, "link_cost", {"link_id": "L1", "new_cost": 100})
    assert result["verdict"] == "PASS"
    report = result["report"]
    assert report["applied"] is True
    assert all(c["passed"] for c in report["pre_checks"])
    assert all(c["passed"] for c in report["post_checks"])
    # Real RIB diff: raising L1 10 -> 100 reroutes R1->R2 via R3.
    changed = [d for d in report["rib_diff"] if d["change"] == "changed"]
    assert changed, "expected changed routes in the RIB diff"
    r1_loopback = [d for d in changed
                   if d["router"] == "R1" and d["prefix"] == "10.0.0.2/32"]
    assert r1_loopback
    assert r1_loopback[0]["before"]["next_hop"] == "R2"
    assert r1_loopback[0]["after"]["next_hop"] == "R3"
    assert r1_loopback[0]["before"]["cost"] == 10
    assert r1_loopback[0]["after"]["cost"] == 50
    rows = _reports(db, "link_cost")
    assert len(rows) == 1 and rows[0].verdict == "PASS"


@pytest.mark.parametrize("bad_cost", [0, 101, -5, "expensive"])
def test_link_cost_invalid_value_raises(db, bad_cost):
    with pytest.raises(ValueError):
        run_change(db, "link_cost", {"link_id": "L1", "new_cost": bad_cost})
    assert get_link("L1")["cost"] == 10  # twin untouched


def test_link_cost_unknown_link_raises(db):
    with pytest.raises(ValueError):
        run_change(db, "link_cost", {"link_id": "L99", "new_cost": 10})


# ---------------------------------------------------------------- new prefix
def test_new_prefix_propagates_to_other_as(db):
    result = run_change(db, "new_prefix",
                        {"router_id": "R5", "prefix": "198.51.100.0/24"})
    assert result["verdict"] == "PASS"
    report = result["report"]
    assert report["applied"] is True
    assert all(c["passed"] for c in report["post_checks"])
    # The prefix really propagated: R1 (other AS) holds it via BGP.
    r1_routes = [r for r in compute_rib("R1")
                 if r["prefix"] == "198.51.100.0/24"]
    assert len(r1_routes) == 1
    assert r1_routes[0]["protocol"] == "BGP"
    added = [d for d in report["rib_diff"] if d["change"] == "added"
             and d["prefix"] == "198.51.100.0/24"]
    assert added, "expected the new prefix as an 'added' RIB diff entry"
    rows = _reports(db, "new_prefix")
    assert len(rows) == 1 and rows[0].verdict == "PASS"


def test_new_prefix_invalid_raises(db):
    with pytest.raises(ValueError):
        run_change(db, "new_prefix",
                   {"router_id": "R5", "prefix": "not-a-prefix"})
    assert "not-a-prefix" not in ORIGINATED.get("R5", [])


# ---------------------------------------------------------------- bgp policy
def test_bgp_policy_change_returns_verdict_and_persists(db):
    result = run_change(db, "bgp_policy",
                        {"session": "R2-R5", "local_pref": 200})
    assert result["verdict"] == "PASS"
    report = result["report"]
    assert report["applied"] is True
    assert all(c["passed"] for c in report["post_checks"])
    # The engine really honoured the policy: R2's path via R5 for
    # 203.0.113.0/24 now carries local-pref 200 and stays best.
    paths = [r for r in compute_bgp_table("R2")["routes"]
             if r["prefix"] == "203.0.113.0/24" and r["next_hop"] == "R5"]
    assert len(paths) == 1
    assert paths[0]["local_pref"] == 200
    assert paths[0]["best"] is True
    rows = _reports(db, "bgp_policy")
    assert len(rows) == 1 and rows[0].verdict == "PASS"


def test_bgp_policy_lower_local_pref_flips_best_path(db):
    """Lowering R2-R5 local-pref below the iBGP paths flips R2's best
    path for 203.0.113.0/24 from R5 to R1 — proof local-pref drives
    best-path selection in the routing engine."""
    result = run_change(db, "bgp_policy",
                        {"session": "R2-R5", "local_pref": 50})
    assert result["verdict"] == "PASS"
    rib_203 = [r for r in compute_rib("R2") if r["prefix"] == "203.0.113.0/24"]
    assert len(rib_203) == 1
    assert rib_203[0]["next_hop"] == "R1"  # was R5 before the change
    assert rib_203[0]["admin_distance"] == 200  # iBGP, was eBGP 20


def test_bgp_policy_invalid_raises(db):
    with pytest.raises(ValueError):
        run_change(db, "bgp_policy", {"session": "R2-R5", "local_pref": 501})
    with pytest.raises(ValueError):
        run_change(db, "bgp_policy", {"session": "R2-R9", "local_pref": 200})


# ------------------------------------------------------------------ rollback
def test_rollback_restores_twin_when_post_checks_fail(db, monkeypatch):
    """Force every post-check to fail: the change must be undone and
    the twin verified back to its pre-change state."""
    assert get_link("L1")["cost"] == 10
    monkeypatch.setattr(
        changes_mod, "_check_snapshot",
        lambda snap: [{"name": "forced_failure", "passed": False,
                       "detail": "monkeypatched failure"}])
    result = run_change(db, "link_cost", {"link_id": "L1", "new_cost": 100})
    assert result["verdict"] == "FAIL"
    report = result["report"]
    assert report["applied"] is False
    rollback = [c for c in report["post_checks"]
                if c["name"] == "rollback_verified"]
    assert len(rollback) == 1
    assert rollback[0]["passed"] is True
    assert get_link("L1")["cost"] == 10  # the change was really undone
    rows = _reports(db, "link_cost")
    assert len(rows) == 1 and rows[0].verdict == "FAIL"
