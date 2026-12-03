"""Tests for the NetPilot Ops Center routing engine (app/routing.py).

All expectations are computed from app/topology.py — no invented
numbers.  LINK_STATE is reset to all-up at the start of every test.
"""
import pytest

from app import routing
from app.routing import (
    bgp_best_path,
    build_graph,
    cli_show_ip_bgp_summary,
    cli_show_ip_ospf_neighbor,
    cli_show_ip_route,
    compute_bgp_table,
    compute_ospf_lsdb,
    compute_rib,
    dijkstra,
    lookup,
    trace_path,
)
from app.topology import LINK_STATE, LINKS, set_link_state


@pytest.fixture(autouse=True)
def reset_links():
    for link in LINKS:
        set_link_state(link["id"], True)
    yield
    for link in LINKS:
        set_link_state(link["id"], True)


def _rib_map(router_id):
    return {r["prefix"]: r for r in compute_rib(router_id)}


def _path(**overrides):
    path = {
        "prefix": "203.0.113.0/24",
        "next_hop": "R5",
        "as_path": [65002],
        "local_pref": 100,
        "weight": 0,
        "origin": "IGP",
        "med": 0,
        "ebgp": True,
        "router_id": "R5",
    }
    path.update(overrides)
    return path


def _best_for(table, prefix):
    return [r for r in table["routes"] if r["prefix"] == prefix and r["best"]]


# ------------------------------------------------------------------ Dijkstra
def test_dijkstra_r1_to_r2_is_10():
    graph = build_graph()
    dist, _prev = dijkstra(graph, "R1")
    assert dist["R2"] == 10


def test_dijkstra_r1_to_r4_is_30_via_r3():
    graph = build_graph()
    dist, prev = dijkstra(graph, "R1")
    assert dist["R4"] == 30
    # R1 -> R3 (20) -> R4 (10): predecessor of R4 is R3, of R3 is R1.
    assert prev["R4"] == "R3"
    assert prev["R3"] == "R1"


def test_dijkstra_r1_to_r3_prefers_direct_link():
    graph = build_graph()
    dist, _prev = dijkstra(graph, "R1")
    assert dist["R3"] == 20  # direct L2, not 10+30 via R2


def test_build_graph_excludes_ebgp_links():
    graph = build_graph()
    neighbours = {n for n, _c, _l in graph["R1"]}
    assert neighbours == {"R2", "R3"}  # R6 is eBGP only, not an OSPF neighbour
    assert all(link != "L6" for _n, _c, link in graph["R1"])


# ------------------------------------------------------------------ OSPF areas
def test_lsdb_areas():
    lsdb = compute_ospf_lsdb()
    assert lsdb["areas"]["0"] == ["R1", "R2", "R5", "R6"]
    assert lsdb["areas"]["1"] == ["R1", "R3", "R4"]
    assert lsdb["summary"]["prefix"] == "192.168.0.0/19"
    assert [r["id"] for r in lsdb["routers"] if r["abr"]] == ["R1"]


def test_r2_rib_has_area_summary_not_specifics():
    rib = _rib_map("R2")
    assert "192.168.0.0/19" in rib
    summary = rib["192.168.0.0/19"]
    assert summary["protocol"] == "OSPF"
    assert summary["next_hop"] == "R1"
    assert "192.168.10.0/24" not in rib
    assert "192.168.20.0/24" not in rib


def test_r3_rib_has_lan_specifics():
    rib = _rib_map("R3")
    assert rib["192.168.10.0/24"]["protocol"] == "Connected"
    assert rib["192.168.20.0/24"]["protocol"] == "OSPF"
    assert rib["192.168.20.0/24"]["cost"] == 11  # R3->R4 (10) + LAN stub (1)
    assert "192.168.0.0/19" not in rib  # area-1 routers get specifics, no summary


def test_r1_abr_has_both_specifics_and_summary():
    rib = _rib_map("R1")
    assert "192.168.10.0/24" in rib
    assert "192.168.20.0/24" in rib
    assert "192.168.0.0/19" in rib


def test_connected_loopback_in_rib():
    rib = _rib_map("R1")
    assert rib["10.0.0.1/32"]["protocol"] == "Connected"
    assert rib["10.0.0.1/32"]["admin_distance"] == 0
    assert rib["10.0.0.2/32"]["protocol"] == "OSPF"
    assert rib["10.0.0.2/32"]["cost"] == 10


# ------------------------------------------------------------- BGP best path
def test_bgp_best_path_highest_weight_wins():
    chosen = bgp_best_path([
        _path(weight=0, router_id="R5"),
        _path(weight=10, router_id="R6"),
    ])
    assert chosen["router_id"] == "R6"


def test_bgp_best_path_highest_local_pref_wins():
    chosen = bgp_best_path([
        _path(local_pref=100, router_id="R5"),
        _path(local_pref=200, router_id="R6"),
    ])
    assert chosen["router_id"] == "R6"


def test_bgp_best_path_shortest_as_path_wins():
    chosen = bgp_best_path([
        _path(as_path=[65002, 65003], router_id="R5"),
        _path(as_path=[65002], router_id="R6"),
    ])
    assert chosen["router_id"] == "R6"


def test_bgp_best_path_lowest_origin_wins():
    chosen = bgp_best_path([
        _path(origin="EGP", router_id="R5"),
        _path(origin="IGP", router_id="R6"),
        _path(origin="Incomplete", router_id="R2"),
    ])
    assert chosen["router_id"] == "R6"


def test_bgp_best_path_lowest_med_wins():
    chosen = bgp_best_path([
        _path(med=50, router_id="R5"),
        _path(med=10, router_id="R6"),
    ])
    assert chosen["router_id"] == "R6"


def test_bgp_best_path_ebgp_over_ibgp():
    chosen = bgp_best_path([
        _path(ebgp=False, router_id="R2"),
        _path(ebgp=True, router_id="R6"),
    ])
    assert chosen["router_id"] == "R6"


def test_bgp_best_path_lowest_router_id_wins():
    chosen = bgp_best_path([
        _path(router_id="R6"),
        _path(router_id="R2"),
    ])
    assert chosen["router_id"] == "R2"


def test_bgp_best_path_empty_is_none():
    assert bgp_best_path([]) is None


# ------------------------------------------------------------ BGP propagation
def test_r1_best_path_to_203_is_via_r6_ebgp_not_r2_ibgp():
    table = compute_bgp_table("R1")
    best = _best_for(table, "203.0.113.0/24")
    assert len(best) == 1
    assert best[0]["next_hop"] == "R6"
    assert best[0]["ebgp"] is True
    assert best[0]["as_path"] == [65002]
    # The iBGP alternative via R2 must be present but not best.
    via_r2 = [r for r in table["routes"]
              if r["prefix"] == "203.0.113.0/24" and r["next_hop"] == "R2"]
    assert via_r2 and via_r2[0]["best"] is False
    assert via_r2[0]["status"] == "not best"


def test_r3_learns_203_via_rr_r2():
    table = compute_bgp_table("R3")
    best = _best_for(table, "203.0.113.0/24")
    assert len(best) == 1
    assert best[0]["next_hop"] == "R2"  # reflected by route reflector R2
    assert best[0]["ebgp"] is False
    assert best[0]["as_path"] == [65002]
    rib = _rib_map("R3")
    assert rib["203.0.113.0/24"]["protocol"] == "BGP"
    assert rib["203.0.113.0/24"]["admin_distance"] == 200  # iBGP-learned


def test_r1_rib_203_is_ebgp_admin_distance_20():
    rib = _rib_map("R1")
    assert rib["203.0.113.0/24"]["protocol"] == "BGP"
    assert rib["203.0.113.0/24"]["next_hop"] == "R6"
    assert rib["203.0.113.0/24"]["admin_distance"] == 20


def test_bgp_sessions_established():
    table = compute_bgp_table("R2")
    by_neighbour = {s["neighbor"]: s for s in table["sessions"]}
    assert by_neighbour["R5"]["kind"] == "eBGP"
    assert by_neighbour["R5"]["as"] == 65002
    assert by_neighbour["R5"]["state"] == "Established"
    assert by_neighbour["R4"]["kind"] == "iBGP"
    assert by_neighbour["R4"]["state"] == "Established"  # via OSPF, no direct link


# ---------------------------------------------------------------------- LPM
def test_lookup_r3_matches_lan_specific():
    result = lookup("R3", "192.168.10.10")
    assert result["matched_prefix"] == "192.168.10.0/24"
    assert result["route"]["protocol"] == "Connected"


def test_lookup_r2_matches_area_summary():
    result = lookup("R2", "192.168.10.10")
    assert result["matched_prefix"] == "192.168.0.0/19"
    assert result["route"]["protocol"] == "OSPF"


def test_lookup_no_match_returns_none():
    result = lookup("R3", "8.8.8.8")
    assert result["route"] is None
    assert result["matched_prefix"] is None


# --------------------------------------------------------------------- tracing
def test_trace_h1_to_h3_reachable():
    result = trace_path("H1", "H3")
    assert result["reachable"] is True
    assert result["hops"][0] == "H1"
    assert result["hops"][-1] == "H3"
    assert result["hops"] == ["H1", "SW1", "FW1", "R3", "R4", "SW2", "H3"]


def test_link_down_reroutes_spf_and_trace_still_works():
    set_link_state("L1", False)
    graph = build_graph()
    dist, prev = dijkstra(graph, "R1")
    assert dist["R2"] == 50  # R1 -> R3 (20) -> R2 (30), no longer direct 10
    assert prev["R2"] == "R3"
    rib = _rib_map("R1")
    assert rib["10.0.0.2/32"]["cost"] == 50
    # H1->H3 does not use L1, so it must stay reachable.
    result = trace_path("H1", "H3")
    assert result["reachable"] is True
    assert result["hops"][0] == "H1" and result["hops"][-1] == "H3"


def test_trace_unreachable_names_blocking_link():
    set_link_state("L14", False)  # R4 <-> SW2: only path to H3
    result = trace_path("H1", "H3")
    assert result["reachable"] is False
    assert "L14" in result["reason"]


# ------------------------------------------------------------------------ CLI
def test_cli_show_ip_route_contains_real_routes():
    out = cli_show_ip_route("R2")
    assert "192.168.0.0/19" in out
    assert "[110/" in out
    assert "192.168.10.0/24" not in out  # summary only, no specifics on R2
    assert "via 10.0.12.1" in out  # next hop towards R1
    out_r1 = cli_show_ip_route("R1")
    assert "203.0.113.0/24" in out_r1
    assert "[20/0]" in out_r1


def test_cli_show_ip_ospf_neighbor():
    out = cli_show_ip_ospf_neighbor("R1")
    assert "Neighbor ID" in out
    assert "10.0.0.2" in out  # R2
    assert "10.0.0.3" in out  # R3
    assert "10.0.0.6" not in out  # R6 is eBGP, not an OSPF neighbour


def test_cli_show_ip_bgp_summary():
    out = cli_show_ip_bgp_summary("R1")
    assert "Neighbor" in out
    assert "65002" in out  # R6's AS
    assert "10.0.0.6" in out
    assert "State/PfxRcd" in out
