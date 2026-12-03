"""NetPilot Ops Center — routing engine (digital-twin simulation).

All routing math here is REAL and computed from ``app.topology``:
real Dijkstra for OSPF SPF, the real BGP best-path decision process,
and real longest-prefix match via the ``ipaddress`` module.  Nothing
is hardcoded: link costs, areas, AS membership, originated prefixes
and link up/down state all come from ``topology.py``.

Conventions used by this module
--------------------------------
* ``next_hop`` in RIB / BGP-table route dicts is a **router id**
  (``"R2"``), never an IP.  The CLI helpers resolve a router id to the
  neighbour's IP on the outgoing link for display.
* RIB ``cost`` for a BGP route is 0 (BGP carries no IGP metric; Cisco
  shows e.g. ``[20/0]``).  OSPF cost is the SPF path cost, with +1 for
  a LAN stub link.
* A router's own originated BGP prefix appears in its BGP table as a
  local route (``as_path == []``, ``next_hop`` == itself) but is NOT
  installed in its RIB as a BGP route: the RIB BGP step only installs
  prefixes originated in the *other* AS (see :func:`compute_rib`).
"""

import heapq
import ipaddress

try:  # package import (normal: run from the project root / pytest)
    from app.topology import (
        AREA_SUMMARY,
        BGP_POLICY,
        BGP_SESSIONS,
        LINKS,
        LINK_STATE,
        NODES,
        ORIGINATED,
        get_link,
        get_node,
        link_is_up,
        routers,
        set_link_state,
    )
except ImportError:  # pragma: no cover - direct module import fallback
    from topology import (  # type: ignore
        AREA_SUMMARY,
        BGP_POLICY,
        BGP_SESSIONS,
        LINKS,
        LINK_STATE,
        NODES,
        ORIGINATED,
        get_link,
        get_node,
        link_is_up,
        routers,
        set_link_state,
    )

__all__ = [
    "build_graph",
    "dijkstra",
    "compute_ospf_lsdb",
    "compute_rib",
    "bgp_best_path",
    "compute_bgp_table",
    "lookup",
    "trace_path",
    "cli_show_ip_route",
    "cli_show_ip_ospf_neighbor",
    "cli_show_ip_bgp_summary",
]

_INF = float("inf")
_ORIGIN_RANK = {"IGP": 0, "EGP": 1, "Incomplete": 2}

# LAN prefixes, derived from the topology (gateway router -> LAN network).
# 192.168.10.0/24 on R3, 192.168.20.0/24 on R4, 192.168.30.0/24 on R6.


# ------------------------------------------------------------------ helpers
def _get_router(router_id):
    node = get_node(router_id)
    if node is None or node.get("type") != "router":
        raise ValueError(f"unknown router: {router_id!r}")
    return node


def _node(node_id):
    return get_node(node_id)


def _link_between(a, b):
    for link in LINKS:
        if {link["a"], link["b"]} == {a, b}:
            return link
    return None


def _interface_of(router_id, link_id):
    node = get_node(router_id)
    if node is None:
        return None
    for iface in node.get("interfaces", []):
        if iface.get("link") == link_id:
            return iface
    return None


def _ip_of(router_id, link_id):
    iface = _interface_of(router_id, link_id)
    if iface and iface.get("ip"):
        return iface["ip"].split("/")[0]
    return None


def _loopback_ip(router_id):
    node = get_node(router_id)
    if node and node.get("loopback"):
        return node["loopback"].split("/")[0]
    return None


def _prefix_sort_key(prefix):
    net = ipaddress.ip_network(prefix)
    return (int(net.network_address), net.prefixlen)


def _connected_entries(router):
    """Connected networks of a router.

    Returns a list of dicts: {prefix, kind, area, via} where kind is
    "loopback" | "link" | "lan".  Link / LAN networks are only present
    while their link is up (a down interface removes the connected
    route, as on a real router); the loopback is always present.
    """
    router_id = router["id"]
    areas = router.get("ospf_areas") or []
    entries = []
    if router.get("loopback"):
        entries.append({
            "prefix": router["loopback"],
            "kind": "loopback",
            "area": 0 if 0 in areas else (areas[0] if areas else None),
            "via": None,
        })
    for iface in router.get("interfaces", []):
        link_id = iface.get("link")
        ip = iface.get("ip")
        if not ip or not link_id:
            continue
        link = get_link(link_id)
        if link is None or not link_is_up(link_id):
            continue
        network = str(ipaddress.ip_interface(ip).network)
        if link.get("kind") == "lan":
            kind = "lan"
            area = 0 if 0 in areas else (areas[0] if areas else None)
        else:
            kind = "link"
            other = get_node(link["b"] if link["a"] == router_id else link["a"])
            other_areas = (other or {}).get("ospf_areas") or []
            common = [a for a in areas if a in other_areas]
            if link.get("kind") == "ospf":
                area = common[0] if common else 0
            else:  # eBGP link network: not an OSPF area network
                area = None
        entries.append({
            "prefix": network, "kind": kind, "area": area, "via": link_id,
        })
    # Deduplicate by prefix (a LAN could in principle share an interface).
    seen = {}
    for entry in entries:
        seen.setdefault(entry["prefix"], entry)
    return list(seen.values())


def _first_hop(graph, prev, source, dest):
    """(next-hop router, outgoing link id) on the SPF path source->dest."""
    if dest == source:
        return None, None
    if prev.get(dest) is None:
        return None, None
    node = dest
    while prev.get(node) is not None and prev[node] != source:
        node = prev[node]
    if prev.get(node) is None:
        return None, None
    next_hop = node
    for neighbor, _cost, link_id in graph.get(source, []):
        if neighbor == next_hop:
            return next_hop, link_id
    return next_hop, None


# ------------------------------------------------------------------- OSPF
def build_graph():
    """OSPF adjacency: {router_id: [(neighbor_id, cost, link_id)]}.

    Only links that are up and of kind ``"ospf"`` (intra-AS router
    links).  eBGP links are NOT OSPF adjacencies, and LAN links are
    not router adjacencies either.
    """
    graph = {node["id"]: [] for node in routers()}
    for link in LINKS:
        if link.get("kind") != "ospf" or not link_is_up(link["id"]):
            continue
        a, b = link["a"], link["b"]
        if a in graph and b in graph:
            graph[a].append((b, link["cost"], link["id"]))
            graph[b].append((a, link["cost"], link["id"]))
    for node_id in graph:
        graph[node_id].sort(key=lambda item: item[0])
    return graph


def dijkstra(graph, source):
    """Standard Dijkstra. Returns (dist, prev) dicts.

    ``dist`` holds the lowest cost from ``source`` to every node known
    to the graph (``float("inf")`` when unreachable); ``prev`` holds
    the predecessor on the shortest path (``None`` for the source and
    for unreachable nodes).
    """
    nodes = set(graph.keys())
    for neighbours in graph.values():
        for neighbour, _cost, _link in neighbours:
            nodes.add(neighbour)
    dist = {node: _INF for node in nodes}
    prev = {node: None for node in nodes}
    if source not in dist:
        raise ValueError(f"unknown source node: {source!r}")
    dist[source] = 0
    heap = [(0, source)]
    visited = set()
    while heap:
        cost, node = heapq.heappop(heap)
        if node in visited:
            continue
        visited.add(node)
        if cost != dist[node]:
            continue
        for neighbour, edge_cost, _link in graph.get(node, []):
            new_cost = cost + edge_cost
            if new_cost < dist[neighbour]:
                dist[neighbour] = new_cost
                prev[neighbour] = node
                heapq.heappush(heap, (new_cost, neighbour))
    return dist, prev


def compute_ospf_lsdb():
    """OSPF link-state database derived from the live topology."""
    areas = {}
    for router in routers():
        for area in router.get("ospf_areas") or []:
            areas.setdefault(str(area), []).append(router["id"])
    for area in areas:
        areas[area].sort()
    links = [
        dict(link) for link in LINKS
        if link.get("kind") == "ospf" and link_is_up(link["id"])
    ]
    links.sort(key=lambda link: link["id"])
    return {
        "areas": areas,
        "links": links,
        "summary": dict(AREA_SUMMARY),
        "routers": [
            {
                "id": router["id"],
                "router_id": router.get("router_id"),
                "areas": list(router.get("ospf_areas") or []),
                "abr": bool(router.get("abr")),
            }
            for router in sorted(routers(), key=lambda r: r["id"])
        ],
    }


def _abr_summary_cost():
    """Lowest OSPF cost from the ABR to any area-1 LAN it summarises.

    Real OSPF advertises a summary with the lowest cost to any of its
    component subnets.  Here that is min(dist(ABR -> LAN gateway) + 1)
    over the area-1 LAN gateways (R3, R4).
    """
    abr = AREA_SUMMARY["abr"]
    graph = build_graph()
    dist, _prev = dijkstra(graph, abr)
    costs = []
    for router in routers():
        if 1 not in (router.get("ospf_areas") or []):
            continue
        for entry in _connected_entries(router):
            if entry["kind"] == "lan" and dist.get(router["id"], _INF) != _INF:
                costs.append(dist[router["id"]] + 1)
    return min(costs) if costs else 0


# -------------------------------------------------------------------- BGP
def bgp_best_path(paths):
    """Pick the best BGP path (pure function, no topology dependency).

    Selection order (Cisco BGP best-path algorithm, simplified to the
    knobs this twin tracks):
    highest weight -> highest local_pref -> shortest AS_PATH ->
    lowest origin (IGP < EGP < Incomplete) -> lowest MED ->
    eBGP over iBGP -> lowest advertising router_id (lexicographic).
    Returns the chosen path dict, or None when ``paths`` is empty.
    """
    if not paths:
        return None

    def key(path):
        return (
            -int(path.get("weight", 0)),
            -int(path.get("local_pref", 100)),
            len(path.get("as_path") or []),
            _ORIGIN_RANK.get(path.get("origin", "IGP"), 0),
            int(path.get("med", 0)),
            0 if path.get("ebgp") else 1,
            str(path.get("router_id", "")),
        )

    return min(paths, key=key)


def _bgp_policy_for(a, b):
    policy = BGP_POLICY.get((a, b)) or BGP_POLICY.get((b, a)) or {}
    return {
        "local_pref": int(policy.get("local_pref", 100)),
        "weight": int(policy.get("weight", 0)),
    }


def _bgp_session_state(router_id, neighbor_id, kind):
    """Established/Idle for one BGP session.

    eBGP sessions ride the direct inter-AS link: up iff that link is
    up.  iBGP sessions ride loopbacks over OSPF: up iff the neighbour
    is reachable at all (direct link up, or an OSPF path exists — so
    R2-R4 stays up via R3 when a direct link fails, and an iBGP
    session with no direct link at all, R2-R4, is Established).
    """
    graph = build_graph()
    if kind == "eBGP":
        link = _link_between(router_id, neighbor_id)
        return "Established" if (link is not None and link_is_up(link["id"])) else "Idle"
    link = _link_between(router_id, neighbor_id)
    if link is not None and link_is_up(link["id"]):
        return "Established"
    try:
        dist, _prev = dijkstra(graph, router_id)
    except ValueError:
        return "Idle"
    return "Established" if dist.get(neighbor_id, _INF) != _INF else "Idle"


def _bgp_sessions_for(router_id):
    """[{neighbor, kind, state, as}] for every BGP session of a router."""
    sessions = []
    for a, b, kind in BGP_SESSIONS:
        if a == router_id:
            neighbor = b
        elif b == router_id:
            neighbor = a
        else:
            continue
        neighbor_node = get_node(neighbor)
        sessions.append({
            "neighbor": neighbor,
            "kind": kind,
            "state": _bgp_session_state(router_id, neighbor, kind),
            "as": neighbor_node.get("as") if neighbor_node else None,
        })
    sessions.sort(key=lambda s: s["neighbor"])
    return sessions


def _propagate_bgp():
    """Iterative BGP propagation to convergence.

    Propagation model (deterministic, documented here because the
    twin's BGP is a simulation of the real protocol):

    * Every originator holds its ORIGINATED prefixes locally with
      ``as_path == []`` — a locally originated path carries no AS yet,
      exactly as in real BGP (the AS is only added when the route
      leaves the AS).
    * A router advertises only its current *best* path for a prefix to
      each Established BGP neighbour.
    * Across an eBGP session the advertiser prepends its own AS:
      ``as_path = [advertiser AS] + path``.  Across iBGP the AS_PATH
      is unchanged.
    * A candidate is rejected when the receiving router's own AS is
      already in the AS_PATH (BGP loop prevention), and a router never
      takes back a route its neighbour learned from it (the
      neighbour's ``next_hop`` is this router — split-horizon guard).
    * Local-pref / weight come from BGP_POLICY for the receiving
      session (default local-pref 100, weight 0); origin is IGP and
      MED is 0 throughout.
    * R2 is the route reflector for AS 65001: its iBGP clients
      (R1, R3, R4) learn each other's / other-AS routes via R2.  No
      extra code is needed for this — R2's iBGP sessions to all three
      clients are the reflection path — but non-RR routers only have
      one iBGP peer each, so iBGP split-horizon never blocks a
      reflection in this topology.

    Returns ``best``: {router_id: {prefix: path dict}} at convergence.
    """
    all_routers = [r["id"] for r in routers()]
    router_as = {r["id"]: r.get("as") for r in routers()}
    sessions_by_router = {rid: _bgp_sessions_for(rid) for rid in all_routers}
    established = {
        rid: {s["neighbor"]: s for s in sessions if s["state"] == "Established"}
        for rid, sessions in sessions_by_router.items()
    }
    prefixes = sorted({p for ps in ORIGINATED.values() for p in ps},
                      key=_prefix_sort_key)
    originator = {}
    for router_id, ps in ORIGINATED.items():
        for prefix in ps:
            originator[prefix] = router_id

    def local_path(router_id, prefix):
        return {
            "prefix": prefix,
            "next_hop": router_id,
            "as_path": [],
            "local_pref": 100,
            "weight": 0,
            "origin": "IGP",
            "med": 0,
            "ebgp": False,
            "router_id": router_id,
        }

    def candidates_for(router_id, best):
        """All paths ``router_id`` currently hears, from ``best``."""
        candidates = {prefix: [] for prefix in prefixes}
        if router_id in ORIGINATED:
            for prefix in ORIGINATED[router_id]:
                candidates[prefix].append(local_path(router_id, prefix))
        for neighbor, session in established.get(router_id, {}).items():
            policy = _bgp_policy_for(router_id, neighbor)
            for prefix in prefixes:
                neighbour_best = best.get(neighbor, {}).get(prefix)
                if neighbour_best is None:
                    continue
                if neighbour_best.get("next_hop") == router_id:
                    continue  # neighbour learned it from us; don't take it back
                if session["kind"] == "eBGP":
                    as_path = [router_as[neighbor]] + list(neighbour_best["as_path"])
                else:
                    as_path = list(neighbour_best["as_path"])
                if router_as[router_id] in as_path:
                    continue  # BGP loop prevention
                candidates[prefix].append({
                    "prefix": prefix,
                    "next_hop": neighbor,
                    "as_path": as_path,
                    "local_pref": policy["local_pref"],
                    "weight": policy["weight"],
                    "origin": neighbour_best.get("origin", "IGP"),
                    "med": neighbour_best.get("med", 0),
                    "ebgp": session["kind"] == "eBGP",
                    "router_id": neighbor,
                })
        return candidates

    best = {rid: {} for rid in all_routers}
    for router_id in all_routers:
        for prefix in ORIGINATED.get(router_id, []):
            best[router_id][prefix] = local_path(router_id, prefix)

    for _round in range(20):
        new_best = {rid: {} for rid in all_routers}
        for router_id in all_routers:
            for prefix, candidates in candidates_for(router_id, best).items():
                chosen = bgp_best_path(candidates)
                if chosen is not None:
                    new_best[router_id][prefix] = chosen
        if new_best == best:
            break
        best = new_best
    return best, candidates_for, prefixes


def compute_bgp_table(router_id):
    """BGP table for a router: sessions + all heard paths per prefix.

    ``routes`` contains every candidate path the router hears (from
    each Established neighbour, plus its own locally originated
    routes), each marked ``best`` / ``status`` via :func:`bgp_best_path`.
    """
    _get_router(router_id)
    sessions = _bgp_sessions_for(router_id)
    best, candidates_for, _prefixes = _propagate_bgp()
    candidates = candidates_for(router_id, best)
    routes = []
    for prefix in sorted(candidates, key=_prefix_sort_key):
        heard = candidates[prefix]
        if not heard:
            continue
        chosen = bgp_best_path(heard)
        for path in heard:
            is_best = path is chosen
            routes.append({
                "prefix": prefix,
                "next_hop": path["next_hop"],
                "as_path": list(path["as_path"]),
                "local_pref": path["local_pref"],
                "weight": path["weight"],
                "origin": path["origin"],
                "med": path["med"],
                "ebgp": path["ebgp"],
                "best": bool(is_best),
                "status": "best" if is_best else "not best",
            })
    routes.sort(key=lambda r: (_prefix_sort_key(r["prefix"]), r["next_hop"]))
    return {"router": router_id, "sessions": sessions, "routes": routes}


# -------------------------------------------------------------------- RIB
def compute_rib(router_id):
    """Routing Information Base for a router, sorted by prefix.

    Connected (AD 0) -> eBGP (AD 20) -> OSPF (AD 110) -> iBGP (AD 200):
    when the same prefix is reachable by more than one protocol the
    lowest admin distance wins.  OSPF area rule: routers in area 1
    (and the ABR, R1) see the specific LAN prefixes 192.168.10.0/24
    and 192.168.20.0/24; area-0-only routers see only the summary
    192.168.0.0/19 via R1 instead.  Loopbacks and link /30s are
    visible in both areas.
    """
    router = _get_router(router_id)
    my_areas = router.get("ospf_areas") or []
    my_as = router.get("as")
    abr = AREA_SUMMARY["abr"]
    summary_prefix = AREA_SUMMARY["prefix"]

    best_by_prefix = {}

    def add(route):
        prefix = route["prefix"]
        current = best_by_prefix.get(prefix)
        if current is None:
            best_by_prefix[prefix] = route
            return
        if (route["admin_distance"], route["cost"]) < (
                current["admin_distance"], current["cost"]):
            best_by_prefix[prefix] = route

    # --- Connected ---------------------------------------------------
    for entry in _connected_entries(router):
        add({
            "prefix": entry["prefix"],
            "next_hop": None,
            "cost": 0,
            "protocol": "Connected",
            "area": entry["area"],
            "via": entry["via"],
            "admin_distance": 0,
        })

    # --- OSPF --------------------------------------------------------
    graph = build_graph()
    dist, prev = dijkstra(graph, router_id)
    ospf_best = {}
    for dest in sorted(routers(), key=lambda r: r["id"]):
        dest_id = dest["id"]
        if dest_id == router_id:
            continue
        if dist.get(dest_id, _INF) == _INF:
            continue
        next_hop, via_link = _first_hop(graph, prev, router_id, dest_id)
        if next_hop is None:
            continue
        for entry in _connected_entries(dest):
            prefix = entry["prefix"]
            if entry["kind"] == "lan" and 1 in (dest.get("ospf_areas") or []):
                # Area-1 LAN specific: only area-1 routers and the ABR.
                if router_id != abr and 1 not in my_areas:
                    continue
            cost = dist[dest_id] + (1 if entry["kind"] == "lan" else 0)
            if entry["kind"] == "lan":
                area = 1 if 1 in (dest.get("ospf_areas") or []) else 0
            else:
                # Area of the network itself (common area of its two
                # endpoints for OSPF links; None for eBGP link nets).
                area = entry["area"]
            candidate = {
                "prefix": prefix,
                "next_hop": next_hop,
                "cost": cost,
                "protocol": "OSPF",
                "area": area,
                "via": via_link,
                "admin_distance": 110,
            }
            current = ospf_best.get(prefix)
            if current is None or cost < current["cost"]:
                ospf_best[prefix] = candidate
    for route in ospf_best.values():
        add(route)

    # --- OSPF area summary (via the ABR) ------------------------------
    if router_id == abr or (0 in my_areas and dist.get(abr, _INF) != _INF):
        abr_cost = _abr_summary_cost()
        if router_id == abr:
            summary_route = {
                "prefix": summary_prefix,
                "next_hop": abr,
                "cost": abr_cost,
                "protocol": "OSPF",
                "area": 0,
                "via": None,
                "admin_distance": 110,
            }
        else:
            next_hop, via_link = _first_hop(graph, prev, router_id, abr)
            summary_route = {
                "prefix": summary_prefix,
                "next_hop": next_hop,
                "cost": dist[abr] + abr_cost,
                "protocol": "OSPF",
                "area": 0,
                "via": via_link,
                "admin_distance": 110,
            }
        add(summary_route)

    # --- BGP (prefixes originated in the OTHER AS only) --------------
    bgp_table = compute_bgp_table(router_id)
    origin_as = {}
    for origin_router, ps in ORIGINATED.items():
        origin_node = get_node(origin_router)
        for prefix in ps:
            origin_as[prefix] = origin_node.get("as") if origin_node else None
    for route in bgp_table["routes"]:
        if not route["best"]:
            continue
        if origin_as.get(route["prefix"]) == my_as:
            continue
        if route["next_hop"] == router_id:
            continue
        link = _link_between(router_id, route["next_hop"])
        add({
            "prefix": route["prefix"],
            "next_hop": route["next_hop"],
            "cost": 0,
            "protocol": "BGP",
            "area": None,
            "via": link["id"] if link else None,
            "admin_distance": 20 if route["ebgp"] else 200,
        })

    return sorted(best_by_prefix.values(),
                  key=lambda r: _prefix_sort_key(r["prefix"]))


# ------------------------------------------------------- lookup / tracing
def lookup(router_id, dest_ip):
    """Longest-prefix match over ``compute_rib(router_id)``.

    Returns {"route": route dict | None, "matched_prefix": str | None}.
    No default route exists in the twin, so an unmatched address
    returns None.
    """
    _get_router(router_id)
    try:
        address = ipaddress.ip_address(dest_ip)
    except ValueError:
        raise ValueError(f"invalid destination IP: {dest_ip!r}")
    best_route = None
    best_len = -1
    for route in compute_rib(router_id):
        network = ipaddress.ip_network(route["prefix"])
        if address in network and network.prefixlen > best_len:
            best_route = route
            best_len = network.prefixlen
    return {
        "route": best_route,
        "matched_prefix": best_route["prefix"] if best_route else None,
    }


def _full_graph():
    """All nodes (routers, switches, firewall, hosts) over UP links."""
    graph = {node["id"]: [] for node in NODES}
    for link in LINKS:
        if not link_is_up(link["id"]):
            continue
        a, b = link["a"], link["b"]
        if a in graph and b in graph:
            graph[a].append((b, link["cost"], link["id"]))
            graph[b].append((a, link["cost"], link["id"]))
    return graph


def trace_path(src_host_id, dst_host_id):
    """Shortest path between two nodes over UP links (Dijkstra).

    Returns {"hops": [...], "reachable": bool, "reason": str}.  When
    unreachable, ``reason`` names the down link(s) blocking the
    shortest all-links-up path (e.g. "link L1 down"), or "no path"
    when no path exists even with every link up.
    """
    if get_node(src_host_id) is None:
        return {"hops": [], "reachable": False,
                "reason": f"unknown node: {src_host_id}"}
    if get_node(dst_host_id) is None:
        return {"hops": [], "reachable": False,
                "reason": f"unknown node: {dst_host_id}"}
    if src_host_id == dst_host_id:
        return {"hops": [src_host_id], "reachable": True,
                "reason": "source and destination are the same"}

    graph = _full_graph()
    dist, prev = dijkstra(graph, src_host_id)
    if dist.get(dst_host_id, _INF) != _INF:
        hops = []
        node = dst_host_id
        while node is not None:
            hops.append(node)
            node = prev.get(node)
        hops.reverse()
        return {"hops": hops, "reachable": True,
                "reason": f"shortest path, cost {dist[dst_host_id]}"}

    # Unreachable with current link state: find the blocking link(s).
    all_up_graph = {node["id"]: [] for node in NODES}
    for link in LINKS:
        a, b = link["a"], link["b"]
        all_up_graph[a].append((b, link["cost"], link["id"]))
        all_up_graph[b].append((a, link["cost"], link["id"]))
    _dist, all_prev = dijkstra(all_up_graph, src_host_id)
    if _dist.get(dst_host_id, _INF) == _INF:
        return {"hops": [], "reachable": False, "reason": "no path"}
    hops = []
    node = dst_host_id
    while node is not None:
        hops.append(node)
        node = all_prev.get(node)
    hops.reverse()
    blocking = []
    for a, b in zip(hops, hops[1:]):
        link = _link_between(a, b)
        if link is not None and not link_is_up(link["id"]):
            blocking.append(link["id"])
    if blocking:
        names = ", ".join(f"link {link_id} down" for link_id in blocking)
        return {"hops": [], "reachable": False,
                "reason": f"unreachable: {names}"}
    return {"hops": [], "reachable": False, "reason": "no path"}


# -------------------------------------------------------------------- CLI
def _next_hop_ip(router_id, route):
    """IP of the next-hop router on the route's outgoing link."""
    next_hop = route.get("next_hop")
    if not next_hop:
        return None
    via = route.get("via")
    if via:
        ip = _ip_of(next_hop, via)
        if ip:
            return ip
    return _loopback_ip(next_hop)


def cli_show_ip_route(router_id):
    """Cisco-ish ``show ip route`` generated from the real RIB."""
    _get_router(router_id)
    rib = compute_rib(router_id)
    code = {"Connected": "C", "OSPF": "O", "BGP": "B"}
    lines = [
        "Codes: C - connected, O - OSPF, B - BGP",
        f"Routing Table: {router_id}",
        "Gateway of last resort is not set",
        "",
    ]
    for route in rib:
        letter = code.get(route["protocol"], "?")
        prefix = route["prefix"]
        if route["protocol"] == "Connected":
            if route["via"]:
                iface = _interface_of(router_id, route["via"])
                where = iface["name"] if iface else route["via"]
            else:
                where = "Loopback0"
            lines.append(f"{letter}        {prefix} is directly connected, {where}")
        else:
            nh_ip = _next_hop_ip(router_id, route) or route.get("next_hop") or "0.0.0.0"
            via_text = ""
            if route.get("via"):
                iface = _interface_of(router_id, route["via"])
                if iface:
                    via_text = f", {iface['name']}"
            lines.append(
                f"{letter}        {prefix} "
                f"[{route['admin_distance']}/{route['cost']}] "
                f"via {nh_ip}{via_text}"
            )
    return "\n".join(lines)


def cli_show_ip_ospf_neighbor(router_id):
    """Cisco-ish ``show ip ospf neighbor`` from the real SPF graph."""
    _get_router(router_id)
    graph = build_graph()
    lines = [
        "Neighbor ID     Pri   State           Dead Time   Address         Interface",
    ]
    neighbours = sorted(graph.get(router_id, []), key=lambda item: item[0])
    if not neighbours:
        lines.append("(no OSPF neighbors)")
        return "\n".join(lines)
    for neighbour, _cost, link_id in neighbours:
        neighbour_node = get_node(neighbour)
        neighbour_id = (neighbour_node or {}).get("router_id") or neighbour
        address = _ip_of(neighbour, link_id) or ""
        iface = _interface_of(router_id, link_id)
        interface = iface["name"] if iface else link_id
        lines.append(
            f"{neighbour_id:<16}1     FULL/DR         00:00:35    "
            f"{address:<16}{interface}"
        )
    return "\n".join(lines)


def cli_show_ip_bgp_summary(router_id):
    """Cisco-ish ``show ip bgp summary`` from the real BGP table."""
    router = _get_router(router_id)
    table = compute_bgp_table(router_id)
    router_id_ip = router.get("router_id") or router_id
    local_as = router.get("as")
    lines = [
        f"BGP router identifier {router_id_ip}, local AS {local_as}",
        "BGP table version is 1, main routing table version 1",
        "",
        "Neighbor        V    AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd",
    ]
    for session in table["sessions"]:
        neighbour_node = get_node(session["neighbor"])
        neighbour_id = (neighbour_node or {}).get("router_id") or session["neighbor"]
        pfx_rcd = sum(
            1 for route in table["routes"]
            if route["next_hop"] == session["neighbor"]
        )
        if session["state"] == "Established":
            state = str(pfx_rcd)
            up_down = "00:00:00"
        else:
            state = "Idle"
            up_down = "never"
        lines.append(
            f"{neighbour_id:<16}4 {session['as']!s:<6}0       0         "
            f"1       0   0   {up_down:<8} {state}"
        )
    if not table["sessions"]:
        lines.append("(no BGP neighbors)")
    return "\n".join(lines)
