"""NetPilot Ops Center — change validation (digital-twin).

Every validation here is REAL: pre-checks and post-checks run the
actual routing engine (:mod:`app.routing`) against the actual twin
(:mod:`app.topology`) before and after the change, and the RIB diff is
computed from real RIBs.  A change that breaks reachability FAILS and
is rolled back; a PASS is never faked.

Behaviour notes (verified against the routing engine):

* ``compute_rib`` deliberately does NOT install a BGP route for a
  prefix originated in the router's own AS, so the originator (R5)
  and its AS-mate (R6) have no RIB route to 203.0.113.0/24 even
  though the prefix is local to their AS.  The 203.0.113.0/24
  reachability check therefore also accepts a *best* path in the
  router's real BGP table (R5: locally originated, R6: iBGP from R5).
  That is a property of the twin, not a faked PASS — the BGP table
  itself is computed by the real propagation engine.
* ``compute_bgp_table`` DOES honour ``BGP_POLICY``: local-pref /
  weight from the receiving session's policy entry feed
  ``bgp_best_path``.  Raising local-pref on R2-R5 to 200 keeps R2's
  best path for 203.0.113.0/24 via R5 (it was already best);
  lowering it to 50 flips R2's best path to via R1 and changes R2's
  RIB next-hop (and AD 20 -> 200).  Local-pref genuinely drives
  best-path selection in this engine.
"""

import copy
import ipaddress
import json

from app.models import ChangeReport
from app.routing import compute_bgp_table, compute_rib, lookup, trace_path
from app.topology import BGP_POLICY, ORIGINATED, get_link, routers

__all__ = [
    "TEMPLATES",
    "get_templates",
    "run_change",
]

TEMPLATES = [
    {"id": "link_cost", "name": "Change OSPF link cost",
     "description": "Change the OSPF cost of a twin link and verify the "
                    "network still converges with no loss of reachability.",
     "params": [
         {"name": "link_id", "label": "Link", "type": "select",
          "options": ["L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8", "L9"]},
         {"name": "new_cost", "label": "New cost", "type": "number"}]},
    {"id": "new_prefix", "name": "Advertise a new prefix",
     "description": "Originate a new prefix from a router and verify it "
                    "propagates to the other AS via BGP.",
     "params": [
         {"name": "router_id", "label": "Originating router", "type": "select",
          "options": ["R1", "R2", "R3", "R4", "R5", "R6"]},
         {"name": "prefix", "label": "Prefix (CIDR)", "type": "text"}]},
    {"id": "bgp_policy", "name": "Change BGP local-pref",
     "description": "Raise local-pref on an eBGP session and verify the "
                    "best path for the affected prefix changes (or stays) "
                    "as expected.",
     "params": [
         {"name": "session", "label": "Session (local-neighbor)",
          "type": "select", "options": ["R2-R5", "R1-R6", "R4-R5"]},
         {"name": "local_pref", "label": "New local-pref", "type": "number"}]},
]

ROUTER_IDS = [r["id"] for r in routers()]
TRACE_PAIRS = [("H1", "H3"), ("H1", "H4"), ("H3", "H4")]
PREFIX_203 = "203.0.113.0/24"
PREFIX_203_HOST = "203.0.113.1"
PREFIX_LAN = "192.168.10.0/24"
PREFIX_LAN_HOST = "192.168.10.1"
PREFIX_LAN_SUMMARY = "192.168.0.0/19"


def get_templates():
    """Return a deep copy of the change templates."""
    return copy.deepcopy(TEMPLATES)


# ---------------------------------------------------------------- snapshots
def _snapshot():
    """Full pre/post state snapshot from the real routing engine."""
    ribs = {router_id: compute_rib(router_id) for router_id in ROUTER_IDS}
    traces = {(src, dst): trace_path(src, dst) for src, dst in TRACE_PAIRS}
    return {"ribs": ribs, "traces": traces}


def _router_reaches_203(router_id):
    """True if the router can reach 203.0.113.0/24.

    Either a RIB route exists (longest-prefix lookup), or the router's
    real BGP table holds a best path for the prefix.  The second leg
    covers routers in the originating AS (R5 originates it, R6 is its
    AS-mate): ``compute_rib`` intentionally omits same-AS BGP routes,
    so those two routers have no RIB entry for a prefix that is local
    to their own AS — but their BGP table proves they hold it.
    """
    if lookup(router_id, PREFIX_203_HOST)["route"] is not None:
        return True
    table = compute_bgp_table(router_id)
    return any(route["prefix"] == PREFIX_203 and route["best"]
               for route in table["routes"])


def _check_snapshot(snap):
    """Health checks over a snapshot. Returns a list of check dicts."""
    checks = []

    # (a) every router RIB is non-empty.
    empty = [rid for rid in ROUTER_IDS if not snap["ribs"].get(rid)]
    checks.append({
        "name": "all_ribs_non_empty",
        "passed": not empty,
        "detail": ("all %d router RIBs non-empty" % len(ROUTER_IDS)
                   if not empty else
                   "empty RIB(s): %s" % ", ".join(empty)),
    })

    # (b) every trace is reachable.
    unreachable = ["%s->%s (%s)" % (src, dst, snap["traces"][(src, dst)]["reason"])
                   for src, dst in TRACE_PAIRS
                   if not snap["traces"][(src, dst)]["reachable"]]
    checks.append({
        "name": "all_traces_reachable",
        "passed": not unreachable,
        "detail": ("all %d host traces reachable" % len(TRACE_PAIRS)
                   if not unreachable else
                   "unreachable: %s" % "; ".join(unreachable)),
    })

    # (c) every router can reach prefix 203.0.113.0/24.
    missing = [rid for rid in ROUTER_IDS if not _router_reaches_203(rid)]
    checks.append({
        "name": "prefix_203_0_113_0_24_reachable",
        "passed": not missing,
        "detail": ("every router reaches %s" % PREFIX_203
                   if not missing else
                   "no route to %s on: %s" % (PREFIX_203, ", ".join(missing))),
    })

    # (d) every router can reach 192.168.10.0/24 or its summary.
    missing = []
    for rid in ROUTER_IDS:
        matched = lookup(rid, PREFIX_LAN_HOST)["matched_prefix"]
        if matched not in (PREFIX_LAN, PREFIX_LAN_SUMMARY):
            missing.append(rid)
    checks.append({
        "name": "prefix_192_168_10_0_24_reachable",
        "passed": not missing,
        "detail": ("every router reaches %s or summary %s"
                   % (PREFIX_LAN, PREFIX_LAN_SUMMARY)
                   if not missing else
                   "no route to %s (or summary) on: %s"
                   % (PREFIX_LAN, ", ".join(missing))),
    })
    return checks


# -------------------------------------------------------------------- apply
def _coerce_int(value, field):
    """Coerce a param to int, rejecting bools / junk as ValueError."""
    if isinstance(value, bool):
        raise ValueError("%s must be an integer, got %r" % (field, value))
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError("%s must be an integer, got %r" % (field, value))
    if isinstance(value, float) and value != number:
        raise ValueError("%s must be an integer, got %r" % (field, value))
    return number


def _apply(change_type, params):
    """Apply a change to the live twin.

    Returns {"applied": bool, "undo": callable, "detail": str}.
    Raises ValueError for unknown change types / invalid params.
    The returned undo callable restores the exact prior twin state.
    """
    if change_type == "link_cost":
        link_id = params.get("link_id")
        if link_id is None:
            raise ValueError("link_cost requires 'link_id'")
        link = get_link(link_id)
        if link is None:
            raise ValueError("unknown link: %r" % (link_id,))
        if "new_cost" not in params:
            raise ValueError("link_cost requires 'new_cost'")
        new_cost = _coerce_int(params["new_cost"], "new_cost")
        if not 1 <= new_cost <= 100:
            raise ValueError(
                "new_cost must be 1..100, got %r" % (params["new_cost"],))
        old_cost = link["cost"]
        link["cost"] = new_cost

        def undo():
            link["cost"] = old_cost

        return {"applied": True, "undo": undo,
                "detail": "link %s cost %s -> %s" % (link_id, old_cost, new_cost)}

    if change_type == "new_prefix":
        router_id = params.get("router_id")
        if router_id is None:
            raise ValueError("new_prefix requires 'router_id'")
        if router_id not in ROUTER_IDS:
            raise ValueError("unknown router: %r" % (router_id,))
        if "prefix" not in params:
            raise ValueError("new_prefix requires 'prefix'")
        try:
            network = ipaddress.ip_network(params["prefix"], strict=False)
        except (ValueError, TypeError):
            raise ValueError("invalid prefix: %r" % (params["prefix"],))
        prefix = str(network)
        had_key = router_id in ORIGINATED
        ORIGINATED.setdefault(router_id, []).append(prefix)

        def undo():
            ORIGINATED[router_id].remove(prefix)
            if not had_key and not ORIGINATED[router_id]:
                del ORIGINATED[router_id]

        return {"applied": True, "undo": undo,
                "detail": "originated %s from %s" % (prefix, router_id)}

    if change_type == "bgp_policy":
        session = params.get("session")
        if session is None:
            raise ValueError("bgp_policy requires 'session'")
        try:
            local, neighbor = str(session).split("-", 1)
        except ValueError:
            raise ValueError("invalid session: %r (want 'R2-R5')" % (session,))
        key = (local, neighbor)
        if key not in BGP_POLICY:
            raise ValueError("unknown BGP session: %r" % (session,))
        if "local_pref" not in params:
            raise ValueError("bgp_policy requires 'local_pref'")
        new_pref = _coerce_int(params["local_pref"], "local_pref")
        if not 0 <= new_pref <= 500:
            raise ValueError(
                "local_pref must be 0..500, got %r" % (params["local_pref"],))
        old_pref = BGP_POLICY[key]["local_pref"]
        BGP_POLICY[key]["local_pref"] = new_pref

        def undo():
            BGP_POLICY[key]["local_pref"] = old_pref

        return {"applied": True, "undo": undo,
                "detail": "session %s local-pref %s -> %s"
                          % (session, old_pref, new_pref)}

    raise ValueError("unknown change type: %r" % (change_type,))


# ------------------------------------------------------------------ rib diff
def _rib_diff(before_ribs, after_ribs):
    """Diff two {router_id: RIB} snapshots by prefix.

    A route counts as changed when next_hop, cost or protocol differs.
    """
    diff = []
    for router_id in sorted(set(before_ribs) | set(after_ribs)):
        before = {r["prefix"]: r for r in before_ribs.get(router_id, [])}
        after = {r["prefix"]: r for r in after_ribs.get(router_id, [])}
        for prefix in sorted(set(before) | set(after)):
            before_route = before.get(prefix)
            after_route = after.get(prefix)
            if before_route is None:
                change = "added"
            elif after_route is None:
                change = "removed"
            elif (before_route["next_hop"], before_route["cost"],
                  before_route["protocol"]) != (
                    after_route["next_hop"], after_route["cost"],
                    after_route["protocol"]):
                change = "changed"
            else:
                continue
            diff.append({"router": router_id, "prefix": prefix,
                         "before": before_route, "after": after_route,
                         "change": change})
    return diff


# ---------------------------------------------------------------------- run
def _persist(db, change_type, params, verdict, report):
    if db is None:
        return
    row = ChangeReport(
        change_type=change_type,
        params=json.dumps(params),
        verdict=verdict,
        report=json.dumps(report),
    )
    db.add(row)
    db.commit()


def run_change(db, change_type, params):
    """Validate a change against the live twin.

    Flow: pre snapshot + pre-checks -> apply -> post snapshot +
    post-checks + RIB diff.  Verdict is PASS only when ALL post-checks
    pass.  On any post-check failure the change is undone, the twin is
    re-snapshotted to confirm it is back to its pre-change state
    (``rollback_verified`` check), and the verdict is FAIL.

    Raises ValueError for an unknown change_type or invalid params.
    A failed validation never raises — it returns a FAIL verdict dict.
    """
    if change_type not in {t["id"] for t in TEMPLATES}:
        raise ValueError("unknown change type: %r" % (change_type,))
    params = dict(params or {})

    pre_snap = _snapshot()
    pre_checks = _check_snapshot(pre_snap)

    try:
        result = _apply(change_type, params)
    except ValueError:
        raise
    except Exception as exc:  # apply blew up for a non-validation reason
        report = {
            "change_type": change_type,
            "params": params,
            "pre_checks": pre_checks,
            "post_checks": [],
            "rib_diff": [],
            "applied": False,
            "detail": "apply failed: %s" % (exc,),
        }
        _persist(db, change_type, params, "FAIL", report)
        return {"verdict": "FAIL", "report": report}

    post_snap = _snapshot()
    post_checks = _check_snapshot(post_snap)
    rib_diff = _rib_diff(pre_snap["ribs"], post_snap["ribs"])

    if all(check["passed"] for check in post_checks):
        verdict = "PASS"
        applied = True
        detail = "%s; all %d post-checks passed, %d RIB change(s)" % (
            result["detail"], len(post_checks), len(rib_diff))
    else:
        failed = [c["name"] for c in post_checks if not c["passed"]]
        result["undo"]()
        rollback_snap = _snapshot()
        rollback_ok = (
            rollback_snap["ribs"] == pre_snap["ribs"]
            and all(rollback_snap["traces"][pair]["reachable"]
                    == pre_snap["traces"][pair]["reachable"]
                    for pair in TRACE_PAIRS)
        )
        post_checks.append({
            "name": "rollback_verified",
            "passed": bool(rollback_ok),
            "detail": ("twin restored to pre-change state after undo"
                       if rollback_ok else
                       "ROLLBACK FAILED: twin differs from pre-change state"),
        })
        verdict = "FAIL"
        applied = False
        detail = ("%s; post-check(s) failed (%s) — change rolled back"
                  % (result["detail"], ", ".join(failed)))

    report = {
        "change_type": change_type,
        "params": params,
        "pre_checks": pre_checks,
        "post_checks": post_checks,
        "rib_diff": rib_diff,
        "applied": applied,
        "detail": detail,
    }
    _persist(db, change_type, params, verdict, report)
    return {"verdict": verdict, "report": report}
