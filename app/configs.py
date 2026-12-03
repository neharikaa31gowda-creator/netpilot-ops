"""Multi-vendor startup-config generator for NetPilot Ops Center.

Configs are rendered from the real digital-twin data in ``app.topology``
(router identities, interfaces, links, originated prefixes, BGP sessions
and route-reflector state) through Jinja2 templates in
``app/config_templates/`` — one template per vendor, in that vendor's
native syntax. No per-device config text is hardcoded in Python.
"""

import ipaddress
import os

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from app.topology import (
    AREA_SUMMARY,
    BGP_RR,
    BGP_SESSIONS,
    LINKS,
    NODES,
    ORIGINATED,
    get_node,
    routers,
)

SUPPORTED_VENDORS = ["cisco", "arista", "juniper", "nokia"]

_TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "config_templates")


def _cidr_parts(cidr):
    """Split '10.0.12.1/30' into ip / prefix / netmask / network / wildcard."""
    iface = ipaddress.ip_interface(cidr)
    net = iface.network
    wildcard = ipaddress.IPv4Address(int(net.hostmask))
    return {
        "ip": str(iface.ip),
        "prefix": net.prefixlen,
        "netmask": str(net.netmask),
        "network": str(net.network_address),
        "wildcard": str(wildcard),
    }


def _link_area(link):
    """OSPF area for a link: the area common to both endpoints.

    Links whose endpoints share no area (e.g. R2 area 0 <-> R3 area 1)
    fall back to the backbone, area 0.
    """
    a = get_node(link["a"])
    b = get_node(link["b"])
    common = sorted(set(a.get("ospf_areas") or []) &
                    set(b.get("ospf_areas") or []))
    if common:
        return common[0]
    return 0


def _device_links(device):
    """This router's interfaces, enriched with link/peer/area/cost data."""
    enriched = []
    for iface in device.get("interfaces") or []:
        link = next((l for l in LINKS if l["id"] == iface.get("link")), None)
        if link is None:
            continue
        peer_id = link["b"] if link["a"] == device["id"] else link["a"]
        peer = get_node(peer_id)
        peer_iface = None
        if peer:
            peer_iface = next(
                (i for i in peer.get("interfaces") or []
                 if i.get("link") == link["id"]), None)
        parts = _cidr_parts(iface["ip"]) if iface.get("ip") else None
        peer_parts = (_cidr_parts(peer_iface["ip"])
                      if peer_iface and peer_iface.get("ip") else None)
        # OSPF area: for a LAN link use this router's own (first) area;
        # for router-router links use the area common to both endpoints.
        if link["kind"] == "lan":
            areas = device.get("ospf_areas") or [0]
            area = areas[0]
        else:
            area = _link_area(link)
        enriched.append({
            "name": iface["name"],
            "ip": parts["ip"] if parts else None,
            "prefix": parts["prefix"] if parts else None,
            "netmask": parts["netmask"] if parts else None,
            "network": parts["network"] if parts else None,
            "wildcard": parts["wildcard"] if parts else None,
            "cidr": iface.get("ip"),
            "link_id": link["id"],
            "link_network": link["network"],
            "link_cost": link["cost"],
            "link_kind": link["kind"],
            "area": area,
            "peer_id": peer_id,
            "peer_name": peer["name"] if peer else peer_id,
            "peer_ip": peer_parts["ip"] if peer_parts else None,
            "peer_router_id": peer.get("router_id") if peer else None,
            "peer_as": peer.get("as") if peer else None,
        })
    return enriched


def _bgp_neighbors(device):
    """BGP sessions involving this router, with neighbour addressing.

    iBGP peers are reached on their loopback (router-id); eBGP peers are
    reached on the directly-connected interface IP of the shared link
    (realistic for eBGP peering on a /30). Route-reflector-client status
    is derived from BGP_RR.
    """
    neighbors = []
    is_rr = BGP_RR.get("rr") == device["id"]
    clients = BGP_RR.get("clients") or []
    for a, b, kind in BGP_SESSIONS:
        if a != device["id"] and b != device["id"]:
            continue
        peer_id = b if a == device["id"] else a
        peer = get_node(peer_id)
        if peer is None:
            continue
        if kind == "iBGP":
            neighbor_ip = peer["router_id"]
        else:
            # eBGP: peer's interface IP on the link shared with this router.
            neighbor_ip = peer["router_id"]
            for link in _device_links(device):
                if link["peer_id"] == peer_id and link["peer_ip"]:
                    neighbor_ip = link["peer_ip"]
                    break
        neighbors.append({
            "peer_id": peer_id,
            "peer_name": peer["name"],
            "peer_router_id": peer["router_id"],
            "neighbor_ip": neighbor_ip,
            "remote_as": peer["as"],
            "kind": kind,
            "is_rr_client": bool(is_rr and kind == "iBGP" and peer_id in clients),
        })
    neighbors.sort(key=lambda n: (n["kind"], n["peer_id"]))
    return neighbors


def _device_context(device):
    """Full render context for one router, all derived from topology.py."""
    originated = []
    for prefix in ORIGINATED.get(device["id"], []):
        parts = _cidr_parts(prefix + "/32" if "/" not in prefix else prefix)
        originated.append({
            "prefix": prefix,
            "network": parts["network"],
            "netmask": parts["netmask"],
            "wildcard": parts["wildcard"],
            "prefixlen": parts["prefix"],
        })
    loopback = None
    if device.get("loopback"):
        loopback = _cidr_parts(device["loopback"])
    summary = None
    if AREA_SUMMARY.get("abr") == device["id"]:
        parts = _cidr_parts(AREA_SUMMARY["prefix"])
        summary = dict(AREA_SUMMARY,
                       network=parts["network"], netmask=parts["netmask"],
                       wildcard=parts["wildcard"], prefixlen=parts["prefix"])
    return {
        "device": device,
        "nodes": NODES,
        "routers": routers(),
        "links": _device_links(device),
        "originated": originated,
        "bgp_neighbors": _bgp_neighbors(device),
        "is_rr": BGP_RR.get("rr") == device["id"],
        "rr_clients": list(BGP_RR.get("clients") or []),
        "area_summary": summary,
        "loopback": loopback,
    }


def list_devices():
    """The 6 twin routers, as plain dicts (id, name, vendor, ...)."""
    return [
        {
            "id": r["id"],
            "name": r["name"],
            "vendor": r["vendor"],
            "model": r["model"],
            "as": r["as"],
            "router_id": r["router_id"],
            "loopback": r["loopback"],
            "mgmt_ip": r["mgmt_ip"],
            "ospf_areas": list(r.get("ospf_areas") or []),
            "abr": bool(r.get("abr")),
            "bgp_rr": bool(r.get("bgp_rr")),
            "interfaces": [
                {"name": i["name"], "ip": i.get("ip"), "link": i.get("link")}
                for i in r.get("interfaces") or []
            ],
        }
        for r in routers()
    ]


def render_config(device_id, vendor):
    """Render the startup config for router *device_id* in *vendor* syntax.

    Raises ValueError for an unknown device or an unsupported vendor.
    """
    if vendor not in SUPPORTED_VENDORS:
        raise ValueError(
            f"unsupported vendor {vendor!r}; supported: {SUPPORTED_VENDORS}")
    device = get_node(device_id)
    if device is None or device.get("type") != "router":
        raise ValueError(f"unknown router device {device_id!r}")

    env = Environment(
        loader=FileSystemLoader(_TEMPLATE_DIR),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = env.get_template(f"{vendor}.j2")
    return template.render(**_device_context(device))
