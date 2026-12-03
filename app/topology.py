"""NetPilot Ops Center — digital-twin topology seed data.

This is a SIMULATED lab network (a digital twin). It is not a real
production network: the routers, switches, firewall and hosts below are
seeded data used by the routing engine, config generator and dashboards.
Live probing (ping / TCP / DNS / HTTP / traceroute) against real internet
targets is real; everything inside this twin is labelled simulated.
"""

# ---------------------------------------------------------------- nodes
# type: router | switch | firewall | host
# vendor/model are illustrative labels for the config generator.
NODES = [
    {"id": "R1", "name": "core-1", "type": "router", "vendor": "cisco",
     "model": "ISR 4451-X", "as": 65001, "ospf_areas": [0, 1], "abr": True,
     "router_id": "10.0.0.1", "loopback": "10.0.0.1/32",
     "mgmt_ip": "10.0.0.1", "x": 300, "y": 150,
     "interfaces": [
         {"name": "Gig0/0", "ip": "10.0.12.1/30", "link": "L1"},
         {"name": "Gig0/1", "ip": "10.0.13.1/30", "link": "L2"},
         {"name": "Gig0/2", "ip": "10.0.16.1/30", "link": "L6"},
     ]},
    {"id": "R2", "name": "core-2", "type": "router", "vendor": "arista",
     "model": "vEOS 7280", "as": 65001, "ospf_areas": [0], "abr": False,
     "router_id": "10.0.0.2", "loopback": "10.0.0.2/32",
     "mgmt_ip": "10.0.0.2", "x": 500, "y": 120, "bgp_rr": True,
     "interfaces": [
         {"name": "Eth1", "ip": "10.0.12.2/30", "link": "L1"},
         {"name": "Eth2", "ip": "10.0.23.1/30", "link": "L3"},
         {"name": "Eth3", "ip": "10.0.25.1/30", "link": "L5"},
         {"name": "Eth4", "ip": "10.0.26.1/30", "link": "L9"},
     ]},
    {"id": "R3", "name": "edge-1", "type": "router", "vendor": "juniper",
     "model": "MX204", "as": 65001, "ospf_areas": [1], "abr": False,
     "router_id": "10.0.0.3", "loopback": "10.0.0.3/32",
     "mgmt_ip": "10.0.0.3", "x": 280, "y": 330,
     "interfaces": [
         {"name": "ge-0/0/0", "ip": "10.0.13.2/30", "link": "L2"},
         {"name": "ge-0/0/1", "ip": "10.0.23.2/30", "link": "L3"},
         {"name": "ge-0/0/2", "ip": "10.0.34.1/30", "link": "L4"},
         {"name": "ge-0/0/3", "ip": "192.168.10.1/24", "link": "L10"},
     ]},
    {"id": "R4", "name": "edge-2", "type": "router", "vendor": "nokia",
     "model": "SR-1", "as": 65001, "ospf_areas": [1], "abr": False,
     "router_id": "10.0.0.4", "loopback": "10.0.0.4/32",
     "mgmt_ip": "10.0.0.4", "x": 520, "y": 330,
     "interfaces": [
         {"name": "ethernet-1/1", "ip": "10.0.34.2/30", "link": "L4"},
         {"name": "ethernet-1/2", "ip": "10.0.45.1/30", "link": "L7"},
         {"name": "ethernet-1/3", "ip": "192.168.20.1/24", "link": "L14"},
     ]},
    {"id": "R5", "name": "peer-1", "type": "router", "vendor": "cisco",
     "model": "ASR 1001-X", "as": 65002, "ospf_areas": [0], "abr": False,
     "router_id": "10.0.0.5", "loopback": "10.0.0.5/32",
     "mgmt_ip": "10.0.0.5", "x": 700, "y": 300,
     "interfaces": [
         {"name": "Gig0/0", "ip": "10.0.25.2/30", "link": "L5"},
         {"name": "Gig0/1", "ip": "10.0.45.2/30", "link": "L7"},
         {"name": "Gig0/2", "ip": "10.0.56.1/30", "link": "L8"},
     ]},
    {"id": "R6", "name": "peer-2", "type": "router", "vendor": "arista",
     "model": "vEOS 7050", "as": 65002, "ospf_areas": [0], "abr": False,
     "router_id": "10.0.0.6", "loopback": "10.0.0.6/32",
     "mgmt_ip": "10.0.0.6", "x": 700, "y": 120,
     "interfaces": [
         {"name": "Eth1", "ip": "10.0.16.2/30", "link": "L6"},
         {"name": "Eth2", "ip": "10.0.26.2/30", "link": "L9"},
         {"name": "Eth3", "ip": "10.0.56.2/30", "link": "L8"},
         {"name": "Eth4", "ip": "192.168.30.1/24", "link": "L16"},
     ]},
    {"id": "FW1", "name": "fw-perimeter", "type": "firewall", "vendor": "cisco",
     "model": "ASA 5516-X", "as": None, "ospf_areas": [], "abr": False,
     "router_id": None, "loopback": None, "mgmt_ip": "192.168.10.254",
     "x": 180, "y": 330,
     "interfaces": [
         {"name": "Gig0/0", "ip": "192.168.10.254/24", "link": "L10"},
         {"name": "Gig0/1", "ip": "192.168.10.253/24", "link": "L11"},
     ]},
    {"id": "SW1", "name": "access-1", "type": "switch", "vendor": "arista",
     "model": "7050SX", "as": None, "ospf_areas": [], "abr": False,
     "router_id": None, "loopback": None, "mgmt_ip": "192.168.10.250",
     "x": 180, "y": 450,
     "interfaces": [
         {"name": "Eth1", "ip": None, "link": "L11"},
         {"name": "Eth2", "ip": None, "link": "L12"},
         {"name": "Eth3", "ip": None, "link": "L13"},
     ]},
    {"id": "SW2", "name": "access-2", "type": "switch", "vendor": "cisco",
     "model": "C9300", "as": None, "ospf_areas": [], "abr": False,
     "router_id": None, "loopback": None, "mgmt_ip": "192.168.20.250",
     "x": 520, "y": 470,
     "interfaces": [
         {"name": "Gig1/0/1", "ip": None, "link": "L14"},
         {"name": "Gig1/0/2", "ip": None, "link": "L15"},
     ]},
    {"id": "SW3", "name": "access-3", "type": "switch", "vendor": "juniper",
     "model": "EX4300", "as": None, "ospf_areas": [], "abr": False,
     "router_id": None, "loopback": None, "mgmt_ip": "192.168.30.250",
     "x": 830, "y": 300,
     "interfaces": [
         {"name": "ge-0/0/0", "ip": None, "link": "L16"},
         {"name": "ge-0/0/1", "ip": None, "link": "L17"},
     ]},
    {"id": "H1", "name": "web-1", "type": "host", "vendor": None, "model": "Ubuntu 24.04",
     "as": None, "ospf_areas": [], "abr": False, "router_id": None,
     "loopback": None, "mgmt_ip": "192.168.10.10", "x": 110, "y": 550,
     "interfaces": [{"name": "eth0", "ip": "192.168.10.10/24", "link": "L12"}]},
    {"id": "H2", "name": "db-1", "type": "host", "vendor": None, "model": "Ubuntu 24.04",
     "as": None, "ospf_areas": [], "abr": False, "router_id": None,
     "loopback": None, "mgmt_ip": "192.168.10.11", "x": 260, "y": 550,
     "interfaces": [{"name": "eth0", "ip": "192.168.10.11/24", "link": "L13"}]},
    {"id": "H3", "name": "app-1", "type": "host", "vendor": None, "model": "Debian 12",
     "as": None, "ospf_areas": [], "abr": False, "router_id": None,
     "loopback": None, "mgmt_ip": "192.168.20.10", "x": 520, "y": 570,
     "interfaces": [{"name": "eth0", "ip": "192.168.20.10/24", "link": "L15"}]},
    {"id": "H4", "name": "mgmt-1", "type": "host", "vendor": None, "model": "Debian 12",
     "as": None, "ospf_areas": [], "abr": False, "router_id": None,
     "loopback": None, "mgmt_ip": "192.168.30.10", "x": 920, "y": 380,
     "interfaces": [{"name": "eth0", "ip": "192.168.30.10/24", "link": "L17"}]},
]

# ---------------------------------------------------------------- links
# kind: ospf (intra-AS router link) | ebgp (inter-AS) | lan (access)
LINKS = [
    {"id": "L1", "a": "R1", "b": "R2", "network": "10.0.12.0/30", "cost": 10, "kind": "ospf", "up": True},
    {"id": "L2", "a": "R1", "b": "R3", "network": "10.0.13.0/30", "cost": 20, "kind": "ospf", "up": True},
    {"id": "L3", "a": "R2", "b": "R3", "network": "10.0.23.0/30", "cost": 30, "kind": "ospf", "up": True},
    {"id": "L4", "a": "R3", "b": "R4", "network": "10.0.34.0/30", "cost": 10, "kind": "ospf", "up": True},
    {"id": "L5", "a": "R2", "b": "R5", "network": "10.0.25.0/30", "cost": 10, "kind": "ebgp", "up": True},
    {"id": "L6", "a": "R1", "b": "R6", "network": "10.0.16.0/30", "cost": 50, "kind": "ebgp", "up": True},
    {"id": "L7", "a": "R4", "b": "R5", "network": "10.0.45.0/30", "cost": 40, "kind": "ebgp", "up": True},
    {"id": "L8", "a": "R5", "b": "R6", "network": "10.0.56.0/30", "cost": 10, "kind": "ospf", "up": True},
    {"id": "L9", "a": "R2", "b": "R6", "network": "10.0.26.0/30", "cost": 25, "kind": "ebgp", "up": True},
    {"id": "L10", "a": "R3", "b": "FW1", "network": "192.168.10.0/24", "cost": 1, "kind": "lan", "up": True},
    {"id": "L11", "a": "FW1", "b": "SW1", "network": "192.168.10.0/24", "cost": 1, "kind": "lan", "up": True},
    {"id": "L12", "a": "SW1", "b": "H1", "network": "192.168.10.0/24", "cost": 1, "kind": "lan", "up": True},
    {"id": "L13", "a": "SW1", "b": "H2", "network": "192.168.10.0/24", "cost": 1, "kind": "lan", "up": True},
    {"id": "L14", "a": "R4", "b": "SW2", "network": "192.168.20.0/24", "cost": 1, "kind": "lan", "up": True},
    {"id": "L15", "a": "SW2", "b": "H3", "network": "192.168.20.0/24", "cost": 1, "kind": "lan", "up": True},
    {"id": "L16", "a": "R6", "b": "SW3", "network": "192.168.30.0/24", "cost": 1, "kind": "lan", "up": True},
    {"id": "L17", "a": "SW3", "b": "H4", "network": "192.168.30.0/24", "cost": 1, "kind": "lan", "up": True},
]

# ------------------------------------------------------- originated prefixes
# router_id -> list of prefixes it originates (BGP network statements / OSPF
# connected networks). LAN prefixes are originated by their gateway router.
ORIGINATED = {
    "R3": ["192.168.10.0/24"],
    "R4": ["192.168.20.0/24"],
    "R6": ["192.168.30.0/24"],
    "R5": ["203.0.113.0/24"],
    "R2": ["10.0.0.0/24"],  # loopback aggregate
}

# ABR R1 summarises area 1 into area 0 with this summary route.
AREA_SUMMARY = {"abr": "R1", "from_area": 1, "to_area": 0, "prefix": "192.168.0.0/19"}

# BGP sessions: (local router, neighbor router, kind)
BGP_SESSIONS = [
    ("R2", "R1", "iBGP"), ("R2", "R3", "iBGP"), ("R2", "R4", "iBGP"),
    ("R5", "R6", "iBGP"),
    ("R2", "R5", "eBGP"), ("R1", "R6", "eBGP"), ("R4", "R5", "eBGP"),
]
BGP_RR = {"rr": "R2", "clients": ["R1", "R3", "R4"]}

# Default per-session BGP policy knobs (used by best-path selection and
# by the change-validation "BGP policy change" template).
BGP_POLICY = {
    ("R2", "R5"): {"local_pref": 100, "weight": 0},
    ("R1", "R6"): {"local_pref": 100, "weight": 0},
    ("R4", "R5"): {"local_pref": 100, "weight": 0},
    ("R5", "R6"): {"local_pref": 100, "weight": 0},
}

# ------------------------------------------------------------ runtime state
# Link up/down state lives here so a toggle immediately changes SPF/RIB
# results. Reset to all-up on server start.
LINK_STATE = {link["id"]: True for link in LINKS}


def get_node(node_id):
    for n in NODES:
        if n["id"] == node_id:
            return n
    return None


def get_link(link_id):
    for l in LINKS:
        if l["id"] == link_id:
            return l
    return None


def set_link_state(link_id, up):
    """Set a link up/down. Returns the link dict or None."""
    link = get_link(link_id)
    if link is None:
        return None
    LINK_STATE[link_id] = bool(up)
    return link


def link_is_up(link_id):
    return LINK_STATE.get(link_id, True)


def routers():
    return [n for n in NODES if n["type"] == "router"]


def up_links():
    return [l for l in LINKS if link_is_up(l["id"])]


def topology_snapshot():
    """Full twin as JSON-safe dict, with live link state applied."""
    nodes = [dict(n) for n in NODES]
    links = [dict(l, up=link_is_up(l["id"])) for l in LINKS]
    return {"nodes": nodes, "links": links, "simulated": True,
            "originated": ORIGINATED, "area_summary": AREA_SUMMARY,
            "bgp_sessions": [{"a": a, "b": b, "kind": k} for a, b, k in BGP_SESSIONS]}
