# NetPilot Ops Center

I built a network operations centre for a lab network I designed — a digital twin with real routing maths, real live measurements, and a real link to NetPilot for building the lab for real.

**Live demo:** https://netpilot-ops-production.up.railway.app/ — sign in with the demo account (demo@netpilot-ops.app / demo1234).

## What it is

A FastAPI + SQLite app with a dark NOC dashboard. The twin has 6 routers across 2 OSPF areas and 2 BGP autonomous systems (AS 65001 with a route reflector, AS 65002), switches, a firewall and 4 hosts. I can toggle links down and watch it reconverge, trace paths, inspect RIBs, and validate changes before applying them.

![NetPilot Ops Center login](preview-login.png)

## What's real vs simulated

- **Real:** OSPF Dijkstra SPF, BGP best-path selection, longest-prefix lookups, path traces, and CLI outputs — all computed from the twin. Ping, TCP, DNS, HTTP and TLS checks, and traceroute — all measured live against real targets. PCAP parsing (scapy) and multi-vendor configs (Jinja2). The NetPilot MCP client speaks real JSON-RPC 2.0 Streamable HTTP.
- **Simulated (labelled in the UI):** the twin network itself, and the traffic flows. The flows are generated from a seed — they are not real packets.

## Run it

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
./run.sh
```

Open http://localhost:8000 (or set `PORT` to change it). Log in with the demo account:

- Email: `demo@netpilot-ops.app`
- Password: `demo1234`

The background monitor samples the seeded targets (1.1.1.1, 8.8.8.8, google.com) every 30 seconds. You can add your own targets from the Probing page.

## NetPilot

NetPilot (netpilot.io) is where the twin becomes a real lab — but the integration runs one way only, and I verified this inside a real account: NetPilot exposes **no API key and no MCP endpoint on the Plus plan**, and external-agent access is a Pro/Max feature. What does exist is the opposite direction: NetPilot's chat has Options > Connectors > Add connector, which lets NetPilot's agent read from *your* MCP servers.

So this app **is the MCP server**. It exposes `POST /mcp` (JSON-RPC 2.0 Streamable HTTP) with tools: `list_topology`, `get_device`, `get_rib`, `run_probe`, `list_alerts`, `generate_config`, `list_flows`, `get_lab_status`. The NetPilot page shows the MCP URL and API token to paste into NetPilot's Add connector form, plus a live self-test of our own MCP server.

- Set `NETPILOT_OPS_MCP_TOKEN` to fix the API token; otherwise a random one is generated at startup and shown (masked) on the NetPilot page.
- The public MCP URL is the deployed app URL + `/mcp` — so the connector only works once the app has a public link.
- The same page has an **Export for NetPilot** feature: a plain-English prompt + topology JSON to paste into NetPilot chat to build the lab there.

## Features

- **Topology** — interactive SVG map of the twin; click a node for details, toggle any link down/up
- **Routing** — OSPF LSDB, BGP tables with best-path highlighting, per-router RIB, longest-prefix lookup, host-to-host trace, `show ip route` / `show ip ospf neighbor` / `show ip bgp summary`
- **Probing** — ping, TCP, DNS, HTTP(S) with TLS expiry, traceroute; uptime + latency charts
- **Flows** — top talkers, protocol breakdown, bandwidth (simulated)
- **PCAP** — upload a .pcap/.pcapng, get protocol counts, top talkers, retransmissions, DNS queries, HTTP hosts; a sample capture is included
- **Configs** — startup configs for Cisco IOS, Arista EOS, Juniper Junos, Nokia SR Linux, generated from the twin
- **Alerts** — latency, loss, target-down, link-down and BGP-flap rules; acknowledge / resolve
- **Changes** — link-cost, new-prefix and BGP-policy changes with pre/post checks, RIB diff and rollback on failure
- **Live feed** — WebSocket pushes new samples and alerts to the dashboard

## Tests

```bash
.venv/bin/python -m pytest tests/ -q
```

142 tests: routing maths, BGP tiebreaks, live probing against local services, PCAP parsing, config generation, auth, the MCP server (initialize / tools / auth), change validation, and full API coverage.

## Project structure

```
app/
  main.py          FastAPI app — routes, auth, WebSocket, monitor startup
  topology.py      The digital twin (seeded routers, links, BGP sessions)
  routing.py       OSPF Dijkstra, BGP best path, RIB, lookup, trace, CLI
  probing.py       Real ping / TCP / DNS / HTTP / TLS / traceroute
  monitor.py       30 s background sampling loop
  flows.py         Simulated flow generator (seeded, labelled)
  alerts.py        Rule engine, ack/resolve, incidents
  pcap.py          Scapy PCAP parser + sample capture generator
  configs.py       Jinja2 multi-vendor config generator
  changes.py       Change validation with rollback
  netpilot.py      MCP client (JSON-RPC 2.0 Streamable HTTP)
  auth.py          JWT + bcrypt, demo user
  models.py        SQLAlchemy models (SQLite file DB)
frontend/          Vanilla HTML/CSS/JS single-page app (dark NOC theme)
tests/             pytest suite
data/sample.pcap   Real sample capture for the PCAP demo
```

## Notes

- The SQLite database file is created on first run in `data/`. The twin's link state resets to all-up on restart.
- Ping and traceroute need the system `ping`/`traceroute` binaries and permission to send ICMP — the Docker image installs them; on a locked-down machine those checks report honestly instead of faking results.
