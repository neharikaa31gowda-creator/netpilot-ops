"""Live probing for NetPilot Ops Center.

Every measurement here is REAL: the actual system ``ping`` / ``traceroute``
binaries, real sockets, real DNS and real HTTP requests. Nothing is
simulated and no latency number is ever invented. When a tool is missing
or a check fails, the function returns an honest ``ok=False`` result
describing why -- it never raises for an ordinary failure and never
fabricates data.
"""
import re
import shutil
import socket
import ssl
import subprocess
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx

from app.models import Target

__all__ = [
    "run_ping",
    "run_tcp_check",
    "run_dns",
    "run_http_check",
    "run_traceroute",
    "probe_target",
    "SEEDED_TARGETS",
    "seed_targets",
]


# ---------------------------------------------------------------------------
# ping
# ---------------------------------------------------------------------------

def run_ping(host, count=4):
    """Run the system ping binary against ``host`` and parse real RTTs."""
    if not host:
        return {"ok": False, "rtt_min_ms": None, "rtt_avg_ms": None,
                "rtt_max_ms": None, "loss_pct": 100.0,
                "raw": "no host given"}
    if shutil.which("ping") is None:
        return {"ok": False, "rtt_min_ms": None, "rtt_avg_ms": None,
                "rtt_max_ms": None, "loss_pct": 100.0,
                "raw": "ping not available on this host"}
    try:
        proc = subprocess.run(
            ["ping", "-c", str(count), "-W", "2", str(host)],
            capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        return {"ok": False, "rtt_min_ms": None, "rtt_avg_ms": None,
                "rtt_max_ms": None, "loss_pct": 100.0,
                "raw": "ping timed out after 15s"}
    except FileNotFoundError:
        return {"ok": False, "rtt_min_ms": None, "rtt_avg_ms": None,
                "rtt_max_ms": None, "loss_pct": 100.0,
                "raw": "ping not available on this host"}
    except OSError as exc:
        return {"ok": False, "rtt_min_ms": None, "rtt_avg_ms": None,
                "rtt_max_ms": None, "loss_pct": 100.0,
                "raw": f"ping failed to run: {exc}"}

    raw = (proc.stdout or "") + (proc.stderr or "")
    loss_pct = 100.0
    loss_m = re.search(r"(\d+(?:\.\d+)?)% packet loss", raw)
    if loss_m:
        loss_pct = float(loss_m.group(1))

    rtt_min = rtt_avg = rtt_max = None
    rtt_m = re.search(
        r"(?:rtt|round-trip) min/avg/max/(?:mdev|stddev) = "
        r"([\d.]+)/([\d.]+)/([\d.]+)/[\d.]+ ms", raw)
    if rtt_m:
        rtt_min, rtt_avg, rtt_max = (float(rtt_m.group(1)),
                                     float(rtt_m.group(2)),
                                     float(rtt_m.group(3)))

    # ok only if at least one reply actually came back.
    ok = proc.returncode == 0 and loss_pct < 100.0 and rtt_avg is not None
    return {"ok": ok, "rtt_min_ms": rtt_min, "rtt_avg_ms": rtt_avg,
            "rtt_max_ms": rtt_max, "loss_pct": loss_pct, "raw": raw.strip()}


# ---------------------------------------------------------------------------
# TCP connect
# ---------------------------------------------------------------------------

def run_tcp_check(host, port, timeout=3):
    """Time a real TCP connect to ``host:port``."""
    if not host or port is None:
        return {"ok": False, "rtt_ms": None,
                "error": "no host or port given"}
    start = time.monotonic()
    try:
        with socket.create_connection((str(host), int(port)), timeout=timeout):
            pass
    except (OSError, ValueError) as exc:
        return {"ok": False, "rtt_ms": None, "error": str(exc)}
    rtt_ms = round((time.monotonic() - start) * 1000, 3)
    return {"ok": True, "rtt_ms": rtt_ms, "error": None}


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

def run_dns(host):
    """Resolve ``host`` with the system resolver (real getaddrinfo)."""
    if not host:
        return {"ok": False, "ips": [], "error": "no host given"}
    try:
        infos = socket.getaddrinfo(str(host), None)
    except (socket.gaierror, OSError, UnicodeError, ValueError) as exc:
        # UnicodeError/ValueError: locally-rejected name (e.g. label too
        # long); gaierror: resolver failure. All are honest failures.
        return {"ok": False, "ips": [], "error": str(exc)}
    ips = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    return {"ok": bool(ips), "ips": ips,
            "error": None if ips else "no addresses returned"}


# ---------------------------------------------------------------------------
# HTTP (+ TLS certificate)
# ---------------------------------------------------------------------------

def _tls_info(host, port=443, timeout=5):
    """Fetch the real TLS certificate for ``host:port``.

    Returns {"issuer": str|None, "expires": str|None, "days_left": int|None}.
    """
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
    except (OSError, ssl.SSLError, ValueError):
        return {"issuer": None, "expires": None, "days_left": None}
    issuer = None
    try:
        parts = []
        for rdn in cert.get("issuer", ()):
            for key, value in rdn:
                parts.append(f"{key}={value}")
        issuer = ", ".join(parts) or None
    except (TypeError, ValueError):
        issuer = None
    expires = cert.get("notAfter")
    days_left = None
    if expires:
        try:
            exp_dt = datetime.strptime(expires, "%b %d %H:%M:%S %Y %Z")
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            days_left = (exp_dt - datetime.now(timezone.utc)).days
        except ValueError:
            days_left = None
    return {"issuer": issuer, "expires": expires, "days_left": days_left}


def run_http_check(url):
    """Perform a real HTTP(S) GET and, for https, read the real TLS cert."""
    if not url:
        return {"ok": False, "status": None, "rtt_ms": None, "tls": None,
                "error": "no URL given"}
    url = str(url)
    parsed = urlparse(url)
    is_https = parsed.scheme.lower() == "https"
    tls = None
    start = time.monotonic()
    # trust_env=False: the sandbox/proxy env vars (HTTP_PROXY, NO_PROXY
    # with bracketed IPv6 entries) must not reroute or crash a direct
    # measurement -- the prober measures the target, not a proxy.
    try:
        with httpx.Client(follow_redirects=True, timeout=10,
                          trust_env=False) as client:
            resp = client.get(url)
        rtt_ms = round((time.monotonic() - start) * 1000, 3)
    except (httpx.HTTPError, ValueError) as exc:
        return {"ok": False, "status": None, "rtt_ms": None, "tls": None,
                "error": str(exc)}
    if is_https and parsed.hostname:
        tls = _tls_info(parsed.hostname, parsed.port or 443)
    return {"ok": True, "status": resp.status_code, "rtt_ms": rtt_ms,
            "tls": tls, "error": None}


# ---------------------------------------------------------------------------
# traceroute
# ---------------------------------------------------------------------------

def _parse_traceroute_hop(line):
    """Parse one traceroute output line into {"n", "ip", "rtt_ms"} or None.

    Handles: " 1  127.0.0.1  0.046 ms", " 1  localhost (127.0.0.1)  0.046 ms"
    and " 1  *".
    """
    parts = line.strip().split()
    if len(parts) < 2 or not parts[0].isdigit():
        return None
    n = int(parts[0])
    if parts[1] == "*":
        return {"n": n, "ip": None, "rtt_ms": None}
    ip = parts[1]
    rest = parts[2:]
    if rest and rest[0].startswith("("):
        ip = rest[0].strip("()")
        rest = rest[1:]
    rtt = None
    if rest:
        try:
            rtt = float(rest[0])
        except ValueError:
            rtt = None
    return {"n": n, "ip": ip, "rtt_ms": rtt}


def run_traceroute(host, max_hops=15):
    """Run the system traceroute binary and parse its real hop lines."""
    if not host:
        return {"ok": False, "hops": [], "error": "no host given"}
    if shutil.which("traceroute") is None:
        return {"ok": False, "hops": [],
                "error": "traceroute not available on this host"}
    try:
        proc = subprocess.run(
            ["traceroute", "-m", str(max_hops), "-w", "2", "-q", "1",
             str(host)],
            capture_output=True, text=True, timeout=40)
    except subprocess.TimeoutExpired:
        return {"ok": False, "hops": [],
                "error": "traceroute timed out after 40s"}
    except FileNotFoundError:
        return {"ok": False, "hops": [],
                "error": "traceroute not available on this host"}
    except OSError as exc:
        return {"ok": False, "hops": [], "error": f"traceroute failed: {exc}"}

    hops = []
    for line in (proc.stdout or "").splitlines():
        hop = _parse_traceroute_hop(line)
        if hop is not None:
            hops.append(hop)

    if not hops:
        raw = ((proc.stdout or "") + (proc.stderr or "")).strip()
        return {"ok": False, "hops": [],
                "error": raw or "traceroute returned no hops"}
    ok = any(h["ip"] is not None for h in hops)
    return {"ok": ok, "hops": hops,
            "error": None if ok else "traceroute returned no responding hops"}


# ---------------------------------------------------------------------------
# dispatch
# ---------------------------------------------------------------------------

def probe_target(target):
    """Probe one Target row (or any object with .kind/.host/.port).

    Returns {"ok", "rtt_ms", "loss_pct", "detail"} where detail is the raw,
    JSON-serialisable result dict from the underlying check.
    """
    kind = (getattr(target, "kind", None) or "ping").lower()
    host = getattr(target, "host", None)
    port = getattr(target, "port", None)

    if kind == "ping":
        detail = run_ping(host)
        return {"ok": detail["ok"], "rtt_ms": detail["rtt_avg_ms"],
                "loss_pct": detail["loss_pct"], "detail": detail}
    if kind == "tcp":
        detail = run_tcp_check(host, port or 80)
        return {"ok": detail["ok"], "rtt_ms": detail["rtt_ms"],
                "loss_pct": None, "detail": detail}
    if kind == "dns":
        detail = run_dns(host)
        return {"ok": detail["ok"], "rtt_ms": None,
                "loss_pct": None, "detail": detail}
    if kind == "http":
        url = str(host or "")
        if not url.lower().startswith(("http://", "https://")):
            url = "https://" + url
        detail = run_http_check(url)
        return {"ok": detail["ok"], "rtt_ms": detail["rtt_ms"],
                "loss_pct": None, "detail": detail}
    if kind == "traceroute":
        detail = run_traceroute(host)
        hops = detail.get("hops") or []
        ok = len(hops) >= 1 and any(h.get("ip") for h in hops)
        rtt = hops[-1]["rtt_ms"] if hops else None
        return {"ok": ok, "rtt_ms": rtt, "loss_pct": None, "detail": detail}

    detail = {"ok": False, "error": f"unknown target kind: {kind}"}
    return {"ok": False, "rtt_ms": None, "loss_pct": None, "detail": detail}


# ---------------------------------------------------------------------------
# seeded targets
# ---------------------------------------------------------------------------

SEEDED_TARGETS = [
    {"name": "Cloudflare DNS", "host": "1.1.1.1", "kind": "ping"},
    {"name": "Google DNS", "host": "8.8.8.8", "kind": "ping"},
    {"name": "Google", "host": "https://www.google.com", "kind": "http"},
]


def seed_targets(db):
    """Create the seeded targets if missing (idempotent, matched by name).

    Returns the list of Target rows for all seeded targets.
    """
    targets = []
    for spec in SEEDED_TARGETS:
        existing = db.query(Target).filter(Target.name == spec["name"]).first()
        if existing is None:
            existing = Target(name=spec["name"], host=spec["host"],
                              kind=spec["kind"])
            db.add(existing)
        targets.append(existing)
    db.commit()
    # Make sure JSON-serialisable detail is not the concern here; just
    # confirm the rows are flushed so ids are populated.
    for t in targets:
        db.refresh(t)
    return targets
