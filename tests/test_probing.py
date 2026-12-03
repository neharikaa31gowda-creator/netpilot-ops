"""Tests for app.probing and app.monitor.

All measurements use REAL local resources -- the system ping/traceroute
binaries, real listening sockets, a real local HTTP server, the real
resolver. Nothing is mocked for the measurements themselves.

Environment note: ICMP needs CAP_NET_RAW (or an unprivileged ping
socket). This sandbox blocks both, so the ping-success tests SKIP here
with an explicit reason; they genuinely PASS when run where ICMP is
allowed, e.g. under `unshare -Ur -n` with loopback up, or on the
Railway/Docker deploy host (the Dockerfile installs iputils-ping).
The failure-path tests still run everywhere and assert the honest
ok=False result instead of invented data.
"""
import asyncio
import http.server
import shutil
import socketserver
import subprocess
import tempfile
import threading
from contextlib import contextmanager

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models import Sample, Target
from app.monitor import run_once
from app.probing import (SEEDED_TARGETS, probe_target, run_dns,
                         run_http_check, run_ping, run_tcp_check,
                         run_traceroute, seed_targets)

_ICMP_AVAILABLE = None


def icmp_available():
    """True if this host can actually send ICMP (cached probe)."""
    global _ICMP_AVAILABLE
    if _ICMP_AVAILABLE is None:
        try:
            proc = subprocess.run(
                ["ping", "-c", "1", "-W", "1", "127.0.0.1"],
                capture_output=True, text=True, timeout=10)
            _ICMP_AVAILABLE = proc.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            _ICMP_AVAILABLE = False
    return _ICMP_AVAILABLE


needs_icmp = pytest.mark.skipif(
    not icmp_available(),
    reason="ICMP blocked in this sandbox (no CAP_NET_RAW, "
           "ping_group_range locked); run under `unshare -Ur -n` with lo up "
           "or on the deploy host where ping works")


# ---------------------------------------------------------------------------
# helpers: real local servers
# ---------------------------------------------------------------------------

class _SilentTCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.recv(1024)
        except OSError:
            pass


class _OKHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _serve(server):
    """Start ``server.serve_forever`` in a daemon thread; return it."""
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


@contextmanager
def _running(server):
    """Run a (threading) server for the duration of the ``with`` block.

    Sets daemon_threads=True: CPython's ThreadingMixIn appends the
    handler thread to its join list *before* starting it, so a plain
    ``with server:`` can raise "cannot join thread before it is started"
    if the test closes the server in the split second after connect.
    Daemon handler threads are never joined, and shutdown() here stops
    the serve loop cleanly before close.
    """
    server.daemon_threads = True
    _serve(server)
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def _temp_session_factory():
    """A (session factory, tmp dir) pair bound to a fresh temp SQLite DB.

    The caller must keep the tmp dir alive for the test's duration.
    """
    tmp = tempfile.TemporaryDirectory()
    engine = create_engine(
        f"sqlite:///{tmp.name}/test.db",
        connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine), tmp


# ---------------------------------------------------------------------------
# ping
# ---------------------------------------------------------------------------

@needs_icmp
def test_ping_localhost_succeeds():
    result = run_ping("127.0.0.1", count=2)
    assert result["ok"] is True
    assert result["loss_pct"] == 0.0
    assert result["rtt_min_ms"] is not None
    assert result["rtt_avg_ms"] is not None
    assert result["rtt_max_ms"] is not None
    assert result["rtt_min_ms"] <= result["rtt_avg_ms"] <= result["rtt_max_ms"]
    assert result["rtt_avg_ms"] >= 0


def test_ping_unroutable_fails_honestly():
    # 192.0.2.1 is TEST-NET-1: reserved, never routable.
    result = run_ping("192.0.2.1", count=2)
    assert result["ok"] is False
    assert result["rtt_avg_ms"] is None
    assert result["loss_pct"] == 100.0
    assert result["raw"]  # explains why, never empty on failure


def test_ping_unresolvable_host_fails_honestly():
    # "not a host!!!" is rejected locally by the resolver (no DNS query);
    # the sandbox resolver answers everything else, even .invalid names.
    result = run_ping("not a host!!!", count=1)
    assert result["ok"] is False
    assert result["rtt_avg_ms"] is None
    assert result["raw"]


# ---------------------------------------------------------------------------
# TCP
# ---------------------------------------------------------------------------

def test_tcp_check_open_port_succeeds():
    with _running(socketserver.ThreadingTCPServer(
            ("127.0.0.1", 0), _SilentTCPHandler)) as server:
        port = server.server_address[1]
        result = run_tcp_check("127.0.0.1", port)
    assert result["ok"] is True
    assert result["error"] is None
    assert result["rtt_ms"] is not None
    assert result["rtt_ms"] >= 0


def test_tcp_check_closed_port_fails_honestly():
    result = run_tcp_check("127.0.0.1", 59999)
    assert result["ok"] is False
    assert result["rtt_ms"] is None
    assert result["error"]


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

def test_dns_resolves_localhost():
    result = run_dns("localhost")
    assert result["ok"] is True
    assert "127.0.0.1" in result["ips"]
    assert result["error"] is None


def test_dns_unresolvable_fails_honestly():
    # Rejected locally by the resolver; the sandbox resolver answers
    # everything else, even .invalid names, with a sinkhole address.
    result = run_dns("not a host!!!")
    assert result["ok"] is False
    assert result["ips"] == []
    assert result["error"]


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

def test_http_check_local_server_returns_200():
    with _running(http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), _OKHandler)) as server:
        port = server.server_address[1]
        result = run_http_check(f"http://127.0.0.1:{port}/")
    assert result["ok"] is True
    assert result["status"] == 200
    assert result["rtt_ms"] is not None
    assert result["rtt_ms"] >= 0
    assert result["tls"] is None  # plain http has no certificate
    assert result["error"] is None


def test_http_check_connection_refused_fails_honestly():
    result = run_http_check("http://127.0.0.1:59999/")
    assert result["ok"] is False
    assert result["status"] is None
    assert result["error"]


# ---------------------------------------------------------------------------
# traceroute
# ---------------------------------------------------------------------------

def test_traceroute_localhost():
    if shutil.which("traceroute") is None:
        result = run_traceroute("127.0.0.1")
        assert result["ok"] is False
        assert result["hops"] == []
        assert result["error"] == "traceroute not available on this host"
        return
    result = run_traceroute("127.0.0.1")
    if result["ok"]:
        assert len(result["hops"]) >= 1
        assert result["hops"][0]["ip"] == "127.0.0.1"
        assert result["hops"][0]["rtt_ms"] is not None
    else:
        # Binary present but the sandbox blocks the raw socket it needs:
        # an honest failure with an explanation, never invented hops.
        assert result["hops"] == []
        assert result["error"]


# ---------------------------------------------------------------------------
# probe_target dispatch
# ---------------------------------------------------------------------------

@needs_icmp
def test_probe_target_dispatch_ping():
    target = Target(name="Local ping", host="127.0.0.1", kind="ping")
    result = probe_target(target)
    assert result["ok"] is True
    assert result["rtt_ms"] is not None
    assert result["loss_pct"] == 0.0
    assert result["detail"]["ok"] is True


def test_probe_target_dispatch_dns():
    target = Target(name="Local DNS", host="localhost", kind="dns")
    result = probe_target(target)
    assert result["ok"] is True
    assert result["rtt_ms"] is None
    assert "127.0.0.1" in result["detail"]["ips"]


def test_probe_target_dispatch_tcp_open_port():
    with _running(socketserver.ThreadingTCPServer(
            ("127.0.0.1", 0), _SilentTCPHandler)) as server:
        port = server.server_address[1]
        target = Target(name="Local TCP", host="127.0.0.1", kind="tcp",
                        port=port)
        result = probe_target(target)
    assert result["ok"] is True
    assert result["rtt_ms"] is not None
    assert result["loss_pct"] is None


def test_probe_target_dispatch_http():
    with _running(http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), _OKHandler)) as server:
        port = server.server_address[1]
        target = Target(name="Local HTTP",
                        host=f"http://127.0.0.1:{port}/", kind="http")
        result = probe_target(target)
    assert result["ok"] is True
    assert result["detail"]["status"] == 200


# ---------------------------------------------------------------------------
# seeding + monitor
# ---------------------------------------------------------------------------

def test_seed_targets_idempotent():
    factory, _tmp = _temp_session_factory()
    db = factory()
    try:
        first = seed_targets(db)
        assert [t.name for t in first] == [s["name"] for s in SEEDED_TARGETS]
        second = seed_targets(db)
        assert len(second) == len(SEEDED_TARGETS)
        assert db.query(Target).count() == len(SEEDED_TARGETS)
    finally:
        db.close()


def test_run_once_stores_sample_row():
    factory, _tmp = _temp_session_factory()
    db = factory()
    try:
        db.add(Target(name="Local ping", host="127.0.0.1", kind="ping"))
        db.commit()
    finally:
        db.close()

    broadcasted = []

    async def broadcast(payload):
        broadcasted.append(payload)

    samples = asyncio.run(run_once(factory, broadcast=broadcast))
    assert len(samples) == 1
    assert samples[0]["target_id"] is not None
    assert samples[0]["ok"] in (True, False)  # honest either way
    assert isinstance(samples[0]["detail"], dict)

    db = factory()
    try:
        rows = db.query(Sample).all()
        assert len(rows) == 1
        assert rows[0].target_id == samples[0]["target_id"]
        assert rows[0].ok == samples[0]["ok"]
    finally:
        db.close()

    assert len(broadcasted) == 1
    assert broadcasted[0]["type"] == "sample"
    assert broadcasted[0]["target_id"] == samples[0]["target_id"]
