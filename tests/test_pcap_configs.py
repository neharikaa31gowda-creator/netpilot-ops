"""Tests for the PCAP analyzer and multi-vendor config generator."""

import os

import pytest

from app.configs import SUPPORTED_VENDORS, list_devices, render_config
from app.pcap import generate_sample_pcap, parse_pcap


@pytest.fixture(scope="module")
def sample_pcap(tmp_path_factory):
    path = str(tmp_path_factory.mktemp("pcap") / "sample.pcap")
    count = generate_sample_pcap(path)
    return path, count


def test_generate_sample_pcap_writes_parseable_file(sample_pcap):
    path, count = sample_pcap
    assert os.path.exists(path)
    assert 40 <= count <= 60
    result = parse_pcap(path)
    assert result["errors"] == []
    assert result["packets"] == count
    assert result["packets"] >= 40
    assert result["duration_s"] > 0


def test_parse_finds_dns_queries_for_google(sample_pcap):
    path, _ = sample_pcap
    result = parse_pcap(path)
    names = {q["name"]: q["count"] for q in result["dns_queries"]}
    assert "google.com" in names
    assert names["google.com"] >= 1
    assert "cloudflare.com" in names
    assert result["protocols"]["DNS"] >= 8


def test_parse_finds_http_host_example_com(sample_pcap):
    path, _ = sample_pcap
    result = parse_pcap(path)
    hosts = {h["host"]: h["count"] for h in result["http_hosts"]}
    assert "example.com" in hosts
    assert hosts["example.com"] >= 1
    assert result["protocols"]["HTTP"] >= 1
    assert result["protocols"]["TCP"] >= 10


def test_parse_finds_tcp_retransmission(sample_pcap):
    path, _ = sample_pcap
    result = parse_pcap(path)
    assert result["tcp_retransmissions"] >= 1


def test_parse_finds_icmp_and_top_talkers(sample_pcap):
    path, _ = sample_pcap
    result = parse_pcap(path)
    assert result["protocols"]["ICMP"] >= 4
    assert result["protocols"]["UDP"] >= 8
    assert result["top_talkers"], "expected at least one top talker"
    assert result["top_talkers"][0]["packets"] > 0
    assert result["top_talkers"][0]["bytes"] > 0


def test_parse_nonexistent_path_returns_errors():
    result = parse_pcap("/nonexistent/no-such-file.pcap")
    assert result["packets"] == 0
    assert result["errors"], "expected a non-empty errors list"
    assert result["duration_s"] == 0.0


@pytest.mark.parametrize("vendor", SUPPORTED_VENDORS)
def test_render_config_r1_all_vendors(vendor):
    cfg = render_config("R1", vendor)
    assert "core-1" in cfg, f"hostname missing in {vendor} config"
    assert "10.0.0.1" in cfg, f"router-id missing in {vendor} config"
    # eBGP neighbour to R6 (AS 65002), or the R2 interface IP on link L1.
    assert "65002" in cfg or "10.0.12.2" in cfg
    # R1's own interfaces must appear with their IPs.
    assert "10.0.12.1" in cfg
    assert "10.0.13.1" in cfg
    assert "10.0.16.1" in cfg


def test_render_config_r2_arista_route_reflector():
    cfg = render_config("R2", "arista")
    assert "core-2" in cfg
    assert "route-reflector-client" in cfg or "route-reflector client" in cfg
    # R2's iBGP clients are R1/R3/R4 loopbacks.
    assert "10.0.0.1" in cfg
    assert "10.0.0.3" in cfg
    assert "10.0.0.4" in cfg


def test_render_config_r3_juniper_originated_prefix():
    cfg = render_config("R3", "juniper")
    assert "edge-1" in cfg
    assert "10.0.0.3" in cfg
    assert "192.168.10.0/24" in cfg  # originated LAN prefix


def test_render_config_raises_for_unknown_vendor():
    with pytest.raises(ValueError):
        render_config("R1", "huawei")


def test_render_config_raises_for_unknown_device():
    with pytest.raises(ValueError):
        render_config("R99", "cisco")
    with pytest.raises(ValueError):
        render_config("H1", "cisco")  # a host, not a router


def test_list_devices_returns_six_routers():
    devices = list_devices()
    assert len(devices) == 6
    ids = {d["id"] for d in devices}
    assert ids == {"R1", "R2", "R3", "R4", "R5", "R6"}
    by_id = {d["id"]: d for d in devices}
    assert by_id["R1"]["name"] == "core-1"
    assert by_id["R1"]["vendor"] == "cisco"
    assert by_id["R2"]["vendor"] == "arista"
    assert by_id["R5"]["as"] == 65002


def test_supported_vendors():
    assert SUPPORTED_VENDORS == ["cisco", "arista", "juniper", "nokia"]
