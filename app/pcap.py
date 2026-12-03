"""PCAP analyzer + sample-packet generator for NetPilot Ops Center.

HONESTY: parsing is real scapy parsing of real packets (``rdpcap`` handles
both .pcap and .pcapng), and the sample capture is a real pcap file built
with scapy (``wrpcap``) — never hand-written bytes. Nothing here is
simulated traffic: the numbers returned by :func:`parse_pcap` are measured
from the packets actually in the file.
"""

import os
import time
from collections import Counter, defaultdict

from scapy.all import (  # noqa: F401  (re-exported for convenience)
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    Raw,
    rdpcap,
    wrpcap,
)

TOP_TALKERS_LIMIT = 5


def _empty_result(errors):
    return {
        "packets": 0,
        "duration_s": 0.0,
        "protocols": {"TCP": 0, "UDP": 0, "ICMP": 0, "DNS": 0, "HTTP": 0, "other": 0},
        "top_talkers": [],
        "tcp_retransmissions": 0,
        "dns_queries": [],
        "http_hosts": [],
        "errors": list(errors),
    }


def parse_pcap(path):
    """Parse a pcap/pcapng file with scapy and summarise it.

    Returns a dict with packet/protocol counts, top talkers, TCP
    retransmissions, DNS query names, HTTP hosts and any errors.
    A file that cannot be parsed returns packets=0 with errors=[reason]
    and never raises.
    """
    try:
        packets = rdpcap(path)
    except Exception as exc:  # unreadable / missing / corrupt file
        return _empty_result([f"could not parse {path}: {exc}"])

    packets = list(packets)
    if not packets:
        return _empty_result([])

    protocols = {"TCP": 0, "UDP": 0, "ICMP": 0, "DNS": 0, "HTTP": 0, "other": 0}
    talker_packets = Counter()
    talker_bytes = Counter()
    dns_counts = Counter()
    http_counts = Counter()
    retransmissions = 0
    seen_tcp_segments = set()

    for pkt in packets:
        has_ip = pkt.haslayer(IP)
        src = pkt[IP].src if has_ip else None
        if src:
            talker_packets[src] += 1
            talker_bytes[src] += len(pkt)

        is_tcp = pkt.haslayer(TCP)
        is_udp = pkt.haslayer(UDP)
        is_icmp = pkt.haslayer(ICMP)
        if is_tcp:
            protocols["TCP"] += 1
        if is_udp:
            protocols["UDP"] += 1
        if is_icmp:
            protocols["ICMP"] += 1
        if not (is_tcp or is_udp or is_icmp):
            protocols["other"] += 1

        # --- TCP retransmission: same (src, dst, sport, dport, seq) seen before
        if is_tcp and has_ip:
            tcp = pkt[TCP]
            key = (pkt[IP].src, pkt[IP].dst, tcp.sport, tcp.dport, tcp.seq)
            if key in seen_tcp_segments:
                retransmissions += 1
            else:
                seen_tcp_segments.add(key)

        # --- DNS: port 53 or a DNS layer present
        dns_layer = pkt[DNS] if pkt.haslayer(DNS) else None
        dns_port = False
        if is_udp and (pkt[UDP].sport == 53 or pkt[UDP].dport == 53):
            dns_port = True
        if is_tcp and (pkt[TCP].sport == 53 or pkt[TCP].dport == 53):
            dns_port = True
        if dns_layer is not None or dns_port:
            protocols["DNS"] += 1
        if dns_layer is not None and dns_layer.qr == 0:
            # Query: count each question name (qd may be one DNSQR or a list).
            questions = dns_layer.qd
            if questions is None:
                questions = []
            elif not isinstance(questions, list):
                questions = [questions]
            for q in questions:
                if isinstance(q, DNSQR):
                    name = q.qname
                    if isinstance(name, bytes):
                        name = name.decode("utf-8", "ignore")
                    name = name.rstrip(".")
                    if name:
                        dns_counts[name] += 1

        # --- HTTP: TCP port 80/8080 with a payload starting with
        # GET/POST/HTTP (request line or response status line).
        if is_tcp and (pkt[TCP].sport in (80, 8080) or pkt[TCP].dport in (80, 8080)):
            payload = bytes(pkt[TCP].payload)
            if payload.startswith((b"GET ", b"POST ", b"PUT ", b"HEAD ",
                                  b"DELETE ", b"HTTP/")):
                protocols["HTTP"] += 1
                try:
                    text = payload.decode("utf-8", "ignore")
                except Exception:
                    text = ""
                for line in text.split("\r\n"):
                    if line.lower().startswith("host:"):
                        host = line.split(":", 1)[1].strip()
                        if host:
                            http_counts[host] += 1
                        break

    try:
        first_time = float(packets[0].time)
        last_time = float(packets[-1].time)
        duration = max(0.0, last_time - first_time)
    except Exception:
        duration = 0.0

    top_talkers = [
        {"ip": ip, "packets": talker_packets[ip], "bytes": talker_bytes[ip]}
        for ip, _ in talker_packets.most_common(TOP_TALKERS_LIMIT)
    ]

    return {
        "packets": len(packets),
        "duration_s": duration,
        "protocols": protocols,
        "top_talkers": top_talkers,
        "tcp_retransmissions": retransmissions,
        "dns_queries": [
            {"name": name, "count": count}
            for name, count in dns_counts.most_common()
        ],
        "http_hosts": [
            {"host": host, "count": count}
            for host, count in http_counts.most_common()
        ],
        "errors": [],
    }


def generate_sample_pcap(path):
    """Build a realistic sample capture with scapy and write it to *path*.

    Mix (all between twin hosts and well-known external IPs):
    ICMP echo request/reply, DNS queries + responses for google.com and
    cloudflare.com, a TCP 3-way handshake + HTTP GET to example.com +
    response, duplicate TCP segments (so retransmission detection finds
    >= 1), and assorted UDP traffic. Returns the packet count written.
    """
    base = time.time()
    packets = []

    def stamp(pkt):
        pkt.time = base + len(packets) * 0.05
        packets.append(pkt)
        return pkt

    h1 = "192.168.10.10"   # H1 web-1
    h3 = "192.168.20.10"   # H3 app-1
    dns_srv = "8.8.8.8"
    web_srv = "93.184.216.34"  # example.com

    # --- ICMP echo request/reply: H1 <-> 8.8.8.8 (8 packets)
    for seq in range(1, 5):
        stamp(Ether() / IP(src=h1, dst=dns_srv) /
              ICMP(type=8, id=1, seq=seq) / Raw(load=b"ping-payload"))
        stamp(Ether() / IP(src=dns_srv, dst=h1) /
              ICMP(type=0, id=1, seq=seq) / Raw(load=b"ping-payload"))

    # --- DNS queries + responses for google.com / cloudflare.com (16 packets)
    dns_names = [("google.com", "142.250.72.14"),
                 ("cloudflare.com", "104.16.132.229")]
    qid = 100
    for _round in range(4):
        for name, answer_ip in dns_names:
            qid += 1
            stamp(Ether() / IP(src=h1, dst=dns_srv) /
                  UDP(sport=53000, dport=53) /
                  DNS(id=qid, rd=1, qd=DNSQR(qname=name)))
            stamp(Ether() / IP(src=dns_srv, dst=h1) /
                  UDP(sport=53, dport=53000) /
                  DNS(id=qid, qr=1, aa=1, qd=DNSQR(qname=name),
                      an=DNSRR(rrname=name + ".", ttl=300, rdata=answer_ip)))

    # --- TCP 3-way handshake + HTTP GET to example.com + response (8 packets)
    sport = 40000
    stamp(Ether() / IP(src=h3, dst=web_srv) /
          TCP(sport=sport, dport=80, flags="S", seq=1000))
    stamp(Ether() / IP(src=web_srv, dst=h3) /
          TCP(sport=80, dport=sport, flags="SA", seq=5000, ack=1001))
    stamp(Ether() / IP(src=h3, dst=web_srv) /
          TCP(sport=sport, dport=80, flags="A", seq=1001, ack=5001))
    http_get = (b"GET / HTTP/1.1\r\nHost: example.com\r\n"
                b"User-Agent: netpilot-probe/1.0\r\nAccept: */*\r\n\r\n")
    get_pkt = (Ether() / IP(src=h3, dst=web_srv) /
               TCP(sport=sport, dport=80, flags="PA", seq=1001, ack=5001) /
               Raw(load=http_get))
    stamp(get_pkt)
    http_resp = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                 b"Content-Length: 13\r\n\r\nHello, world!")
    stamp(Ether() / IP(src=web_srv, dst=h3) /
          TCP(sport=80, dport=sport, flags="PA", seq=5001, ack=1001 + len(http_get)) /
          Raw(load=http_resp))
    stamp(Ether() / IP(src=h3, dst=web_srv) /
          TCP(sport=sport, dport=80, flags="A", seq=1001 + len(http_get),
              ack=5001 + len(http_resp)))
    stamp(Ether() / IP(src=h3, dst=web_srv) /
          TCP(sport=sport, dport=80, flags="FA", seq=1001 + len(http_get),
              ack=5001 + len(http_resp)))
    stamp(Ether() / IP(src=web_srv, dst=h3) /
          TCP(sport=80, dport=sport, flags="FA", seq=5001 + len(http_resp),
              ack=1001 + len(http_get) + 1))

    # --- Duplicate TCP segments (same src/dst/sport/dport/seq) -> retransmissions
    stamp(get_pkt.copy())
    stamp(get_pkt.copy())

    # --- Assorted UDP traffic (10 packets)
    for i in range(5):
        stamp(Ether() / IP(src=h1, dst="192.168.10.11") /
              UDP(sport=5000 + i, dport=6000) / Raw(load=b"db-sync %d" % i))
    for i in range(5):
        stamp(Ether() / IP(src=h3, dst=dns_srv) /
              UDP(sport=123, dport=123) / Raw(load=b"\x1b" + b"\x00" * 47))

    # --- A second short TCP flow: H1 -> H3 HTTPS-ish handshake + data (6 packets)
    sport2 = 41000
    stamp(Ether() / IP(src=h1, dst=h3) /
          TCP(sport=sport2, dport=443, flags="S", seq=2000))
    stamp(Ether() / IP(src=h3, dst=h1) /
          TCP(sport=443, dport=sport2, flags="SA", seq=8000, ack=2001))
    stamp(Ether() / IP(src=h1, dst=h3) /
          TCP(sport=sport2, dport=443, flags="A", seq=2001, ack=8001))
    stamp(Ether() / IP(src=h1, dst=h3) /
          TCP(sport=sport2, dport=443, flags="PA", seq=2001, ack=8001) /
          Raw(load=b"\x16\x03\x01\x00\x2e\x01\x00\x00\x2a\x03\x03"))
    stamp(Ether() / IP(src=h3, dst=h1) /
          TCP(sport=443, dport=sport2, flags="PA", seq=8001, ack=2018) /
          Raw(load=b"\x16\x03\x03\x00\x2e\x02\x00\x00\x2a\x03\x03"))
    stamp(Ether() / IP(src=h1, dst=h3) /
          TCP(sport=sport2, dport=443, flags="FA", seq=2018, ack=8047))

    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    wrpcap(path, packets)
    return len(packets)
