import os
import random
import threading
from queue import Full, Queue
from typing import Any, Dict

NORMAL_SRC_IPS = ["192.168.1.10", "192.168.1.15", "192.168.1.22", "192.168.1.30"]
ATTACKER_IPS = ["185.220.101.4", "45.134.26.78", "103.214.12.90", "192.168.1.99", "91.240.118.17"]
INTERNAL_SERVERS = ["192.168.1.1", "192.168.1.5", "10.0.0.12"]
EXTERNAL_DESTS = ["142.250.190.46", "1.1.1.1", "8.8.8.8", "104.21.45.12"]

KNOWN_LAN_DEVICES: Dict[str, Dict[str, str]] = {
    "192.168.1.1": {"mac": "00:1A:2B:AA:10:01", "hostname": "gateway-router", "role": "gateway"},
    "192.168.1.5": {"mac": "70:85:C2:44:21:05", "hostname": "app-server-01", "role": "server"},
    "192.168.1.10": {"mac": "3C:22:FB:18:90:10", "hostname": "macbook-admin", "role": "workstation"},
    "192.168.1.15": {"mac": "2C:F0:5D:33:12:15", "hostname": "dell-dev-02", "role": "workstation"},
    "192.168.1.22": {"mac": "B8:27:EB:71:44:22", "hostname": "iot-sensor-pi", "role": "iot"},
    "192.168.1.30": {"mac": "F4:5C:89:62:77:30", "hostname": "finance-laptop", "role": "workstation"},
    "192.168.1.99": {"mac": "08:00:27:DE:AD:99", "hostname": "unknown-vm-99", "role": "unknown"},
}

PORT_APP_MAP = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    123: "NTP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    4444: "C2/Shell",
    5555: "Suspicious",
    6667: "IRC",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    31337: "Backdoor",
}

VALID_ATTACK_TYPES = (
    "Normal",
    "PortScan",
    "SYNFlood",
    "DDoS",
    "BruteForce",
    "ARPSpoofing",
    "DNSAnomaly",
    "SuspiciousConnection",
    "DataExfiltration",
    "Anomaly",
)


def _infer_direction(src_ip: str, dst_ip: str) -> str:
    src_priv = src_ip.startswith(("192.168.", "10.", "172.16."))
    dst_priv = dst_ip.startswith(("192.168.", "10.", "172.16."))
    if src_priv and dst_priv:
        return "internal"
    if src_priv and not dst_priv:
        return "outbound"
    return "inbound"


def _infer_app(dst_port: int, proto_num: int) -> str:
    if proto_num == 1:
        return "ICMP"
    return PORT_APP_MAP.get(dst_port, "TCP" if proto_num == 6 else ("UDP" if proto_num == 17 else f"PROTO-{proto_num}"))


def _mac_for_ip(ip: str) -> str:
    if ip in KNOWN_LAN_DEVICES:
        return KNOWN_LAN_DEVICES[ip]["mac"]
    return f"00:1A:2B:{random.randint(16, 99)}:{random.randint(16, 99)}:{random.randint(16, 99)}"


def _decorate_flow(flow: Dict[str, Any]) -> Dict[str, Any]:
    flow.setdefault("src_port", random.randint(1024, 65000))
    flow.setdefault("direction", _infer_direction(flow["src_ip"], flow["dst_ip"]))
    flow.setdefault("app_protocol", _infer_app(int(flow["dst_port"]), int(flow["protocol_num"])))
    flow.setdefault("mac_addr", _mac_for_ip(flow["src_ip"]))
    flow.setdefault("dns_query", "")
    return flow


def generate_flow_by_type(flow_type: str) -> Dict[str, Any]:
    if flow_type == "Normal":
        pkt_size = random.randint(120, 1200)
        pps = round(random.uniform(2, 26), 1)
        dst_port = random.choice([80, 443, 53, 8080, 22])
        return _decorate_flow({
            "src_ip": random.choice(NORMAL_SRC_IPS),
            "dst_ip": random.choice(EXTERNAL_DESTS + INTERNAL_SERVERS),
            "dst_port": dst_port,
            "packet_size": pkt_size,
            "packets_per_sec": pps,
            "bytes_per_sec": round(pkt_size * pps, 1),
            "unique_dst_ports": random.randint(1, 3),
            "syn_flag_ratio": round(random.uniform(0.03, 0.22), 2),
            "duration_ms": round(random.uniform(25, 650), 1),
            "protocol_num": 17 if dst_port == 53 else random.choices([6, 17], weights=[0.78, 0.22])[0],
            "dns_query": "api.example.com" if dst_port == 53 else "",
        })

    if flow_type == "PortScan":
        pkt_size = random.randint(44, 90)
        pps = round(random.uniform(40, 160), 1)
        return _decorate_flow({
            "src_ip": random.choice(ATTACKER_IPS),
            "dst_ip": random.choice(INTERNAL_SERVERS),
            "dst_port": random.randint(20, 9000),
            "packet_size": pkt_size,
            "packets_per_sec": pps,
            "bytes_per_sec": round(pkt_size * pps, 1),
            "unique_dst_ports": random.randint(15, 72),
            "syn_flag_ratio": round(random.uniform(0.80, 0.99), 2),
            "duration_ms": round(random.uniform(2, 25), 1),
            "protocol_num": 6,
        })

    if flow_type == "SYNFlood":
        pkt_size = random.randint(40, 74)
        pps = round(random.uniform(160, 420), 1)
        return _decorate_flow({
            "src_ip": random.choice(ATTACKER_IPS),
            "dst_ip": "192.168.1.5",
            "dst_port": random.choice([80, 443]),
            "packet_size": pkt_size,
            "packets_per_sec": pps,
            "bytes_per_sec": round(pkt_size * pps, 1),
            "unique_dst_ports": 1,
            "syn_flag_ratio": round(random.uniform(0.90, 0.99), 2),
            "duration_ms": round(random.uniform(1, 15), 1),
            "protocol_num": 6,
            "is_syn": 1,
        })

    if flow_type == "DDoS":
        pkt_size = random.randint(850, 1490)
        pps = round(random.uniform(240, 820), 1)
        return _decorate_flow({
            "src_ip": random.choice(ATTACKER_IPS),
            "dst_ip": "192.168.1.1",
            "dst_port": random.choice([80, 443, 53]),
            "packet_size": pkt_size,
            "packets_per_sec": pps,
            "bytes_per_sec": round(pkt_size * pps, 1),
            "unique_dst_ports": random.randint(1, 2),
            "syn_flag_ratio": round(random.uniform(0.68, 0.98), 2),
            "duration_ms": round(random.uniform(1, 45), 1),
            "protocol_num": random.choices([6, 17, 1], weights=[0.45, 0.40, 0.15])[0],
        })

    if flow_type == "BruteForce":
        pkt_size = random.randint(120, 260)
        pps = round(random.uniform(35, 95), 1)
        return _decorate_flow({
            "src_ip": random.choice(ATTACKER_IPS),
            "dst_ip": random.choice(INTERNAL_SERVERS),
            "dst_port": random.choice([22, 21, 3389, 3306]),
            "packet_size": pkt_size,
            "packets_per_sec": pps,
            "bytes_per_sec": round(pkt_size * pps, 1),
            "unique_dst_ports": random.randint(1, 2),
            "syn_flag_ratio": round(random.uniform(0.32, 0.62), 2),
            "duration_ms": round(random.uniform(100, 500), 1),
            "protocol_num": 6,
        })

    if flow_type == "ARPSpoofing":
        spoofed_ip = "192.168.1.1"
        return _decorate_flow({
            "src_ip": spoofed_ip,
            "dst_ip": random.choice(NORMAL_SRC_IPS),
            "dst_port": 0,
            "packet_size": 60,
            "packets_per_sec": round(random.uniform(18, 45), 1),
            "bytes_per_sec": 1800.0,
            "unique_dst_ports": 1,
            "syn_flag_ratio": 0.0,
            "duration_ms": 5.0,
            "protocol_num": 6,
            "app_protocol": "ARP",
            "mac_addr": f"DE:AD:BE:EF:{random.randint(10, 99)}:{random.randint(10, 99)}",
            "is_arp_spoof": True,
        })

    if flow_type == "DNSAnomaly":
        pkt_size = random.randint(480, 980)
        pps = round(random.uniform(45, 110), 1)
        return _decorate_flow({
            "src_ip": random.choice(["192.168.1.22", "192.168.1.99"]),
            "dst_ip": "8.8.8.8",
            "dst_port": 53,
            "packet_size": pkt_size,
            "packets_per_sec": pps,
            "bytes_per_sec": round(pkt_size * pps, 1),
            "unique_dst_ports": 1,
            "syn_flag_ratio": 0.0,
            "duration_ms": round(random.uniform(10, 80), 1),
            "protocol_num": 17,
            "app_protocol": "DNS",
            "dns_query": f"{''.join(random.choices('abcdef0123456789', k=28))}.fastflux-dns.xyz",
        })

    if flow_type == "SuspiciousConnection":
        pkt_size = random.randint(180, 620)
        pps = round(random.uniform(8, 28), 1)
        port = random.choice([4444, 5555, 6667, 31337])
        return _decorate_flow({
            "src_ip": random.choice(["192.168.1.22", "192.168.1.99"]),
            "dst_ip": random.choice(ATTACKER_IPS),
            "dst_port": port,
            "packet_size": pkt_size,
            "packets_per_sec": pps,
            "bytes_per_sec": round(pkt_size * pps, 1),
            "unique_dst_ports": 1,
            "syn_flag_ratio": round(random.uniform(0.10, 0.35), 2),
            "duration_ms": round(random.uniform(400, 3500), 1),
            "protocol_num": 6,
        })

    if flow_type == "Anomaly":
        pkt_size = random.randint(1350, 1490)
        pps = round(random.uniform(2, 6), 1)
        return _decorate_flow({
            "src_ip": random.choice(ATTACKER_IPS),
            "dst_ip": random.choice(INTERNAL_SERVERS),
            "dst_port": random.choice([123, 8080, 53]),
            "packet_size": pkt_size,
            "packets_per_sec": pps,
            "bytes_per_sec": round(pkt_size * pps * 12, 1),
            "unique_dst_ports": random.randint(2, 4),
            "syn_flag_ratio": round(random.uniform(0.01, 0.04), 2),
            "duration_ms": round(random.uniform(9000, 15000), 1),
            "protocol_num": 17,
        })

    # DataExfiltration
    pkt_size = random.randint(1320, 1500)
    pps = round(random.uniform(75, 220), 1)
    return _decorate_flow({
        "src_ip": random.choice(["192.168.1.22", "192.168.1.99"]),
        "dst_ip": random.choice(ATTACKER_IPS),
        "dst_port": random.choice([443, 8443, 4444]),
        "packet_size": pkt_size,
        "packets_per_sec": pps,
        "bytes_per_sec": round(pkt_size * pps, 1),
        "unique_dst_ports": 1,
        "syn_flag_ratio": round(random.uniform(0.01, 0.09), 2),
        "duration_ms": round(random.uniform(2200, 9500), 1),
        "protocol_num": 6,
    })


def generate_simulated_flow() -> Dict[str, Any]:
    roll = random.random()
    if roll < 0.68:
        return generate_flow_by_type("Normal")
    if roll < 0.75:
        return generate_flow_by_type("PortScan")
    if roll < 0.80:
        return generate_flow_by_type("SYNFlood")
    if roll < 0.85:
        return generate_flow_by_type("DDoS")
    if roll < 0.90:
        return generate_flow_by_type("BruteForce")
    if roll < 0.93:
        return generate_flow_by_type("DNSAnomaly")
    if roll < 0.96:
        return generate_flow_by_type("SuspiciousConnection")
    if roll < 0.98:
        return generate_flow_by_type("ARPSpoofing")
    return generate_flow_by_type("DataExfiltration")


def _parse_proc_ipv4(hex_ip_port: str) -> tuple[str, int]:
    hex_ip, hex_port = hex_ip_port.split(":")
    raw = bytes.fromhex(hex_ip)
    ip = ".".join(str(b) for b in reversed(raw))
    return ip, int(hex_port, 16)


def read_proc_arp() -> list[Dict[str, str]]:
    """Read real LAN IP-to-MAC neighbors from /proc/net/arp (no root required)."""
    entries: list[Dict[str, str]] = []
    if not os.path.exists("/proc/net/arp"):
        return entries
    try:
        with open("/proc/net/arp", "r", encoding="utf-8") as f:
            lines = f.read().splitlines()[1:]
        for line in lines:
            parts = line.split()
            if len(parts) >= 6:
                ip, mac, iface = parts[0], parts[3].upper(), parts[5]
                if mac != "00:00:00:00:00:00":
                    entries.append({"ip": ip, "mac": mac, "iface": iface})
    except Exception:
        pass
    return entries


def read_proc_dev_stats(iface: str | None = None) -> Dict[str, Dict[str, int]]:
    """Read real rx/tx bytes and packets per interface from /proc/net/dev."""
    stats: Dict[str, Dict[str, int]] = {}
    if not os.path.exists("/proc/net/dev"):
        return stats
    try:
        with open("/proc/net/dev", "r", encoding="utf-8") as f:
            lines = f.read().splitlines()[2:]
        for line in lines:
            if ":" not in line:
                continue
            name, rest = line.split(":", 1)
            name = name.strip()
            if name == "lo":
                continue
            if iface and name != iface:
                continue
            nums = [int(x) for x in rest.split()]
            if len(nums) >= 10:
                stats[name] = {
                    "rx_bytes": nums[0],
                    "rx_packets": nums[1],
                    "tx_bytes": nums[8],
                    "tx_packets": nums[9],
                }
    except Exception:
        pass
    return stats


def read_proc_connections() -> list[Dict[str, Any]]:
    """Read real active TCP/UDP connections from /proc/net/{tcp,udp} (no root required)."""
    conns: list[Dict[str, Any]] = []
    for path, proto_num in (("/proc/net/tcp", 6), ("/proc/net/udp", 17)):
        if not os.path.exists(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()[1:]
            for line in lines:
                parts = line.split()
                if len(parts) < 4:
                    continue
                src_ip, src_port = _parse_proc_ipv4(parts[1])
                dst_ip, dst_port = _parse_proc_ipv4(parts[2])
                state_hex = parts[3]
                # Skip unbound listeners (0.0.0.0:0) and pure loopback
                if dst_ip == "0.0.0.0" or (src_ip.startswith("127.") and dst_ip.startswith("127.")):
                    continue
                is_syn = 1 if (proto_num == 6 and state_hex in ("02", "03")) else 0
                conns.append({
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol_num": proto_num,
                    "is_syn": is_syn,
                })
        except Exception:
            continue
    return conns


def start_proc_net_monitor(packet_queue: Queue, stop_event: threading.Event, interval: float = 1.0):
    """Non-root live network monitor using Linux /proc/net/* (real traffic & ARP)."""
    import time

    iface = os.getenv("NETSHIELD_INTERFACE") or None
    prev_dev = read_proc_dev_stats(iface)
    arp_map = {e["ip"]: e["mac"] for e in read_proc_arp()}
    prev_conns: set[tuple] = set()

    while not stop_event.is_set():
        time.sleep(interval)
        if stop_event.is_set():
            break

        curr_dev = read_proc_dev_stats(iface)
        delta_bytes = 0
        delta_pkts = 0
        for name, st in curr_dev.items():
            old = prev_dev.get(name)
            if old:
                delta_bytes += max(0, (st["rx_bytes"] - old["rx_bytes"]) + (st["tx_bytes"] - old["tx_bytes"]))
                delta_pkts += max(0, (st["rx_packets"] - old["rx_packets"]) + (st["tx_packets"] - old["tx_packets"]))
        prev_dev = curr_dev

        # Detect real ARP IP->MAC changes on your LAN
        for entry in read_proc_arp():
            ip, mac = entry["ip"], entry["mac"]
            prev_mac = arp_map.get(ip)
            is_spoof = bool(prev_mac and prev_mac != mac)
            arp_map[ip] = mac
            if is_spoof or prev_mac is None:
                try:
                    packet_queue.put_nowait(_decorate_flow({
                        "src_ip": ip,
                        "dst_ip": "255.255.255.255",
                        "src_port": 0,
                        "dst_port": 0,
                        "packet_size": 60,
                        "packets_per_sec": 1.0,
                        "bytes_per_sec": 60.0,
                        "unique_dst_ports": 1,
                        "syn_flag_ratio": 0.0,
                        "duration_ms": 5.0,
                        "protocol_num": 6,
                        "app_protocol": "ARP",
                        "mac_addr": mac,
                        "is_arp_spoof": is_spoof,
                        "is_syn": 0,
                    }))
                except Full:
                    pass

        conns = read_proc_connections()
        curr_set = {(c["src_ip"], c["src_port"], c["dst_ip"], c["dst_port"], c["protocol_num"]) for c in conns}
        new_conns = [c for c in conns if (c["src_ip"], c["src_port"], c["dst_ip"], c["dst_port"], c["protocol_num"]) not in prev_conns]
        emit_list = new_conns if new_conns else conns[:4]
        prev_conns = curr_set

        per_pkt_size = int(delta_bytes / max(delta_pkts, 1)) if delta_pkts > 0 else 420
        per_pkt_size = max(60, min(per_pkt_size, 1400))
        pps = round(delta_pkts / max(interval, 0.1), 1)
        bps = round(delta_bytes / max(interval, 0.1), 1)
        conn_count = max(len(emit_list), 1)
        flow_pps = round(max(1.0, pps / conn_count), 1)
        flow_bps = round(max(float(per_pkt_size), bps / conn_count), 1)

        for c in emit_list[:8]:
            try:
                packet_queue.put_nowait(_decorate_flow({
                    "src_ip": c["src_ip"],
                    "dst_ip": c["dst_ip"],
                    "src_port": c["src_port"],
                    "dst_port": c["dst_port"],
                    "packet_size": per_pkt_size,
                    "packets_per_sec": flow_pps,
                    "bytes_per_sec": flow_bps,
                    "unique_dst_ports": 1,
                    "syn_flag_ratio": float(c["is_syn"]),
                    "duration_ms": 220.0,
                    "protocol_num": c["protocol_num"],
                    "mac_addr": arp_map.get(c["src_ip"], ""),
                    "is_syn": c["is_syn"],
                }))
            except Full:
                pass


def start_live_sniffer(packet_queue: Queue, stop_event: threading.Event):
    from scapy.all import ARP, DNSQR, ICMP, IP, TCP, UDP, Ether, sniff

    iface = os.getenv("NETSHIELD_INTERFACE") or None

    def handle_packet(pkt):
        if stop_event.is_set():
            return

        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            if int(arp.op) == 2:
                try:
                    packet_queue.put_nowait(_decorate_flow({
                        "src_ip": arp.psrc,
                        "dst_ip": arp.pdst,
                        "src_port": 0,
                        "dst_port": 0,
                        "packet_size": len(pkt),
                        "packets_per_sec": 1.0,
                        "bytes_per_sec": float(len(pkt)),
                        "unique_dst_ports": 1,
                        "syn_flag_ratio": 0.0,
                        "duration_ms": 5.0,
                        "protocol_num": 6,
                        "app_protocol": "ARP",
                        "mac_addr": arp.hwsrc,
                        "is_syn": 0,
                    }))
                except Full:
                    pass
            return

        if not pkt.haslayer(IP):
            return
        ip_layer = pkt[IP]
        src_port, dst_port, is_syn, proto_num = 0, 0, 0, int(ip_layer.proto)
        dns_query = ""
        mac_addr = pkt[Ether].src if pkt.haslayer(Ether) else ""

        if pkt.haslayer(TCP):
            src_port = int(pkt[TCP].sport)
            dst_port = int(pkt[TCP].dport)
            flags = str(pkt[TCP].flags)
            is_syn = 1 if ("S" in flags and "A" not in flags) else 0
            proto_num = 6
        elif pkt.haslayer(UDP):
            src_port = int(pkt[UDP].sport)
            dst_port = int(pkt[UDP].dport)
            proto_num = 17
            if pkt.haslayer(DNSQR):
                try:
                    dns_query = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
                except Exception:
                    dns_query = ""
        elif pkt.haslayer(ICMP):
            proto_num = 1

        try:
            packet_queue.put_nowait(_decorate_flow({
                "src_ip": ip_layer.src,
                "dst_ip": ip_layer.dst,
                "src_port": src_port,
                "dst_port": dst_port,
                "packet_size": len(pkt),
                "packets_per_sec": 1.0,
                "bytes_per_sec": float(len(pkt)),
                "unique_dst_ports": 1,
                "syn_flag_ratio": float(is_syn),
                "duration_ms": 10.0,
                "protocol_num": proto_num,
                "mac_addr": mac_addr,
                "dns_query": dns_query,
                "is_syn": is_syn,
            }))
        except Full:
            pass

    sniff(iface=iface, prn=handle_packet, store=False, stop_filter=lambda _: stop_event.is_set())
