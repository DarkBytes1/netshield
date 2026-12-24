import os
import random
import threading
from queue import Full, Queue
from typing import Any, Dict

NORMAL_SRC_IPS = ["192.168.1.10", "192.168.1.15", "192.168.1.22", "192.168.1.30"]
ATTACKER_IPS = ["185.220.101.4", "45.134.26.78", "103.214.12.90", "192.168.1.99", "91.240.118.17"]
INTERNAL_SERVERS = ["192.168.1.1", "192.168.1.5", "10.0.0.12"]
EXTERNAL_DESTS = ["142.250.190.46", "1.1.1.1", "8.8.8.8", "104.21.45.12"]

VALID_ATTACK_TYPES = ("Normal", "PortScan", "DDoS", "BruteForce", "DataExfiltration", "Anomaly")


def generate_flow_by_type(flow_type: str) -> Dict[str, Any]:
    if flow_type == "Normal":
        pkt_size = random.randint(120, 1200)
        pps = round(random.uniform(2, 26), 1)
        return {
            "src_ip": random.choice(NORMAL_SRC_IPS),
            "dst_ip": random.choice(EXTERNAL_DESTS + INTERNAL_SERVERS),
            "dst_port": random.choice([80, 443, 53, 8080, 22]),
            "packet_size": pkt_size,
            "packets_per_sec": pps,
            "bytes_per_sec": round(pkt_size * pps, 1),
            "unique_dst_ports": random.randint(1, 3),
            "syn_flag_ratio": round(random.uniform(0.03, 0.22), 2),
            "duration_ms": round(random.uniform(25, 650), 1),
            "protocol_num": random.choices([6, 17], weights=[0.78, 0.22])[0],
        }

    if flow_type == "PortScan":
        pkt_size = random.randint(44, 90)
        pps = round(random.uniform(40, 160), 1)
        return {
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
        }

    if flow_type == "DDoS":
        pkt_size = random.randint(850, 1490)
        pps = round(random.uniform(240, 820), 1)
        return {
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
        }

    if flow_type == "BruteForce":
        pkt_size = random.randint(120, 260)
        pps = round(random.uniform(35, 95), 1)
        return {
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
        }

    if flow_type == "Anomaly":
        pkt_size = random.randint(1350, 1490)
        pps = round(random.uniform(2, 6), 1)
        return {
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
        }

    # DataExfiltration
    pkt_size = random.randint(1320, 1500)
    pps = round(random.uniform(75, 220), 1)
    return {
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
    }


def generate_simulated_flow() -> Dict[str, Any]:
    roll = random.random()
    if roll < 0.72:
        return generate_flow_by_type("Normal")
    if roll < 0.81:
        return generate_flow_by_type("PortScan")
    if roll < 0.88:
        return generate_flow_by_type("DDoS")
    if roll < 0.94:
        return generate_flow_by_type("BruteForce")
    return generate_flow_by_type("DataExfiltration")


def start_live_sniffer(packet_queue: Queue, stop_event: threading.Event):
    from scapy.all import ICMP, IP, TCP, UDP, sniff

    iface = os.getenv("NETSHIELD_INTERFACE") or None

    def handle_packet(pkt):
        if stop_event.is_set() or not pkt.haslayer(IP):
            return
        ip_layer = pkt[IP]
        dst_port, is_syn, proto_num = 0, 0, int(ip_layer.proto)

        if pkt.haslayer(TCP):
            dst_port = int(pkt[TCP].dport)
            flags = str(pkt[TCP].flags)
            is_syn = 1 if ("S" in flags and "A" not in flags) else 0
            proto_num = 6
        elif pkt.haslayer(UDP):
            dst_port = int(pkt[UDP].dport)
            proto_num = 17
        elif pkt.haslayer(ICMP):
            proto_num = 1

        try:
            packet_queue.put_nowait({
                "src_ip": ip_layer.src,
                "dst_ip": ip_layer.dst,
                "dst_port": dst_port,
                "packet_size": len(pkt),
                "packets_per_sec": 1.0,
                "bytes_per_sec": float(len(pkt)),
                "unique_dst_ports": 1,
                "syn_flag_ratio": float(is_syn),
                "duration_ms": 10.0,
                "protocol_num": proto_num,
                "is_syn": is_syn,
            })
        except Full:
            pass

    sniff(iface=iface, prn=handle_packet, store=False, stop_filter=lambda _: stop_event.is_set())