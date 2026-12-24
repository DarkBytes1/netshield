import json
import math
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Dict, List

import joblib
import pandas as pd

from intel import get_mitre_info

FEATURES = [
    "packet_size",
    "packets_per_sec",
    "bytes_per_sec",
    "dst_port",
    "unique_dst_ports",
    "syn_flag_ratio",
    "duration_ms",
    "protocol_num",
]

PROTOCOL_MAP = {6: "TCP", 17: "UDP", 1: "ICMP"}

SEVERITY_MAP = {
    "Normal": "LOW",
    "PortScan": "MEDIUM",
    "SYNFlood": "HIGH",
    "BruteForce": "HIGH",
    "ARPSpoofing": "CRITICAL",
    "DNSAnomaly": "MEDIUM",
    "SuspiciousConnection": "HIGH",
    "DataExfiltration": "CRITICAL",
    "DDoS": "CRITICAL",
    "Anomaly": "HIGH",
}

SUSPICIOUS_PORTS = {4444, 5555, 6667, 31337, 1337, 9001}
AUTH_PORTS = {21, 22, 23, 3306, 3389}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = defaultdict(int)
    for ch in text:
        freq[ch] += 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


class NetShieldDetector:
    def __init__(self, model_dir: str | None = None, window_seconds: int = 10):
        base_dir = Path(model_dir) if model_dir else Path(__file__).resolve().parent / "models"
        clf_path = base_dir / "classifier.joblib"
        iso_path = base_dir / "anomaly_detector.joblib"
        cluster_path = base_dir / "cluster_model.joblib"
        meta_path = base_dir / "metadata.json"
        if not (clf_path.exists() and iso_path.exists()):
            raise FileNotFoundError("Models not found! Run `python3 train_model.py` first.")

        self.classifier = joblib.load(clf_path)
        self.anomaly_detector = joblib.load(iso_path)
        self.cluster_bundle = joblib.load(cluster_path) if cluster_path.exists() else None
        self.metadata: Dict[str, Any] = {}
        if meta_path.exists():
            try:
                self.metadata = json.loads(meta_path.read_text(encoding="utf-8"))
            except Exception:
                self.metadata = {}

        self.window_seconds = window_seconds
        self.ip_history: Dict[str, deque] = defaultdict(deque)
        self.arp_table: Dict[str, str] = {}
        self._baseline_sizes: deque = deque(maxlen=250)
        self._baseline_pps: deque = deque(maxlen=250)
        self._baseline_bps: deque = deque(maxlen=250)

    def clear_history(self):
        self.ip_history.clear()
        self.arp_table.clear()

    def get_baseline(self) -> Dict[str, Any]:
        def _stats(vals):
            if not vals:
                return {"mean": 0.0, "max": 0.0, "samples": 0}
            return {
                "mean": round(sum(vals) / len(vals), 1),
                "max": round(max(vals), 1),
                "samples": len(vals),
            }

        return {
            "packet_size": _stats(list(self._baseline_sizes)),
            "packets_per_sec": _stats(list(self._baseline_pps)),
            "bytes_per_sec": _stats(list(self._baseline_bps)),
        }

    def _prune_stale_ips(self, cutoff: float):
        stale = [ip for ip, hist in self.ip_history.items() if not hist or hist[-1][0] < cutoff]
        for ip in stale:
            del self.ip_history[ip]

    def _update_window(self, flow: Dict[str, Any]) -> Dict[str, float]:
        now = time.time()
        history = self.ip_history[flow["src_ip"]]
        history.append((
            now,
            int(flow["dst_port"]),
            int(flow["packet_size"]),
            int(flow.get("is_syn", 0)),
        ))

        cutoff = now - self.window_seconds
        while history and history[0][0] < cutoff:
            history.popleft()

        if len(self.ip_history) > 500:
            self._prune_stale_ips(cutoff)

        count = len(history)
        return {
            "unique_dst_ports": len({item[1] for item in history}),
            "packets_per_sec": count / float(self.window_seconds),
            "bytes_per_sec": sum(item[2] for item in history) / float(self.window_seconds),
            "syn_flag_ratio": sum(item[3] for item in history) / max(count, 1),
        }

    def _apply_rules(self, flow: Dict[str, Any], thresholds: Dict[str, Any]) -> tuple[str | None, List[str]]:
        evidence: List[str] = []
        rule_hit: str | None = None

        src_ip = flow["src_ip"]
        mac = flow.get("mac_addr", "")
        dst_port = int(flow["dst_port"])
        pps = float(flow["packets_per_sec"])
        bps = float(flow["bytes_per_sec"])
        syn_ratio = float(flow["syn_flag_ratio"])
        unique_ports = int(flow["unique_dst_ports"])
        dns_query = str(flow.get("dns_query") or "")

        port_scan_thr = int(thresholds.get("port_scan_threshold", 10))
        syn_ratio_thr = float(thresholds.get("syn_flood_ratio", 0.78))
        syn_pps_thr = float(thresholds.get("syn_flood_pps", 120.0))
        ddos_pps_thr = float(thresholds.get("ddos_pps_threshold", 220.0))
        brute_pps_thr = float(thresholds.get("brute_force_pps", 30.0))
        exfil_bps_thr = float(thresholds.get("exfil_bps_threshold", 90000.0))

        # ARP spoofing check
        if flow.get("is_arp_spoof"):
            rule_hit = "ARPSpoofing"
            evidence.append(f"ARP spoofing detected for {src_ip} claiming MAC {mac}")
        elif mac and src_ip.startswith(("192.168.", "10.", "172.16.")):
            known_mac = self.arp_table.get(src_ip)
            if known_mac and known_mac != mac:
                rule_hit = "ARPSpoofing"
                evidence.append(f"IP-to-MAC changed for {src_ip}: {known_mac} → {mac}")
            else:
                self.arp_table[src_ip] = mac

        if unique_ports >= port_scan_thr:
            rule_hit = rule_hit or "PortScan"
            evidence.append(f"Probed {unique_ports} unique destination ports (threshold ≥ {port_scan_thr})")

        if pps >= ddos_pps_thr:
            rule_hit = rule_hit or "DDoS"
            evidence.append(f"Flood volume {pps:.1f} pkt/s (threshold ≥ {ddos_pps_thr:.0f})")
        elif syn_ratio >= syn_ratio_thr and pps >= syn_pps_thr:
            rule_hit = rule_hit or "SYNFlood"
            evidence.append(f"SYN flag ratio {syn_ratio:.2f} at {pps:.1f} pkt/s")

        if dst_port in AUTH_PORTS and pps >= brute_pps_thr:
            rule_hit = rule_hit or "BruteForce"
            evidence.append(f"Repeated auth attempts on port {dst_port} ({pps:.1f} pkt/s)")

        if dst_port == 53 or flow.get("app_protocol") == "DNS":
            entropy = _shannon_entropy(dns_query)
            if len(dns_query) >= 28 or entropy >= 3.5 or (int(flow["packet_size"]) >= 450 and pps >= 35):
                rule_hit = rule_hit or "DNSAnomaly"
                dns_label = dns_query[:36] if dns_query else f"{flow['packet_size']} B"
                evidence.append(f"Unusual DNS query/size ({dns_label}, entropy {entropy:.2f})")

        if dst_port in SUSPICIOUS_PORTS:
            rule_hit = rule_hit or "SuspiciousConnection"
            evidence.append(f"Connection to high-risk port {dst_port} ({flow.get('app_protocol', 'TCP')})")

        if bps >= exfil_bps_thr and float(flow["duration_ms"]) >= 1500 and flow.get("direction") != "inbound":
            rule_hit = rule_hit or "DataExfiltration"
            evidence.append(f"Sustained outbound transfer {bps / 1024:.1f} KB/s over {float(flow['duration_ms']):.0f} ms")

        return rule_hit, evidence

    def _compute_risk_score(
        self,
        severity: str,
        confidence: float,
        is_anomaly: bool,
        detection_source: str,
        evidence_count: int,
    ) -> int:
        base = {"LOW": 10, "MEDIUM": 45, "HIGH": 70, "CRITICAL": 88}.get(severity, 30)
        if severity == "LOW":
            return min(25, int(base + (15 if is_anomaly else 0)))
        bonus = 0
        if detection_source == "hybrid":
            bonus += 6
        if is_anomaly:
            bonus += 5
        bonus += min(6, evidence_count * 2)
        score = int(base * (0.75 + 0.25 * confidence) + bonus)
        return max(1, min(100, score))

    def analyze_flow(
        self,
        flow: Dict[str, Any],
        use_window: bool = False,
        thresholds: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        enriched = {**flow, **self._update_window(flow)} if use_window else dict(flow)
        thresholds = thresholds or {}
        feature_row = pd.DataFrame([{col: enriched[col] for col in FEATURES}])

        predicted_label = str(self.classifier.predict(feature_row)[0])
        confidence = float(self.classifier.predict_proba(feature_row)[0].max())

        iso_pred = int(self.anomaly_detector.predict(feature_row)[0])
        iso_score = float(self.anomaly_detector.decision_function(feature_row)[0])
        # Avoid noisy borderline false positives on normal traffic & OS-aggregated flows
        is_anomaly = (iso_pred == -1) and (iso_score < -0.08)

        cluster_id = -1
        if self.cluster_bundle:
            try:
                scaled = self.cluster_bundle["scaler"].transform(feature_row)
                cluster_id = int(self.cluster_bundle["kmeans"].predict(scaled)[0])
            except Exception:
                cluster_id = -1

        rule_hit, evidence = self._apply_rules(enriched, thresholds)

        if rule_hit and predicted_label != "Normal":
            display_type = rule_hit if rule_hit in ("ARPSpoofing", "DNSAnomaly", "SYNFlood", "SuspiciousConnection") else predicted_label
            detection_source = "hybrid"
            confidence = max(confidence, 0.88)
        elif rule_hit:
            display_type = rule_hit
            detection_source = "rule"
            confidence = max(confidence, 0.85)
        elif predicted_label != "Normal":
            display_type = predicted_label
            detection_source = "ml"
            evidence.append(f"ML classifier predicted {predicted_label} ({confidence * 100:.1f}% confidence)")
        elif is_anomaly:
            display_type = "Anomaly"
            detection_source = "anomaly"
            evidence.append(f"Isolation Forest outlier score {iso_score:.2f}")
        else:
            display_type = "Normal"
            detection_source = "baseline"

        is_threat = display_type != "Normal"
        if not is_threat:
            self._baseline_sizes.append(float(enriched["packet_size"]))
            self._baseline_pps.append(float(enriched["packets_per_sec"]))
            self._baseline_bps.append(float(enriched["bytes_per_sec"]))

        severity = SEVERITY_MAP.get(display_type, "MEDIUM") if is_threat else "LOW"
        mitre = get_mitre_info(display_type)
        risk_score = self._compute_risk_score(severity, confidence, is_anomaly, detection_source, len(evidence))
        reason = evidence[0] if evidence else self._build_reason(display_type, enriched)

        proto_num = int(enriched["protocol_num"])
        return {
            "timestamp": time.strftime("%H:%M:%S"),
            "src_ip": enriched["src_ip"],
            "dst_ip": enriched["dst_ip"],
            "src_port": int(enriched.get("src_port", 0)),
            "dst_port": int(enriched["dst_port"]),
            "protocol": PROTOCOL_MAP.get(proto_num, f"PROTO-{proto_num}"),
            "app_protocol": str(enriched.get("app_protocol") or PROTOCOL_MAP.get(proto_num, "IP")),
            "direction": str(enriched.get("direction") or "internal"),
            "mac_addr": str(enriched.get("mac_addr") or ""),
            "dns_query": str(enriched.get("dns_query") or ""),
            "packet_size": int(enriched["packet_size"]),
            "packets_per_sec": round(float(enriched["packets_per_sec"]), 1),
            "bytes_per_sec": round(float(enriched["bytes_per_sec"]), 1),
            "unique_dst_ports": int(enriched["unique_dst_ports"]),
            "syn_flag_ratio": round(float(enriched["syn_flag_ratio"]), 2),
            "duration_ms": round(float(enriched["duration_ms"]), 1),
            "attack_type": display_type,
            "is_threat": is_threat,
            "is_anomaly": is_anomaly,
            "cluster_id": cluster_id,
            "confidence": round(confidence * 100, 1),
            "risk_score": risk_score,
            "severity": severity,
            "detection_source": detection_source,
            "mitre_id": mitre["id"],
            "mitre_tactic": mitre["tactic"],
            "reason": reason,
            "evidence": evidence,
        }

    def analyze_pcap_file(self, file_path: str, thresholds: Dict[str, Any] | None = None, max_packets: int = 500) -> Dict[str, Any]:
        from scapy.all import ICMP, IP, TCP, UDP, rdpcap

        packets = rdpcap(file_path, count=max_packets)
        summary = {"total_packets": len(packets), "analyzed": 0, "threats": 0, "by_type": defaultdict(int), "alerts": []}
        temp_ports: Dict[str, set] = defaultdict(set)
        for pkt in packets:
            if not pkt.haslayer(IP):
                continue
            ip_layer = pkt[IP]
            src_port, dst_port, is_syn, proto_num = 0, 0, 0, int(ip_layer.proto)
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
            elif pkt.haslayer(ICMP):
                proto_num = 1

            temp_ports[ip_layer.src].add(dst_port)
            flow = {
                "src_ip": ip_layer.src,
                "dst_ip": ip_layer.dst,
                "src_port": src_port,
                "dst_port": dst_port,
                "packet_size": len(pkt),
                "packets_per_sec": 12.0,
                "bytes_per_sec": float(len(pkt) * 12),
                "unique_dst_ports": len(temp_ports[ip_layer.src]),
                "syn_flag_ratio": float(is_syn),
                "duration_ms": 20.0,
                "protocol_num": proto_num,
                "direction": "internal",
                "app_protocol": PROTOCOL_MAP.get(proto_num, "IP"),
            }
            res = self.analyze_flow(flow, use_window=False, thresholds=thresholds)
            summary["analyzed"] += 1
            if res["is_threat"]:
                summary["threats"] += 1
                summary["by_type"][res["attack_type"]] += 1
                if len(summary["alerts"]) < 40:
                    summary["alerts"].append(res)
        summary["by_type"] = dict(summary["by_type"])
        return summary

    @staticmethod
    def _build_reason(label: str, flow: Dict[str, Any]) -> str:
        if label == "DDoS":
            return f"High packet flood ({flow['packets_per_sec']:.0f} pkt/s)"
        if label == "SYNFlood":
            return f"Abnormal SYN ratio ({flow['syn_flag_ratio']:.2f}) at {flow['packets_per_sec']:.0f} pkt/s"
        if label == "BruteForce":
            return f"Repeated auth attempts on port {int(flow['dst_port'])}"
        if label == "DataExfiltration":
            return f"Large outbound transfer ({flow['bytes_per_sec'] / 1024:.1f} KB/s)"
        if label == "PortScan":
            return f"Multiple ports probed ({int(flow['unique_dst_ports'])} ports)"
        return "Normal traffic"
