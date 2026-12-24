import json
import os
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Dict

import joblib
import pandas as pd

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
    "BruteForce": "HIGH",
    "DataExfiltration": "CRITICAL",
    "DDoS": "CRITICAL",
    "Anomaly": "HIGH",
}


class NetShieldDetector:
    def __init__(self, model_dir: str | None = None, window_seconds: int = 10):
        base_dir = Path(model_dir) if model_dir else Path(__file__).resolve().parent / "models"
        clf_path = base_dir / "classifier.joblib"
        iso_path = base_dir / "anomaly_detector.joblib"
        meta_path = base_dir / "metadata.json"
        if not (clf_path.exists() and iso_path.exists()):
            raise FileNotFoundError("Models not found! Run `python3 train_model.py` first.")

        self.classifier = joblib.load(clf_path)
        self.anomaly_detector = joblib.load(iso_path)
        self.metadata: Dict[str, Any] = {}
        if meta_path.exists():
            try:
                self.metadata = json.loads(meta_path.read_text(encoding="utf-8"))
            except Exception:
                self.metadata = {}
        self.window_seconds = window_seconds
        self.ip_history: Dict[str, deque] = defaultdict(deque)

    def clear_history(self):
        self.ip_history.clear()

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

    def analyze_flow(self, flow: Dict[str, Any], use_window: bool = False) -> Dict[str, Any]:
        enriched = {**flow, **self._update_window(flow)} if use_window else dict(flow)
        feature_row = pd.DataFrame([{col: enriched[col] for col in FEATURES}])

        predicted_label = str(self.classifier.predict(feature_row)[0])
        confidence = float(self.classifier.predict_proba(feature_row)[0].max())

        iso_pred = int(self.anomaly_detector.predict(feature_row)[0])
        iso_score = float(self.anomaly_detector.decision_function(feature_row)[0])
        is_anomaly = iso_pred == -1

        port_scan_detected = enriched["unique_dst_ports"] >= 10
        if port_scan_detected and predicted_label == "Normal":
            predicted_label = "PortScan"
            confidence = max(confidence, 0.90)

        is_threat = predicted_label != "Normal" or is_anomaly
        if predicted_label == "Normal" and is_anomaly:
            display_type = "Anomaly"
            reason = f"Abnormal traffic pattern (score {iso_score:.2f})"
        elif port_scan_detected:
            display_type = "PortScan"
            reason = f"Scanned {int(enriched['unique_dst_ports'])} unique ports rapidly"
        elif predicted_label != "Normal":
            display_type = predicted_label
            reason = self._build_reason(predicted_label, enriched)
        else:
            display_type = "Normal"
            reason = "Normal traffic"

        proto_num = int(enriched["protocol_num"])
        return {
            "timestamp": time.strftime("%H:%M:%S"),
            "src_ip": enriched["src_ip"],
            "dst_ip": enriched["dst_ip"],
            "dst_port": int(enriched["dst_port"]),
            "protocol": PROTOCOL_MAP.get(proto_num, f"PROTO-{proto_num}"),
            "packet_size": int(enriched["packet_size"]),
            "packets_per_sec": round(float(enriched["packets_per_sec"]), 1),
            "bytes_per_sec": round(float(enriched["bytes_per_sec"]), 1),
            "unique_dst_ports": int(enriched["unique_dst_ports"]),
            "syn_flag_ratio": round(float(enriched["syn_flag_ratio"]), 2),
            "duration_ms": round(float(enriched["duration_ms"]), 1),
            "attack_type": display_type,
            "is_threat": is_threat,
            "is_anomaly": is_anomaly,
            "confidence": round(confidence * 100, 1),
            "severity": SEVERITY_MAP.get(display_type, "MEDIUM") if is_threat else "LOW",
            "reason": reason,
        }

    @staticmethod
    def _build_reason(label: str, flow: Dict[str, Any]) -> str:
        if label == "DDoS":
            return f"High packet flood ({flow['packets_per_sec']:.0f} pkt/s)"
        if label == "BruteForce":
            return f"Repeated auth attempts on port {int(flow['dst_port'])}"
        if label == "DataExfiltration":
            return f"Large outbound transfer ({flow['bytes_per_sec'] / 1024:.1f} KB/s)"
        if label == "PortScan":
            return f"Multiple ports probed ({int(flow['unique_dst_ports'])} ports)"
        return "Suspicious connection detected"