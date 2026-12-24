import json
import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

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

CLASSES = ["Normal", "PortScan", "DDoS", "BruteForce", "DataExfiltration"]


def generate_dataset(samples_per_class: int = 1200, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    rows = []

    # 1. Normal traffic
    normal_ports = [80, 443, 53, 8080, 22, 123]
    for _ in range(samples_per_class):
        pkt_size = int(np.clip(rng.normal(520, 180), 60, 1500))
        pps = float(np.clip(rng.normal(12, 6), 1, 45))
        rows.append({
            "packet_size": pkt_size,
            "packets_per_sec": pps,
            "bytes_per_sec": pkt_size * pps,
            "dst_port": int(rng.choice(normal_ports)),
            "unique_dst_ports": int(rng.integers(1, 4)),
            "syn_flag_ratio": float(rng.uniform(0.02, 0.25)),
            "duration_ms": float(rng.uniform(20, 800)),
            "protocol_num": int(rng.choice([6, 17], p=[0.78, 0.22])),
            "label": "Normal",
        })

    # 2. Port Scan
    for _ in range(samples_per_class):
        pkt_size = int(np.clip(rng.normal(64, 15), 40, 140))
        pps = float(np.clip(rng.normal(85, 25), 25, 220))
        rows.append({
            "packet_size": pkt_size,
            "packets_per_sec": pps,
            "bytes_per_sec": pkt_size * pps,
            "dst_port": int(rng.integers(1, 10000)),
            "unique_dst_ports": int(rng.integers(12, 80)),
            "syn_flag_ratio": float(rng.uniform(0.75, 1.0)),
            "duration_ms": float(rng.uniform(1, 40)),
            "protocol_num": 6,
            "label": "PortScan",
        })

    # 3. DDoS
    for _ in range(samples_per_class):
        pkt_size = int(np.clip(rng.normal(1100, 300), 64, 1500))
        pps = float(np.clip(rng.normal(450, 140), 180, 1200))
        rows.append({
            "packet_size": pkt_size,
            "packets_per_sec": pps,
            "bytes_per_sec": pkt_size * pps,
            "dst_port": int(rng.choice([80, 443, 53])),
            "unique_dst_ports": int(rng.integers(1, 3)),
            "syn_flag_ratio": float(rng.uniform(0.60, 0.99)),
            "duration_ms": float(rng.uniform(1, 60)),
            "protocol_num": int(rng.choice([6, 17, 1], p=[0.45, 0.40, 0.15])),
            "label": "DDoS",
        })

    # 4. Brute Force
    auth_ports = [22, 21, 3389, 3306, 23]
    for _ in range(samples_per_class):
        pkt_size = int(np.clip(rng.normal(180, 50), 60, 400))
        pps = float(np.clip(rng.normal(55, 18), 20, 130))
        rows.append({
            "packet_size": pkt_size,
            "packets_per_sec": pps,
            "bytes_per_sec": pkt_size * pps,
            "dst_port": int(rng.choice(auth_ports)),
            "unique_dst_ports": int(rng.integers(1, 3)),
            "syn_flag_ratio": float(rng.uniform(0.30, 0.65)),
            "duration_ms": float(rng.uniform(80, 600)),
            "protocol_num": 6,
            "label": "BruteForce",
        })

    # 5. Data Exfiltration
    for _ in range(samples_per_class):
        pkt_size = int(np.clip(rng.normal(1420, 80), 1100, 1500))
        pps = float(np.clip(rng.normal(120, 35), 55, 280))
        rows.append({
            "packet_size": pkt_size,
            "packets_per_sec": pps,
            "bytes_per_sec": pkt_size * pps,
            "dst_port": int(rng.choice([443, 8443, 21, 4444, 53])),
            "unique_dst_ports": int(rng.integers(1, 3)),
            "syn_flag_ratio": float(rng.uniform(0.01, 0.12)),
            "duration_ms": float(rng.uniform(1500, 12000)),
            "protocol_num": int(rng.choice([6, 17], p=[0.85, 0.15])),
            "label": "DataExfiltration",
        })

    return pd.DataFrame(rows).sample(frac=1.0, random_state=seed).reset_index(drop=True)


def main():
    os.makedirs("models", exist_ok=True)
    print("[NetShield] Generating dataset...")
    df = generate_dataset(samples_per_class=1200)

    X = df[FEATURES]
    y = df["label"]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    classifier = RandomForestClassifier(
        n_estimators=150, max_depth=14, random_state=42, n_jobs=-1
    )
    classifier.fit(X_train, y_train)
    y_pred = classifier.predict(X_test)
    accuracy = float((y_pred == y_test).mean())

    print("\n=== Classification Report ===")
    print(classification_report(y_test, y_pred))
    print(f"Overall Accuracy: {accuracy * 100:.2f}%")

    normal_train = X_train[y_train == "Normal"]
    anomaly_detector = IsolationForest(
        n_estimators=120, contamination=0.05, random_state=42
    )
    anomaly_detector.fit(normal_train)

    joblib.dump(classifier, "models/classifier.joblib")
    joblib.dump(anomaly_detector, "models/anomaly_detector.joblib")
    with open("models/metadata.json", "w", encoding="utf-8") as f:
        json.dump({
            "features": FEATURES,
            "classes": CLASSES,
            "accuracy": round(accuracy, 4),
            "train_samples": len(X_train),
            "test_samples": len(X_test),
        }, f, indent=2)

    print("[NetShield] Models saved to ./models/")


if __name__ == "__main__":
    main()