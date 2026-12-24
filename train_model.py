import json
import os
import joblib
import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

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
    rf_accuracy = float((y_pred == y_test).mean())
    rf_f1 = float(f1_score(y_test, y_pred, average="macro"))

    print("\n=== Random Forest Classification Report ===")
    report_dict = classification_report(y_test, y_pred, output_dict=True)
    print(classification_report(y_test, y_pred))

    # Secondary boosted model comparison (XGBoost if installed, else HistGradientBoosting)
    booster_name = "HistGradientBoosting"
    try:
        from xgboost import XGBClassifier  # type: ignore

        label_to_idx = {c: i for i, c in enumerate(CLASSES)}
        xgb = XGBClassifier(n_estimators=100, max_depth=6, random_state=42, eval_metric="mlogloss")
        xgb.fit(X_train, y_train.map(label_to_idx))
        xgb_pred = pd.Series(xgb.predict(X_test)).map({i: c for c, i in label_to_idx.items()}).values
        booster_accuracy = float((xgb_pred == y_test.values).mean())
        booster_f1 = float(f1_score(y_test, xgb_pred, average="macro"))
        booster_name = "XGBoost"
    except Exception:
        hgb = HistGradientBoostingClassifier(max_depth=8, random_state=42)
        hgb.fit(X_train, y_train)
        hgb_pred = hgb.predict(X_test)
        booster_accuracy = float((hgb_pred == y_test).mean())
        booster_f1 = float(f1_score(y_test, hgb_pred, average="macro"))

    normal_train = X_train[y_train == "Normal"]
    anomaly_detector = IsolationForest(
        n_estimators=120, contamination=0.05, random_state=42
    )
    anomaly_detector.fit(normal_train)

    # K-Means behavioral clustering profiler
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_train)
    kmeans = KMeans(n_clusters=5, random_state=42, n_init=10)
    kmeans.fit(X_scaled)

    cm = confusion_matrix(y_test, y_pred, labels=CLASSES).tolist()
    importances = {
        feat: round(float(val), 4)
        for feat, val in sorted(
            zip(FEATURES, classifier.feature_importances_),
            key=lambda x: x[1],
            reverse=True,
        )
    }

    per_class = {
        cls: {
            "precision": round(float(report_dict[cls]["precision"]), 4),
            "recall": round(float(report_dict[cls]["recall"]), 4),
            "f1": round(float(report_dict[cls]["f1-score"]), 4),
            "support": int(report_dict[cls]["support"]),
        }
        for cls in CLASSES
        if cls in report_dict
    }

    joblib.dump(classifier, "models/classifier.joblib")
    joblib.dump(anomaly_detector, "models/anomaly_detector.joblib")
    joblib.dump({"scaler": scaler, "kmeans": kmeans}, "models/cluster_model.joblib")

    metadata = {
        "features": FEATURES,
        "classes": CLASSES,
        "accuracy": round(rf_accuracy, 4),
        "macro_f1": round(rf_f1, 4),
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "dataset": "Synthetic CIC-IDS-style (6,000 flows, 5 classes)",
        "supported_datasets": ["CIC-IDS2017", "CSE-CIC-IDS2018", "UNSW-NB15"],
        "models": [
            {"name": "Random Forest", "role": "Supervised Classifier", "accuracy": round(rf_accuracy, 4), "macro_f1": round(rf_f1, 4), "status": "active"},
            {"name": "Isolation Forest", "role": "Anomaly Detector", "contamination": 0.05, "status": "active"},
            {"name": "K-Means", "role": "Behavior Clustering (k=5)", "clusters": 5, "status": "active"},
            {"name": booster_name, "role": "Benchmark Comparison", "accuracy": round(booster_accuracy, 4), "macro_f1": round(booster_f1, 4), "status": "benchmark"},
        ],
        "feature_importances": importances,
        "per_class_metrics": per_class,
        "confusion_matrix": {"labels": CLASSES, "matrix": cm},
    }
    with open("models/metadata.json", "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    print(f"[NetShield] RF Accuracy: {rf_accuracy * 100:.2f}% | {booster_name}: {booster_accuracy * 100:.2f}%")
    print("[NetShield] Models & metadata saved to ./models/")


if __name__ == "__main__":
    main()
