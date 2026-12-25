import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = (
    "/tmp/netshield.db"
    if os.getenv("VERCEL")
    else str(BASE_DIR / "netshield.db")
)

DEFAULT_SETTINGS: Dict[str, Any] = {
    "port_scan_threshold": 10,
    "syn_flood_ratio": 0.78,
    "syn_flood_pps": 120.0,
    "ddos_pps_threshold": 220.0,
    "brute_force_pps": 30.0,
    "exfil_bps_threshold": 90000.0,
    "alert_suppress_seconds": 15,
    "auto_incident_risk": 75,
    "browser_notifications_enabled": True,
    "email_notifications_enabled": False,
    "notification_email": "",
    "abuseipdb_api_key": os.getenv("ABUSEIPDB_API_KEY", ""),
    "virustotal_api_key": os.getenv("VIRUSTOTAL_API_KEY", ""),
}


class NetShieldDB:
    def __init__(self, db_path: str | None = None):
        self.db_path = db_path or os.getenv("NETSHIELD_DB_PATH", DEFAULT_DB_PATH)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._seed_settings()

    def _init_schema(self):
        with self._lock:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    src_port INTEGER DEFAULT 0,
                    dst_port INTEGER DEFAULT 0,
                    protocol TEXT NOT NULL,
                    app_protocol TEXT DEFAULT '',
                    direction TEXT DEFAULT 'internal',
                    attack_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER DEFAULT 0,
                    confidence REAL DEFAULT 0.0,
                    reason TEXT NOT NULL,
                    evidence TEXT DEFAULT '[]',
                    mitre_id TEXT DEFAULT '',
                    mitre_tactic TEXT DEFAULT '',
                    detection_source TEXT DEFAULT 'ml',
                    status TEXT DEFAULT 'open',
                    duplicate_count INTEGER DEFAULT 1,
                    is_anomaly INTEGER DEFAULT 0,
                    packet_size INTEGER DEFAULT 0,
                    packets_per_sec REAL DEFAULT 0.0,
                    bytes_per_sec REAL DEFAULT 0.0,
                    unique_dst_ports INTEGER DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT DEFAULT 'open',
                    src_ip TEXT NOT NULL,
                    attack_types TEXT DEFAULT '[]',
                    risk_score INTEGER DEFAULT 0,
                    alert_count INTEGER DEFAULT 1,
                    notes TEXT DEFAULT '[]',
                    evidence TEXT DEFAULT '[]',
                    response_actions TEXT DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    created_ts REAL NOT NULL,
                    updated_at TEXT NOT NULL,
                    resolved_at TEXT
                );

                CREATE TABLE IF NOT EXISTS devices (
                    ip TEXT PRIMARY KEY,
                    mac TEXT NOT NULL,
                    hostname TEXT DEFAULT '',
                    vendor TEXT DEFAULT 'Unknown',
                    role TEXT DEFAULT 'host',
                    status TEXT DEFAULT 'online',
                    is_unexpected INTEGER DEFAULT 0,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    last_seen_ts REAL NOT NULL,
                    packet_count INTEGER DEFAULT 0,
                    bytes_total INTEGER DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS traffic_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    label TEXT NOT NULL,
                    normal_count INTEGER DEFAULT 0,
                    threat_count INTEGER DEFAULT 0,
                    total_bytes INTEGER DEFAULT 0,
                    avg_pps REAL DEFAULT 0.0
                );

                CREATE TABLE IF NOT EXISTS flow_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    timestamp TEXT NOT NULL,
                    mode TEXT DEFAULT 'simulate',
                    capture_source TEXT DEFAULT 'simulate',
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    src_port INTEGER DEFAULT 0,
                    dst_port INTEGER DEFAULT 0,
                    protocol TEXT NOT NULL,
                    app_protocol TEXT DEFAULT '',
                    direction TEXT DEFAULT 'internal',
                    packet_size INTEGER DEFAULT 0,
                    packets_per_sec REAL DEFAULT 0.0,
                    bytes_per_sec REAL DEFAULT 0.0,
                    attack_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER DEFAULT 0,
                    is_threat INTEGER DEFAULT 0,
                    confidence REAL DEFAULT 0.0,
                    mitre_id TEXT DEFAULT '',
                    reason TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS threat_intel_cache (
                    indicator TEXT PRIMARY KEY,
                    indicator_type TEXT NOT NULL,
                    reputation TEXT NOT NULL,
                    score INTEGER DEFAULT 0,
                    country TEXT DEFAULT 'Unknown',
                    org TEXT DEFAULT 'Unknown',
                    tags TEXT DEFAULT '[]',
                    source TEXT DEFAULT 'local_heuristic',
                    summary TEXT DEFAULT '',
                    checked_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS blocked_ips (
                    ip TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    action TEXT DEFAULT 'contain',
                    created_at TEXT NOT NULL,
                    active INTEGER DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    ts REAL NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT DEFAULT 'system',
                    target TEXT DEFAULT '',
                    details TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def _seed_settings(self):
        with self._lock:
            for k, v in DEFAULT_SETTINGS.items():
                self._conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                    (k, json.dumps(v)),
                )
            self._conn.commit()

    def get_settings(self, redact_secrets: bool = False) -> Dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT key, value FROM settings").fetchall()
        data = dict(DEFAULT_SETTINGS)
        for row in rows:
            try:
                data[row["key"]] = json.loads(row["value"])
            except Exception:
                data[row["key"]] = row["value"]
        if redact_secrets:
            for secret_key in ("abuseipdb_api_key", "virustotal_api_key"):
                raw = str(data.get(secret_key, ""))
                data[secret_key + "_configured"] = bool(raw)
                data[secret_key] = ("•" * 8 + raw[-4:]) if len(raw) > 4 else ("•" * len(raw) if raw else "")
        return data

    def update_settings(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            for k, v in updates.items():
                if k not in DEFAULT_SETTINGS:
                    continue
                if k in ("abuseipdb_api_key", "virustotal_api_key") and isinstance(v, str) and v.startswith("•"):
                    continue
                self._conn.execute(
                    "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                    (k, json.dumps(v)),
                )
            self._conn.commit()
        return self.get_settings()

    def log_audit(self, action: str, target: str = "", details: str = "", actor: str = "admin"):
        now_ts = time.time()
        ts_str = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit_logs (timestamp, ts, action, actor, target, details) VALUES (?, ?, ?, ?, ?, ?)",
                (ts_str, now_ts, action, actor, target, details),
            )
            self._conn.commit()

    def list_audit_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def record_alert(self, event: Dict[str, Any], suppress_seconds: int = 15) -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            if suppress_seconds > 0:
                existing = self._conn.execute(
                    """
                    SELECT id, duplicate_count FROM alerts
                    WHERE src_ip = ? AND attack_type = ? AND status = 'open'
                      AND created_at >= ?
                    ORDER BY id DESC LIMIT 1
                    """,
                    (event["src_ip"], event["attack_type"], now - suppress_seconds),
                ).fetchone()
                if existing:
                    new_count = int(existing["duplicate_count"]) + 1
                    self._conn.execute(
                        "UPDATE alerts SET duplicate_count = ?, created_at = ?, timestamp = ?, risk_score = MAX(risk_score, ?) WHERE id = ?",
                        (new_count, now, event["timestamp"], int(event.get("risk_score", 0)), existing["id"]),
                    )
                    self._conn.commit()
                    return {**event, "id": existing["id"], "duplicate_count": new_count, "suppressed": True, "status": "open"}

            cur = self._conn.execute(
                """
                INSERT INTO alerts (
                    created_at, timestamp, src_ip, dst_ip, src_port, dst_port,
                    protocol, app_protocol, direction, attack_type, severity,
                    risk_score, confidence, reason, evidence, mitre_id, mitre_tactic,
                    detection_source, status, duplicate_count, is_anomaly,
                    packet_size, packets_per_sec, bytes_per_sec, unique_dst_ports
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', 1, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    event["timestamp"],
                    event["src_ip"],
                    event["dst_ip"],
                    int(event.get("src_port", 0)),
                    int(event.get("dst_port", 0)),
                    event["protocol"],
                    event.get("app_protocol", ""),
                    event.get("direction", "internal"),
                    event["attack_type"],
                    event["severity"],
                    int(event.get("risk_score", 0)),
                    float(event.get("confidence", 0.0)),
                    event["reason"],
                    json.dumps(event.get("evidence", [])),
                    event.get("mitre_id", ""),
                    event.get("mitre_tactic", ""),
                    event.get("detection_source", "ml"),
                    1 if event.get("is_anomaly") else 0,
                    int(event.get("packet_size", 0)),
                    float(event.get("packets_per_sec", 0.0)),
                    float(event.get("bytes_per_sec", 0.0)),
                    int(event.get("unique_dst_ports", 1)),
                ),
            )
            self._conn.commit()
            return {**event, "id": cur.lastrowid, "duplicate_count": 1, "suppressed": False, "status": "open"}

    def _row_to_alert(self, r: sqlite3.Row) -> Dict[str, Any]:
        d = dict(r)
        try:
            d["evidence"] = json.loads(d.get("evidence") or "[]")
        except Exception:
            d["evidence"] = []
        d["is_anomaly"] = bool(d.get("is_anomaly"))
        d["is_threat"] = True
        return d

    def list_alerts(
        self,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        attack_type: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        clauses = []
        params: List[Any] = []
        if severity and severity.upper() != "ALL":
            clauses.append("severity = ?")
            params.append(severity.upper())
        if status and status.lower() != "all":
            clauses.append("status = ?")
            params.append(status.lower())
        if attack_type and attack_type != "ALL":
            clauses.append("attack_type = ?")
            params.append(attack_type)
        if search:
            q = f"%{search.strip()}%"
            clauses.append("(src_ip LIKE ? OR dst_ip LIKE ? OR attack_type LIKE ? OR reason LIKE ? OR mitre_id LIKE ?)")
            params.extend([q, q, q, q, q])
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(limit, 500)))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_alert(r) for r in rows]

    def update_alert_status(self, alert_id: int, status: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id))
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            row = self._conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return self._row_to_alert(row) if row else None

    def alert_counts_summary(self) -> Dict[str, Any]:
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            open_cnt = self._conn.execute("SELECT COUNT(*) FROM alerts WHERE status = 'open'").fetchone()[0]
            ack_cnt = self._conn.execute("SELECT COUNT(*) FROM alerts WHERE status = 'acknowledged'").fetchone()[0]
            dismissed_cnt = self._conn.execute("SELECT COUNT(*) FROM alerts WHERE status = 'dismissed'").fetchone()[0]
            mitre_rows = self._conn.execute(
                "SELECT mitre_id, mitre_tactic, attack_type, COUNT(*) as count FROM alerts WHERE mitre_id != '' GROUP BY mitre_id, mitre_tactic, attack_type ORDER BY count DESC"
            ).fetchall()
        return {
            "total": total,
            "open": open_cnt,
            "acknowledged": ack_cnt,
            "dismissed": dismissed_cnt,
            "mitre": [dict(r) for r in mitre_rows],
        }

    def correlate_or_create_incident(self, alert: Dict[str, Any], auto_risk: int = 75) -> Optional[Dict[str, Any]]:
        risk = int(alert.get("risk_score", 0))
        if risk < auto_risk and alert.get("severity") != "CRITICAL":
            return None
        now_ts = time.time()
        now_str = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            existing = self._conn.execute(
                """
                SELECT * FROM incidents
                WHERE src_ip = ? AND status IN ('open', 'investigating')
                ORDER BY id DESC LIMIT 1
                """,
                (alert["src_ip"],),
            ).fetchone()
            if existing:
                attack_types = json.loads(existing["attack_types"] or "[]")
                if alert["attack_type"] not in attack_types:
                    attack_types.append(alert["attack_type"])
                evidence = json.loads(existing["evidence"] or "[]")
                evidence.append(f"{alert['timestamp']}: {alert['attack_type']} → {alert['dst_ip']}:{alert['dst_port']} ({alert['reason']})")
                evidence = evidence[-25:]
                sev = existing["severity"]
                if alert["severity"] == "CRITICAL":
                    sev = "CRITICAL"
                self._conn.execute(
                    """
                    UPDATE incidents
                    SET attack_types = ?, evidence = ?, alert_count = alert_count + 1,
                        risk_score = MAX(risk_score, ?), severity = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (json.dumps(attack_types), json.dumps(evidence), risk, sev, now_str, existing["id"]),
                )
                self._conn.commit()
                row = self._conn.execute("SELECT * FROM incidents WHERE id = ?", (existing["id"],)).fetchone()
                return self._row_to_incident(row)

            title = f"{alert['attack_type']} activity from {alert['src_ip']}"
            evidence = [f"{alert['timestamp']}: {alert['attack_type']} → {alert['dst_ip']}:{alert['dst_port']} ({alert['reason']})"]
            cur = self._conn.execute(
                """
                INSERT INTO incidents (title, severity, status, src_ip, attack_types, risk_score, alert_count, notes, evidence, response_actions, created_at, created_ts, updated_at)
                VALUES (?, ?, 'open', ?, ?, ?, 1, '[]', ?, '[]', ?, ?, ?)
                """,
                (
                    title,
                    alert["severity"],
                    alert["src_ip"],
                    json.dumps([alert["attack_type"]]),
                    risk,
                    json.dumps(evidence),
                    now_str,
                    now_ts,
                    now_str,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM incidents WHERE id = ?", (cur.lastrowid,)).fetchone()
        return self._row_to_incident(row)

    def create_incident(self, title: str, severity: str, src_ip: str, attack_types: List[str], note: str = "") -> Dict[str, Any]:
        now_ts = time.time()
        now_str = time.strftime("%Y-%m-%d %H:%M:%S")
        notes = [{"time": now_str, "author": "analyst", "text": note}] if note else []
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO incidents (title, severity, status, src_ip, attack_types, risk_score, alert_count, notes, evidence, response_actions, created_at, created_ts, updated_at)
                VALUES (?, ?, 'open', ?, ?, ?, 1, ?, '[]', '[]', ?, ?, ?)
                """,
                (title, severity.upper(), src_ip, json.dumps(attack_types), 80 if severity.upper() == "CRITICAL" else 60, json.dumps(notes), now_str, now_ts, now_str),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM incidents WHERE id = ?", (cur.lastrowid,)).fetchone()
        return self._row_to_incident(row)

    def _row_to_incident(self, r: sqlite3.Row) -> Dict[str, Any]:
        d = dict(r)
        for field in ("attack_types", "notes", "evidence", "response_actions"):
            try:
                d[field] = json.loads(d.get(field) or "[]")
            except Exception:
                d[field] = []
        return d

    def list_incidents(self, status: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            if status and status.lower() != "all":
                rows = self._conn.execute(
                    "SELECT * FROM incidents WHERE status = ? ORDER BY id DESC LIMIT ?",
                    (status.lower(), limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
        return [self._row_to_incident(r) for r in rows]

    def update_incident(self, incident_id: int, status: Optional[str] = None, severity: Optional[str] = None, response_action: Optional[str] = None) -> Optional[Dict[str, Any]]:
        now_str = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            row = self._conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                return None
            new_status = status.lower() if status else row["status"]
            new_sev = severity.upper() if severity else row["severity"]
            resolved_at = now_str if new_status in ("resolved", "closed") else row["resolved_at"]
            actions = json.loads(row["response_actions"] or "[]")
            if response_action:
                actions.append({"time": now_str, "action": response_action})
            self._conn.execute(
                "UPDATE incidents SET status = ?, severity = ?, response_actions = ?, updated_at = ?, resolved_at = ? WHERE id = ?",
                (new_status, new_sev, json.dumps(actions), now_str, resolved_at, incident_id),
            )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return self._row_to_incident(updated)

    def add_incident_note(self, incident_id: int, text: str, author: str = "analyst") -> Optional[Dict[str, Any]]:
        now_str = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            row = self._conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                return None
            notes = json.loads(row["notes"] or "[]")
            notes.append({"time": now_str, "author": author, "text": text})
            self._conn.execute(
                "UPDATE incidents SET notes = ?, updated_at = ? WHERE id = ?",
                (json.dumps(notes), now_str, incident_id),
            )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return self._row_to_incident(updated)

    def upsert_device(self, ip: str, mac: str, vendor: str = "Unknown", hostname: str = "", role: str = "host", is_unexpected: bool = False, byte_count: int = 0) -> Dict[str, Any]:
        now_ts = time.time()
        now_str = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            existing = self._conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
            if existing:
                self._conn.execute(
                    """
                    UPDATE devices
                    SET mac = ?, vendor = ?, last_seen = ?, last_seen_ts = ?,
                        status = 'online', packet_count = packet_count + 1, bytes_total = bytes_total + ?
                    WHERE ip = ?
                    """,
                    (mac or existing["mac"], vendor if vendor != "Unknown" else existing["vendor"], now_str, now_ts, byte_count, ip),
                )
            else:
                self._conn.execute(
                    """
                    INSERT INTO devices (ip, mac, hostname, vendor, role, status, is_unexpected, first_seen, last_seen, last_seen_ts, packet_count, bytes_total)
                    VALUES (?, ?, ?, ?, ?, 'online', ?, ?, ?, ?, 1, ?)
                    """,
                    (ip, mac, hostname or f"host-{ip.split('.')[-1]}", vendor, role, 1 if is_unexpected else 0, now_str, now_str, now_ts, byte_count),
                )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
        d = dict(row)
        d["is_unexpected"] = bool(d["is_unexpected"])
        return d

    def list_devices(self) -> List[Dict[str, Any]]:
        cutoff = time.time() - 120
        with self._lock:
            self._conn.execute("UPDATE devices SET status = 'offline' WHERE last_seen_ts < ?", (cutoff,))
            self._conn.commit()
            rows = self._conn.execute("SELECT * FROM devices ORDER BY is_unexpected DESC, last_seen_ts DESC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["is_unexpected"] = bool(d["is_unexpected"])
            out.append(d)
        return out

    def mark_device(self, ip: str, is_unexpected: Optional[bool] = None, hostname: Optional[str] = None) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
            if not row:
                return None
            new_unexp = (1 if is_unexpected else 0) if is_unexpected is not None else row["is_unexpected"]
            new_host = hostname if hostname is not None else row["hostname"]
            self._conn.execute("UPDATE devices SET is_unexpected = ?, hostname = ? WHERE ip = ?", (new_unexp, new_host, ip))
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
        d = dict(updated)
        d["is_unexpected"] = bool(d["is_unexpected"])
        return d

    def record_traffic_point(self, label: str, normal: int, threat: int, total_bytes: int, avg_pps: float):
        with self._lock:
            self._conn.execute(
                "INSERT INTO traffic_history (ts, label, normal_count, threat_count, total_bytes, avg_pps) VALUES (?, ?, ?, ?, ?, ?)",
                (time.time(), label, normal, threat, total_bytes, avg_pps),
            )
            self._conn.execute(
                "DELETE FROM traffic_history WHERE id NOT IN (SELECT id FROM traffic_history ORDER BY id DESC LIMIT 2000)"
            )
            self._conn.commit()

    def get_traffic_history(self, since_ts: float = 0.0, limit: int = 300) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM traffic_history WHERE ts >= ? ORDER BY id DESC LIMIT ?",
                (since_ts, limit),
            ).fetchall()
        return [dict(r) for r in reversed(rows)]

    def record_flow(self, event: Dict[str, Any], mode: str = "simulate", capture_source: str = "simulate"):
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO flow_logs (
                    created_at, timestamp, mode, capture_source, src_ip, dst_ip,
                    src_port, dst_port, protocol, app_protocol, direction,
                    packet_size, packets_per_sec, bytes_per_sec, attack_type,
                    severity, risk_score, is_threat, confidence, mitre_id, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    event["timestamp"],
                    mode,
                    capture_source,
                    event["src_ip"],
                    event["dst_ip"],
                    int(event.get("src_port", 0)),
                    int(event.get("dst_port", 0)),
                    event["protocol"],
                    event.get("app_protocol", ""),
                    event.get("direction", "internal"),
                    int(event.get("packet_size", 0)),
                    float(event.get("packets_per_sec", 0.0)),
                    float(event.get("bytes_per_sec", 0.0)),
                    event["attack_type"],
                    event["severity"],
                    int(event.get("risk_score", 0)),
                    1 if event.get("is_threat") else 0,
                    float(event.get("confidence", 0.0)),
                    event.get("mitre_id", ""),
                    event.get("reason", ""),
                ),
            )
            self._conn.commit()

    def list_flows(self, mode: Optional[str] = None, search: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
        clauses = []
        params: List[Any] = []
        if mode and mode.lower() in ("live", "simulate"):
            clauses.append("mode = ?")
            params.append(mode.lower())
        if search:
            q = f"%{search.strip()}%"
            clauses.append("(src_ip LIKE ? OR dst_ip LIKE ? OR attack_type LIKE ? OR app_protocol LIKE ? OR protocol LIKE ?)")
            params.extend([q, q, q, q, q])
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM flow_logs {where} ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(limit, 2000)))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["is_threat"] = bool(d.get("is_threat"))
            out.append(d)
        return out

    def count_flows(self, mode: Optional[str] = None) -> int:
        with self._lock:
            if mode and mode.lower() in ("live", "simulate"):
                return int(self._conn.execute("SELECT COUNT(*) FROM flow_logs WHERE mode = ?", (mode.lower(),)).fetchone()[0])
            return int(self._conn.execute("SELECT COUNT(*) FROM flow_logs").fetchone()[0])

    def get_intel_cache(self, indicator: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM threat_intel_cache WHERE indicator = ?", (indicator,)
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["tags"] = json.loads(d.get("tags") or "[]")
        return d

    def save_intel_cache(self, data: Dict[str, Any]):
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO threat_intel_cache
                (indicator, indicator_type, reputation, score, country, org, tags, source, summary, checked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data["indicator"],
                    data["indicator_type"],
                    data["reputation"],
                    int(data.get("score", 0)),
                    data.get("country", "Unknown"),
                    data.get("org", "Unknown"),
                    json.dumps(data.get("tags", [])),
                    data.get("source", "local_heuristic"),
                    data.get("summary", ""),
                    data["checked_at"],
                ),
            )
            self._conn.commit()

    def list_intel_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM threat_intel_cache ORDER BY checked_at DESC LIMIT ?", (limit,)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["tags"] = json.loads(d.get("tags") or "[]")
            out.append(d)
        return out

    def block_ip(self, ip: str, reason: str, action: str = "contain") -> Dict[str, Any]:
        now_str = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO blocked_ips (ip, reason, action, created_at, active) VALUES (?, ?, ?, ?, 1)",
                (ip, reason, action, now_str),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM blocked_ips WHERE ip = ?", (ip,)).fetchone()
        return dict(row)

    def unblock_ip(self, ip: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))
            self._conn.commit()
        return cur.rowcount > 0

    def list_blocked_ips(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM blocked_ips WHERE active = 1 ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

    def clear_runtime_data(self):
        with self._lock:
            self._conn.execute("DELETE FROM alerts")
            self._conn.execute("DELETE FROM traffic_history")
            self._conn.commit()

    def close(self):
        with self._lock:
            self._conn.close()
