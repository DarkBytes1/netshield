import asyncio
import json
import os
import tempfile
import threading
import time
from collections import Counter, deque
from contextlib import asynccontextmanager
from pathlib import Path
from queue import Empty, Queue
from typing import Any, Dict, List, Optional, Set

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from capture import (
    KNOWN_LAN_DEVICES,
    VALID_ATTACK_TYPES,
    generate_flow_by_type,
    generate_simulated_flow,
    read_proc_arp,
    start_live_sniffer,
    start_proc_net_monitor,
)
from database import NetShieldDB
from detector import NetShieldDetector
from intel import MITRE_MAP, lookup_indicator, lookup_vendor
from reports import build_report_summary, generate_alerts_csv, generate_report_pdf

BASE_DIR = Path(__file__).resolve().parent


class NetShieldState:
    def __init__(self, db_path: str | None = None):
        self.db = NetShieldDB(db_path=db_path)
        self.detector = NetShieldDetector(model_dir=str(BASE_DIR / "models"))
        self.mode = os.getenv("NETSHIELD_MODE", "simulate")
        if self.mode not in ("simulate", "live"):
            self.mode = "simulate"
        self.running = True
        self.live_source = "simulate" if self.mode == "simulate" else "starting"
        self._reset_tick_counters = False
        self.started_at = time.time()
        self.last_error: str | None = None
        self.clients: Set[WebSocket] = set()
        self.packet_queue: Queue = Queue(maxsize=2000)
        self.sniffer_stop = threading.Event()
        self.sniffer_thread: threading.Thread | None = None
        if self.mode == "simulate":
            self._seed_known_devices()
        self.reset_stats(clear_db=False)

    def _seed_known_devices(self):
        for ip, info in KNOWN_LAN_DEVICES.items():
            self.db.upsert_device(
                ip=ip,
                mac=info["mac"],
                vendor=lookup_vendor(info["mac"]),
                hostname=info["hostname"],
                role=info["role"],
                is_unexpected=(info["role"] == "unknown"),
                byte_count=0,
            )

    def reset_stats(self, clear_db: bool = True):
        self.total_packets = 0
        self.total_threats = 0
        self.total_bytes = 0
        self.port_scans = 0
        self.anomalies = 0
        self.attack_counts: Counter = Counter()
        self.protocol_counts: Counter = Counter()
        self.app_protocol_counts: Counter = Counter()
        self.direction_counts: Counter = Counter()
        self.severity_counts: Counter = Counter()
        self.attacker_ips: Counter = Counter()
        self.alerts: deque = deque(maxlen=150)
        self.recent_events: deque = deque(maxlen=60)
        self.timeline: deque = deque(maxlen=30)
        self.edges: Counter = Counter()
        self.detector.clear_history()
        self._reset_tick_counters = True
        if clear_db:
            self.db.clear_runtime_data()

    def start_sniffer_if_live(self):
        if self.mode == "live" and (self.sniffer_thread is None or not self.sniffer_thread.is_alive()):
            self.sniffer_stop.clear()
            self.sniffer_thread = threading.Thread(target=self._run_sniffer_safe, daemon=True)
            self.sniffer_thread.start()

    def _run_sniffer_safe(self):
        try:
            self.live_source = "scapy"
            start_live_sniffer(self.packet_queue, self.sniffer_stop)
        except Exception as exc:
            if os.path.exists("/proc/net/tcp") and os.path.exists("/proc/net/dev"):
                msg = (
                    f"Raw Scapy capture needs sudo/CAP_NET_RAW ({exc}). "
                    "Switched to real-time non-root OS network monitor (/proc/net/*) — capturing your actual connections, bandwidth & ARP table."
                )
                print(f"[NetShield] {msg}")
                self.last_error = msg
                self.live_source = "proc_net"
                try:
                    start_proc_net_monitor(self.packet_queue, self.sniffer_stop)
                except Exception as exc2:
                    self.last_error = f"Live monitor failed ({exc2}). Switched back to simulate mode."
                    self.live_source = "simulate"
                    self.mode = "simulate"
            else:
                msg = f"Live capture unavailable ({exc}). Switched back to simulate mode."
                print(f"[NetShield] {msg}")
                self.last_error = msg
                self.live_source = "simulate"
                self.mode = "simulate"

    def stop_sniffer(self):
        self.sniffer_stop.set()

    def record_result(self, result: dict) -> dict:
        settings = self.db.get_settings()
        self.total_packets += 1
        self.total_bytes += int(result.get("packet_size", 0))
        self.protocol_counts[result["protocol"]] += 1
        self.app_protocol_counts[result.get("app_protocol", result["protocol"])] += 1
        self.direction_counts[result.get("direction", "internal")] += 1
        self.edges[(result["src_ip"], result["dst_ip"])] += 1

        # Update device inventory for LAN hosts
        if result["src_ip"].startswith(("192.168.", "10.", "172.16.")):
            known = KNOWN_LAN_DEVICES.get(result["src_ip"])
            mac = result.get("mac_addr") or (known["mac"] if known else "")
            if mac:
                self.db.upsert_device(
                    ip=result["src_ip"],
                    mac=mac,
                    vendor=lookup_vendor(mac),
                    hostname=known["hostname"] if known else "",
                    role=known["role"] if known else "host",
                    is_unexpected=(known is None or known.get("role") == "unknown"),
                    byte_count=int(result.get("packet_size", 0)),
                )

        enriched = dict(result)
        if result["is_threat"]:
            self.total_threats += 1
            self.attack_counts[result["attack_type"]] += 1
            self.severity_counts[result["severity"]] += 1
            self.attacker_ips[result["src_ip"]] += 1

            stored = self.db.record_alert(result, suppress_seconds=int(settings.get("alert_suppress_seconds", 15)))
            enriched = stored
            self.alerts.appendleft(stored)
            self.db.correlate_or_create_incident(stored, auto_risk=int(settings.get("auto_incident_risk", 75)))

        self.recent_events.appendleft(enriched)
        self.db.record_flow(enriched, mode=self.mode, capture_source=self.live_source)
        if result["attack_type"] == "PortScan":
            self.port_scans += 1
        if result["is_anomaly"]:
            self.anomalies += 1
        return enriched

    def snapshot(self) -> Dict[str, Any]:
        threat_rate = round((self.total_threats / self.total_packets) * 100, 1) if self.total_packets else 0.0
        alert_summary = self.db.alert_counts_summary()
        incidents = self.db.list_incidents(limit=50)
        devices = self.db.list_devices()
        avg_risk = 0
        if self.alerts:
            recent_slice = list(self.alerts)[:20]
            avg_risk = int(sum(int(a.get("risk_score", 0)) for a in recent_slice) / len(recent_slice))
        return {
            "mode": self.mode,
            "live_source": self.live_source,
            "running": self.running,
            "uptime_seconds": int(time.time() - self.started_at),
            "last_error": self.last_error,
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "total_threats": self.total_threats,
            "threat_rate": threat_rate,
            "avg_risk_score": avg_risk,
            "port_scans": self.port_scans,
            "anomalies": self.anomalies,
            "open_alerts": alert_summary["open"],
            "open_incidents": sum(1 for i in incidents if i["status"] in ("open", "investigating")),
            "device_count": len(devices),
            "unexpected_devices": sum(1 for d in devices if d["is_unexpected"]),
            "attack_counts": dict(self.attack_counts),
            "protocol_counts": dict(self.protocol_counts),
            "app_protocol_counts": dict(self.app_protocol_counts),
            "direction_counts": dict(self.direction_counts),
            "severity_counts": dict(self.severity_counts),
            "top_attackers": [{"ip": ip, "count": c} for ip, c in self.attacker_ips.most_common(8)],
            "alerts": list(self.alerts)[:50],
            "recent_events": list(self.recent_events)[:30],
            "timeline": list(self.timeline),
            "model_accuracy": self.detector.metadata.get("accuracy"),
            "baseline": self.detector.get_baseline(),
            "blocked_count": len(self.db.list_blocked_ips()),
            "saved_flows_total": self.db.count_flows(),
            "saved_flows_live": self.db.count_flows("live"),
        }


state = NetShieldState()


async def broadcast(payload_dict: dict):
    if not state.clients:
        return
    payload = json.dumps(payload_dict)
    dead = set()
    for ws in list(state.clients):
        try:
            await ws.send_text(payload)
        except Exception:
            dead.add(ws)
    state.clients -= dead


async def monitor_loop():
    sec_normal = sec_threat = sec_bytes = tick = 0
    sec_pps_samples: List[float] = []
    while True:
        await asyncio.sleep(0.5)
        tick += 1
        if not state.running:
            continue

        if state._reset_tick_counters:
            sec_normal = sec_threat = sec_bytes = 0
            sec_pps_samples.clear()
            state._reset_tick_counters = False

        batch = []
        if state.mode == "live":
            state.start_sniffer_if_live()
            while True:
                try:
                    batch.append((state.packet_queue.get_nowait(), True))
                except Empty:
                    break
        else:
            batch.append((generate_simulated_flow(), False))

        thresholds = state.db.get_settings()
        last_event = None
        for flow, use_window in batch:
            result = state.detector.analyze_flow(flow, use_window=use_window, thresholds=thresholds)
            recorded = state.record_result(result)
            last_event = recorded
            sec_bytes += int(result.get("packet_size", 0))
            sec_pps_samples.append(float(result.get("packets_per_sec", 0.0)))
            if result["is_threat"]:
                sec_threat += 1
            else:
                sec_normal += 1

        if tick % 2 == 0:
            label = last_event["timestamp"] if last_event else time.strftime("%H:%M:%S")
            avg_pps = round(sum(sec_pps_samples) / len(sec_pps_samples), 1) if sec_pps_samples else 0.0
            state.timeline.append({
                "label": label,
                "normal": sec_normal,
                "threat": sec_threat,
                "bytes": sec_bytes,
            })
            state.db.record_traffic_point(label, sec_normal, sec_threat, sec_bytes, avg_pps)
            sec_normal = sec_threat = sec_bytes = 0
            sec_pps_samples.clear()

        await broadcast({"type": "update", "event": last_event, "stats": state.snapshot()})


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(monitor_loop())
    yield
    task.cancel()
    state.stop_sniffer()


app = FastAPI(title="NetShield AI-IDS & Threat Intelligence Platform", version="2.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")


class ModeRequest(BaseModel):
    mode: str | None = None
    running: bool | None = None


class SimulateAttackRequest(BaseModel):
    attack_type: str
    count: int = Field(default=3, ge=1, le=20)


class IncidentCreateRequest(BaseModel):
    title: str
    severity: str = "HIGH"
    src_ip: str
    attack_types: List[str] = []
    note: str = ""


class IncidentUpdateRequest(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    response_action: Optional[str] = None


class IncidentNoteRequest(BaseModel):
    text: str
    author: str = "analyst"


class DeviceUpdateRequest(BaseModel):
    is_unexpected: Optional[bool] = None
    hostname: Optional[str] = None


class BlockIPRequest(BaseModel):
    ip: str
    reason: str = "Manual analyst containment"
    action: str = "contain"


class SettingsUpdateRequest(BaseModel):
    updates: Dict[str, Any]


@app.get("/")
async def index():
    return FileResponse(str(BASE_DIR / "static" / "index.html"))


@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "version": "2.0.0",
        "mode": state.mode,
        "live_source": state.live_source,
        "running": state.running,
        "uptime_seconds": int(time.time() - state.started_at),
        "clients": len(state.clients),
        "db_connected": True,
    }


@app.get("/api/model-info")
async def model_info():
    return {**state.detector.metadata, "baseline": state.detector.get_baseline()}


@app.get("/api/stats")
async def get_stats():
    return state.snapshot()


@app.get("/api/flows")
async def get_saved_flows(
    mode: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 200,
):
    return {
        "flows": state.db.list_flows(mode=mode, search=search, limit=limit),
        "total_saved": state.db.count_flows(mode=mode),
    }


@app.get("/api/flows/export/csv")
async def export_flows_csv(mode: Optional[str] = None):
    import csv
    import io

    flows = state.db.list_flows(mode=mode, limit=2000)
    buf = io.StringIO()
    writer = csv.writer(buf)
    header = [
        "id", "timestamp", "mode", "capture_source", "direction",
        "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "app_protocol",
        "packet_size", "packets_per_sec", "bytes_per_sec",
        "attack_type", "severity", "risk_score", "confidence", "mitre_id", "reason",
    ]
    writer.writerow(header)
    for f in flows:
        writer.writerow([f.get(k, "") for k in header])
    fname = f"netshield-flows-{mode or 'all'}.csv"
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@app.get("/api/alerts")
async def get_alerts(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    attack_type: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 100,
):
    alerts = state.db.list_alerts(
        severity=severity,
        status=status,
        attack_type=attack_type,
        search=search,
        limit=limit,
    )
    return {"alerts": alerts, "summary": state.db.alert_counts_summary()}


@app.post("/api/alerts/{alert_id}/ack")
async def ack_alert(alert_id: int):
    updated = state.db.update_alert_status(alert_id, "acknowledged")
    if not updated:
        raise HTTPException(status_code=404, detail="Alert not found")
    state.db.log_audit("alert_ack", target=f"alert:{alert_id}", details=f"Acknowledged {updated['attack_type']} from {updated['src_ip']}")
    await broadcast({"type": "state", "stats": state.snapshot()})
    return updated


@app.post("/api/alerts/{alert_id}/dismiss")
async def dismiss_alert(alert_id: int):
    updated = state.db.update_alert_status(alert_id, "dismissed")
    if not updated:
        raise HTTPException(status_code=404, detail="Alert not found")
    state.db.log_audit("alert_dismiss", target=f"alert:{alert_id}", details=f"Dismissed {updated['attack_type']} from {updated['src_ip']}")
    await broadcast({"type": "state", "stats": state.snapshot()})
    return updated


@app.get("/api/incidents")
async def list_incidents(status: Optional[str] = None, limit: int = 100):
    return {"incidents": state.db.list_incidents(status=status, limit=limit)}


@app.post("/api/incidents")
async def create_incident(req: IncidentCreateRequest):
    inc = state.db.create_incident(req.title, req.severity, req.src_ip, req.attack_types, req.note)
    state.db.log_audit("incident_create", target=f"incident:{inc['id']}", details=req.title)
    await broadcast({"type": "state", "stats": state.snapshot()})
    return inc


@app.patch("/api/incidents/{incident_id}")
async def update_incident(incident_id: int, req: IncidentUpdateRequest):
    inc = state.db.update_incident(incident_id, status=req.status, severity=req.severity, response_action=req.response_action)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    state.db.log_audit("incident_update", target=f"incident:{incident_id}", details=f"status={req.status} action={req.response_action}")
    return inc


@app.post("/api/incidents/{incident_id}/notes")
async def add_incident_note(incident_id: int, req: IncidentNoteRequest):
    inc = state.db.add_incident_note(incident_id, req.text, req.author)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    state.db.log_audit("incident_note", target=f"incident:{incident_id}", details=req.text[:80])
    return inc


@app.get("/api/devices")
async def get_devices():
    return {"devices": state.db.list_devices()}


@app.post("/api/devices/scan")
async def scan_devices():
    real_arp = read_proc_arp()
    if real_arp:
        for entry in real_arp:
            state.db.upsert_device(
                ip=entry["ip"],
                mac=entry["mac"],
                vendor=lookup_vendor(entry["mac"]),
                hostname=f"lan-{entry['ip'].split('.')[-1]}",
                role="lan-host",
                is_unexpected=False,
                byte_count=0,
            )
        state.db.log_audit("device_scan", target="LAN", details=f"Discovered {len(real_arp)} real ARP device(s) from /proc/net/arp")
        return {"status": "completed", "source": "proc_arp", "discovered": len(real_arp), "devices": state.db.list_devices()}
    state._seed_known_devices()
    state.db.log_audit("device_scan", target="LAN", details="Refreshed inventory (simulated seed)")
    return {"status": "completed", "source": "seed", "discovered": len(KNOWN_LAN_DEVICES), "devices": state.db.list_devices()}


@app.patch("/api/devices/{ip}")
async def update_device(ip: str, req: DeviceUpdateRequest):
    dev = state.db.mark_device(ip, is_unexpected=req.is_unexpected, hostname=req.hostname)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    state.db.log_audit("device_update", target=ip, details=f"unexpected={req.is_unexpected} hostname={req.hostname}")
    return dev


@app.get("/api/topology")
async def get_topology():
    devices = state.db.list_devices()
    nodes = {}
    for d in devices:
        nodes[d["ip"]] = {
            "id": d["ip"],
            "label": d["hostname"] or d["ip"],
            "role": d["role"],
            "vendor": d["vendor"],
            "is_unexpected": d["is_unexpected"],
            "threat_count": state.attacker_ips.get(d["ip"], 0),
        }
    for (src, dst), count in state.edges.most_common(40):
        for ip in (src, dst):
            if ip not in nodes:
                nodes[ip] = {
                    "id": ip,
                    "label": ip,
                    "role": "external" if not ip.startswith(("192.168.", "10.", "172.16.")) else "host",
                    "vendor": "External Host" if not ip.startswith(("192.168.", "10.", "172.16.")) else "LAN Host",
                    "is_unexpected": False,
                    "threat_count": state.attacker_ips.get(ip, 0),
                }
    edges = [{"source": s, "target": t, "count": c} for (s, t), c in state.edges.most_common(35)]
    return {"nodes": list(nodes.values()), "edges": edges}


@app.get("/api/intel/lookup")
async def intel_lookup(indicator: str = Query(..., min_length=2)):
    cached = state.db.get_intel_cache(indicator.strip())
    if cached:
        return {**cached, "cached": True}
    settings = state.db.get_settings()
    result = lookup_indicator(indicator, settings=settings)
    state.db.save_intel_cache(result)
    state.db.log_audit("intel_lookup", target=indicator, details=f"{result['reputation']} ({result['source']})")
    return {**result, "cached": False}


@app.get("/api/intel/history")
async def intel_history():
    return {"history": state.db.list_intel_history(limit=50)}


@app.get("/api/threats/mitre")
async def mitre_summary():
    return {"catalog": MITRE_MAP, "observed": state.db.alert_counts_summary()["mitre"]}


@app.get("/api/reports/summary")
async def report_summary(period: str = "daily"):
    return build_report_summary(state.db, period=period)


@app.get("/api/reports/export/csv")
async def export_csv():
    alerts = state.db.list_alerts(limit=500)
    data = generate_alerts_csv(alerts)
    return Response(
        content=data,
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="netshield-alerts.csv"'},
    )


@app.get("/api/reports/export/pdf")
async def export_pdf(period: str = "daily"):
    summary = build_report_summary(state.db, period=period)
    pdf_bytes = generate_report_pdf(summary)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="netshield-report-{period}.pdf"'},
    )


@app.post("/api/pcap/analyze")
async def analyze_pcap(request: Request, filename: str = Query(default="capture.pcap")):
    if not filename.lower().endswith((".pcap", ".pcapng", ".cap")):
        raise HTTPException(status_code=400, detail="Please upload a .pcap, .pcapng, or .cap file.")
    suffix = Path(filename).suffix or ".pcap"
    tmp_path = None
    try:
        content = await request.body()
        if not content:
            raise HTTPException(status_code=400, detail="Uploaded PCAP file is empty.")
        if len(content) > 25 * 1024 * 1024:
            raise HTTPException(status_code=400, detail="PCAP file exceeds 25 MB limit.")
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        result = state.detector.analyze_pcap_file(tmp_path, thresholds=state.db.get_settings())
        state.db.log_audit("pcap_analyze", target=filename, details=f"Analyzed {result['analyzed']} packets, {result['threats']} threats")
        return result
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to parse PCAP: {exc}")
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)


@app.get("/api/settings")
async def get_settings():
    return state.db.get_settings(redact_secrets=True)


@app.put("/api/settings")
async def put_settings(req: SettingsUpdateRequest):
    state.db.update_settings(req.updates)
    state.db.log_audit("settings_update", target="system", details=", ".join(sorted(req.updates.keys())))
    return state.db.get_settings(redact_secrets=True)


@app.get("/api/audit-logs")
async def get_audit_logs(limit: int = 100):
    return {"logs": state.db.list_audit_logs(limit=limit)}


@app.get("/api/blocked-ips")
async def get_blocked_ips():
    return {"blocked": state.db.list_blocked_ips()}


@app.post("/api/block")
async def block_ip(req: BlockIPRequest):
    entry = state.db.block_ip(req.ip.strip(), req.reason, req.action)
    state.db.log_audit("ip_contain", target=req.ip.strip(), details=req.reason)
    await broadcast({"type": "state", "stats": state.snapshot()})
    return entry


@app.delete("/api/block/{ip}")
async def unblock_ip(ip: str):
    removed = state.db.unblock_ip(ip)
    if not removed:
        raise HTTPException(status_code=404, detail="IP not in containment list")
    state.db.log_audit("ip_unblock", target=ip, details="Removed from containment list")
    await broadcast({"type": "state", "stats": state.snapshot()})
    return {"status": "removed", "ip": ip}


@app.post("/api/mode")
async def update_mode(req: ModeRequest):
    if req.mode in ("simulate", "live"):
        mode_changed = req.mode != state.mode
        state.last_error = None
        if req.mode == "simulate":
            state.stop_sniffer()
            state.live_source = "simulate"
            # Drain any leftover live packets so they don't appear in simulate mode
            while not state.packet_queue.empty():
                try:
                    state.packet_queue.get_nowait()
                except Empty:
                    break
        state.mode = req.mode
        if mode_changed:
            state.reset_stats(clear_db=False)
        if req.mode == "live":
            state.live_source = "starting"
            state.start_sniffer_if_live()
        state.db.log_audit("mode_change", target=req.mode, details=f"Switched capture mode to {req.mode} (graph reset={mode_changed})")
    if req.running is not None:
        state.running = req.running
        state.db.log_audit("monitor_toggle", target="engine", details=f"running={req.running}")
    await broadcast({"type": "state", "stats": state.snapshot()})
    return {"mode": state.mode, "running": state.running, "last_error": state.last_error}


@app.post("/api/simulate/attack")
async def simulate_attack(req: SimulateAttackRequest):
    if req.attack_type not in VALID_ATTACK_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid attack_type. Must be one of: {', '.join(VALID_ATTACK_TYPES)}",
        )
    thresholds = state.db.get_settings()
    results = []
    for _ in range(req.count):
        flow = generate_flow_by_type(req.attack_type)
        result = state.detector.analyze_flow(flow, use_window=False, thresholds=thresholds)
        recorded = state.record_result(result)
        results.append(recorded)
    state.db.log_audit("simulate_attack", target=req.attack_type, details=f"Injected {len(results)} flows")
    await broadcast({"type": "update", "event": results[-1], "stats": state.snapshot()})
    return {"injected": len(results), "results": results}


@app.post("/api/clear")
async def clear_stats():
    state.reset_stats(clear_db=True)
    state.last_error = None
    state.db.log_audit("clear_logs", target="runtime", details="Cleared runtime counters, alerts, and traffic history")
    await broadcast({"type": "state", "stats": state.snapshot()})
    return {"status": "cleared"}


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    state.clients.add(ws)
    try:
        await ws.send_text(json.dumps({"type": "init", "stats": state.snapshot()}))
        while True:
            msg = await ws.receive_text()
            if msg == "ping":
                await ws.send_text(json.dumps({"type": "pong"}))
    except (WebSocketDisconnect, Exception):
        pass
    finally:
        state.clients.discard(ws)
