import asyncio
import json
import os
import threading
import time
from collections import Counter, deque
from contextlib import asynccontextmanager
from pathlib import Path
from queue import Empty, Queue
from typing import Set

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from capture import VALID_ATTACK_TYPES, generate_flow_by_type, generate_simulated_flow, start_live_sniffer
from detector import NetShieldDetector

BASE_DIR = Path(__file__).resolve().parent


class NetShieldState:
    def __init__(self):
        self.detector = NetShieldDetector(model_dir=str(BASE_DIR / "models"))
        self.mode = os.getenv("NETSHIELD_MODE", "simulate")
        if self.mode not in ("simulate", "live"):
            self.mode = "simulate"
        self.running = True
        self.started_at = time.time()
        self.last_error: str | None = None
        self.clients: Set[WebSocket] = set()
        self.packet_queue: Queue = Queue(maxsize=2000)
        self.sniffer_stop = threading.Event()
        self.sniffer_thread: threading.Thread | None = None
        self.reset_stats()

    def reset_stats(self):
        self.total_packets = 0
        self.total_threats = 0
        self.port_scans = 0
        self.anomalies = 0
        self.attack_counts: Counter = Counter()
        self.protocol_counts: Counter = Counter()
        self.severity_counts: Counter = Counter()
        self.attacker_ips: Counter = Counter()
        self.alerts: deque = deque(maxlen=100)
        self.recent_events: deque = deque(maxlen=40)
        self.timeline: deque = deque(maxlen=30)
        self.detector.clear_history()

    def start_sniffer_if_live(self):
        if self.mode == "live" and (self.sniffer_thread is None or not self.sniffer_thread.is_alive()):
            self.sniffer_stop.clear()
            self.sniffer_thread = threading.Thread(target=self._run_sniffer_safe, daemon=True)
            self.sniffer_thread.start()

    def _run_sniffer_safe(self):
        try:
            start_live_sniffer(self.packet_queue, self.sniffer_stop)
        except Exception as exc:
            msg = f"Live capture unavailable ({exc}). Switched back to simulate mode."
            print(f"[NetShield] {msg}")
            self.last_error = msg
            self.mode = "simulate"

    def stop_sniffer(self):
        self.sniffer_stop.set()

    def snapshot(self):
        threat_rate = round((self.total_threats / self.total_packets) * 100, 1) if self.total_packets else 0.0
        return {
            "mode": self.mode,
            "running": self.running,
            "uptime_seconds": int(time.time() - self.started_at),
            "last_error": self.last_error,
            "total_packets": self.total_packets,
            "total_threats": self.total_threats,
            "threat_rate": threat_rate,
            "port_scans": self.port_scans,
            "anomalies": self.anomalies,
            "attack_counts": dict(self.attack_counts),
            "protocol_counts": dict(self.protocol_counts),
            "severity_counts": dict(self.severity_counts),
            "top_attackers": [{"ip": ip, "count": c} for ip, c in self.attacker_ips.most_common(6)],
            "alerts": list(self.alerts)[:50],
            "recent_events": list(self.recent_events)[:15],
            "timeline": list(self.timeline),
            "model_accuracy": self.detector.metadata.get("accuracy"),
        }

    def record_result(self, result: dict):
        self.total_packets += 1
        self.protocol_counts[result["protocol"]] += 1
        self.recent_events.appendleft(result)
        if result["is_threat"]:
            self.total_threats += 1
            self.attack_counts[result["attack_type"]] += 1
            self.severity_counts[result["severity"]] += 1
            self.attacker_ips[result["src_ip"]] += 1
            self.alerts.appendleft(result)
        if result["attack_type"] == "PortScan":
            self.port_scans += 1
        if result["is_anomaly"]:
            self.anomalies += 1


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
    sec_normal = sec_threat = tick = 0
    while True:
        await asyncio.sleep(0.5)
        tick += 1
        if not state.running:
            continue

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

        last_event = None
        for flow, use_window in batch:
            result = state.detector.analyze_flow(flow, use_window=use_window)
            state.record_result(result)
            last_event = result
            if result["is_threat"]:
                sec_threat += 1
            else:
                sec_normal += 1

        if tick % 2 == 0:
            state.timeline.append({
                "label": last_event["timestamp"] if last_event else time.strftime("%H:%M:%S"),
                "normal": sec_normal,
                "threat": sec_threat,
            })
            sec_normal = sec_threat = 0

        await broadcast({"type": "update", "event": last_event, "stats": state.snapshot()})


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(monitor_loop())
    yield
    task.cancel()
    state.stop_sniffer()


app = FastAPI(title="NetShield AI-IDS", version="1.1.0", lifespan=lifespan)


class ModeRequest(BaseModel):
    mode: str | None = None
    running: bool | None = None


class SimulateAttackRequest(BaseModel):
    attack_type: str
    count: int = Field(default=3, ge=1, le=20)


@app.get("/")
async def index():
    return FileResponse(str(BASE_DIR / "static" / "index.html"))


@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "mode": state.mode,
        "running": state.running,
        "uptime_seconds": int(time.time() - state.started_at),
        "clients": len(state.clients),
    }


@app.get("/api/model-info")
async def model_info():
    return state.detector.metadata


@app.get("/api/stats")
async def get_stats():
    return state.snapshot()


@app.get("/api/alerts")
async def get_alerts(severity: str | None = None, limit: int = 100):
    alerts = list(state.alerts)
    if severity:
        sev = severity.upper()
        alerts = [a for a in alerts if a["severity"] == sev]
    return {"alerts": alerts[:max(1, min(limit, 100))]}


@app.post("/api/mode")
async def update_mode(req: ModeRequest):
    if req.mode in ("simulate", "live"):
        state.last_error = None
        if req.mode == "simulate":
            state.stop_sniffer()
        state.mode = req.mode
        if req.mode == "live":
            state.start_sniffer_if_live()
    if req.running is not None:
        state.running = req.running
    await broadcast({"type": "state", "stats": state.snapshot()})
    return {"mode": state.mode, "running": state.running, "last_error": state.last_error}


@app.post("/api/simulate/attack")
async def simulate_attack(req: SimulateAttackRequest):
    if req.attack_type not in VALID_ATTACK_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid attack_type. Must be one of: {', '.join(VALID_ATTACK_TYPES)}",
        )
    results = []
    for _ in range(req.count):
        flow = generate_flow_by_type(req.attack_type)
        result = state.detector.analyze_flow(flow, use_window=False)
        state.record_result(result)
        results.append(result)
    await broadcast({"type": "update", "event": results[-1], "stats": state.snapshot()})
    return {"injected": len(results), "results": results}


@app.post("/api/clear")
async def clear_stats():
    state.reset_stats()
    state.last_error = None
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