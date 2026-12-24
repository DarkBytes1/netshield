# NetShield – AI-Based Network Intrusion Detection System

Real-time network intrusion detection powered by FastAPI, WebSockets, scikit-learn (RandomForest + IsolationForest), and a live SOC monitoring dashboard.

## Features

- **Dual ML Detection Engine**:
  - Supervised `RandomForestClassifier` for classifying `Normal`, `PortScan`, `DDoS`, `BruteForce`, and `DataExfiltration`.
  - Unsupervised `IsolationForest` anomaly detector for unknown outlier traffic.
  - Sliding-window heuristic tracking unique destination ports for rapid port-scan detection.
- **Live Monitoring Dashboard**:
  - Real-time WebSocket updates with auto-reconnect and REST polling fallback.
  - Live Traffic Monitor (Normal vs Threats / sec), Attack Classification, and Protocol Breakdown charts.
  - Interactive **Live Detection Test Lab** to inject synthetic attack bursts (`PortScan`, `DDoS`, `BruteForce`, `DataExfiltration`, `Anomaly`).
  - Filterable security alerts (severity pills, text search, click-to-filter by source IP), live packet flow stream, and CSV export.
- **Dual Capture Modes**:
  - `simulate` (default): Cloud-safe realistic traffic generator.
  - `live`: Real packet capture via Scapy (requires Linux root / `CAP_NET_RAW`; gracefully falls back to `simulate` with a visible dashboard banner if unavailable).

## Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Train models (already generated under ./models/)
python train_model.py

# Start the server
uvicorn app:app --reload --port 8000
```

Open `http://127.0.0.1:8000` in your browser.

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `NETSHIELD_MODE` | `simulate` | `simulate` or `live` |
| `NETSHIELD_INTERFACE` | *(default iface)* | Optional interface name for Scapy live capture |
| `PORT` | `8000` | HTTP server port (used in Docker / Render / Procfile) |

## API Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Live monitoring dashboard |
| `GET` | `/api/health` | Health check (`status`, `mode`, `running`, `uptime_seconds`, `clients`) |
| `GET` | `/api/stats` | Current KPI counters, timeline, alerts, top attackers, recent flows |
| `GET` | `/api/alerts` | Full alert list (optional `?severity=CRITICAL&limit=50`) |
| `GET` | `/api/model-info` | Trained model metadata (`accuracy`, `features`, `classes`) |
| `POST` | `/api/mode` | Switch mode (`simulate` / `live`) or pause/resume (`running`) |
| `POST` | `/api/simulate/attack` | Inject synthetic flows for live testing (`attack_type`, `count`) |
| `POST` | `/api/clear` | Reset counters, alerts, timeline, and detector window history |
| `WS` | `/ws` | Real-time telemetry stream (supports `"ping"` → `{"type":"pong"}`) |

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## Deployment

### Render (Blueprint)
This repo includes `render.yaml`. Push to GitHub, then in Render click **New → Blueprint** and select this repository.

### Docker / Cloud Run / Railway / Fly.io
```bash
docker build -t netshield .
docker run -p 8000:8000 -e NETSHIELD_MODE=simulate netshield
```
