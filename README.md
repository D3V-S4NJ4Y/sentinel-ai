# SENTINEL-AI 🛡️
### Enterprise-Grade AI Self-Learning Cyber Defense System

```
  ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗      █████╗ ██╗
  ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║     ██╔══██╗██║
  ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║     ███████║██║
  ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║     ██╔══██║██║
  ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗██║  ██║██║
  ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝╚═╝  ╚═╝╚═╝
```

> Real-time AI Intrusion Detection & Prevention System (IDS/IPS) with CNN+BiLSTM+Attention ensemble, automated defense, and live TUI dashboard.

---

## 📋 Table of Contents

1. [Overview](#overview)
2. [Features](#features)
3. [Architecture](#architecture)
4. [Requirements](#requirements)
5. [Installation — Windows](#installation--windows)
6. [Installation — Linux](#installation--linux)
7. [Configuration](#configuration)
8. [Usage — All Modes](#usage--all-modes)
9. [Training Your Models](#training-your-models)
10. [REST API](#rest-api)
11. [Dashboard (TUI)](#dashboard-tui)
12. [Docker Deployment](#docker-deployment)
13. [Kubernetes Deployment](#kubernetes-deployment)
14. [Testing](#testing)
15. [Attack Simulation (Lab)](#attack-simulation-lab)
16. [Troubleshooting](#troubleshooting)
17. [Project Structure](#project-structure)

---

## Overview

SENTINEL-AI is a production-grade, fully asynchronous Intrusion Detection and Prevention System. It captures live network traffic, extracts 65 CICIDS2017-compatible features per flow, and runs an ensemble of three AI models to classify and respond to threats in real time.

**Default mode is Observe-Only** — it logs and alerts but never modifies your firewall unless you explicitly pass `--live-defense`.

### What It Detects

| Attack Type | Description |
|-------------|-------------|
| DDoS | Distributed Denial of Service floods |
| DoS | Single-source denial of service |
| Brute Force | SSH/RDP/FTP password attacks |
| Port Scan | Network reconnaissance scans |
| Botnet | C2 beacon communication |
| Heartbleed | SSL heartbeat exploit |
| Web Attack | SQLi, XSS, directory traversal |
| Anomaly | Novel/zero-day via IsolationForest |

---

## Features

- **Real-time packet capture** — Scapy on Linux/macOS, Npcap on Windows
- **Bidirectional flow analysis** — CICFlowMeter-style 77-feature extraction
- **Ensemble AI (3 models)**:
  - CNN+BiLSTM+Attention (60% weight) — primary deep learning classifier
  - XGBoost (30% weight) — fast secondary classifier
  - IsolationForest (10% weight) — anomaly/zero-day detection
- **Online learning** — River incremental learning adapts to new patterns
- **Drift detection** — Page-Hinkley + ADWIN concept drift detection
- **Explainable AI** — SHAP feature importance for every prediction
- **Composite threat scoring** — 0–10 score with frequency multiplier per IP
- **OS-adaptive IP blocking** — iptables (Linux), netsh (Windows), pfctl (macOS)
- **Live TUI dashboard** — 6-panel Textual dashboard
- **REST API** — 12 FastAPI endpoints with JWT + API key auth
- **WebSocket feeds** — Real-time threat stream and stats push
- **Async SQLite storage** — WAL-mode persistent incident database
- **Redis pub/sub** — Optional multi-node event broadcasting
- **Docker + Kubernetes** — Full container deployment support
- **Demo mode** — Works without root/admin using synthetic traffic

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        SENTINEL-AI Pipeline                      │
│                                                                   │
│  Network Interface                                               │
│       │                                                          │
│       ▼                                                          │
│  [PacketSniffer] ──→ [FlowManager] ──→ [FeatureExtractor]      │
│                           │                   │                  │
│                     (77 features)      (65 scaled features)     │
│                                               │                  │
│                                               ▼                  │
│                               ┌──────────────────────────┐      │
│                               │     EnsemblePredictor    │      │
│                               │  CNN+BiLSTM (60%) ──┐   │      │
│                               │  XGBoost    (30%) ──┼──→│      │
│                               │  IsoForest  (10%) ──┘   │      │
│                               └──────────────────────────┘      │
│                                               │                  │
│                                               ▼                  │
│                               [ThreatScorer 0-10] ──→ [SHAP]   │
│                                               │                  │
│                               ┌───────────────▼──────────┐      │
│                               │     ResponseEngine       │      │
│                               │  AlertManager            │      │
│                               │  IPBlocker (OS-adaptive) │      │
│                               │  RiverLearner (online)   │      │
│                               └──────────────────────────┘      │
│                                               │                  │
│                    ┌──────────────────────────▼─────────┐       │
│                    │  Dashboard  │  REST API  │  SQLite  │       │
│                    │  (Textual)  │  (FastAPI) │  (async) │       │
│                    └────────────────────────────────────-┘       │
└─────────────────────────────────────────────────────────────────┘
```

---

## Requirements

### Minimum Hardware
| Component | Minimum | Recommended |
|-----------|---------|-------------|
| CPU | 4 cores | 8+ cores |
| RAM | 4 GB | 16 GB |
| Disk | 10 GB | 50 GB |
| GPU | Not required | NVIDIA (TF GPU) |

### Software
| Component | Version |
|-----------|---------|
| Python | 3.11+ |
| TensorFlow | 2.15+ |
| Operating System | Windows 10/11 or Linux (Ubuntu 20.04+) |

---

## Installation — Windows

### Step 1: Install Prerequisites

**1a. Python 3.11+**
```
Download: https://www.python.org/downloads/
```
> ⚠️ During install, check **"Add Python to PATH"**

Verify:
```powershell
python --version
# Should show: Python 3.11.x or higher
```

**1b. Npcap (for live packet capture)**
```
Download: https://npcap.com/#download
```
> During install, check **"WinPcap API-compatible Mode"**
> (Not needed for demo mode)

**1c. Windows Terminal (recommended)**
```powershell
winget install Microsoft.WindowsTerminal
```

**1d. Git (optional)**
```
Download: https://git-scm.com/download/win
```

---

### Step 2: Open the Project

Open **Windows Terminal** (or PowerShell):
```powershell
cd "C:\Users\sanja\Desktop\AI Based Self-Learning Cyber Defense\sentinel-ai"
```

---

### Step 3: Create Virtual Environment

```powershell
python -m venv .venv
.venv\Scripts\activate
```

You will see `(.venv)` in your prompt — this means the virtual environment is active.

> Every time you open a new terminal, run `.venv\Scripts\activate` again.

---

### Step 4: Install Dependencies

```powershell
# Core dependencies (~500MB, takes 5-10 minutes)
pip install -r requirements.txt
```

If TensorFlow GPU install fails:
```powershell
pip install tensorflow-cpu==2.15.0
```

Verify installation:
```powershell
python scripts\verify_system.py
```

---

### Step 5: Import Artifacts (from Notebook)

If you have the trained notebook artifacts:
```powershell
python scripts\import_artifacts.py
```

If not, skip this — demo mode will work with synthetic data.

---

### Step 6: Run the System

**Option A — Demo Mode (No admin, No Npcap needed)**
```powershell
python main.py --demo
```

**Option B — Live Capture (Npcap + Admin required)**
```powershell
# Right-click PowerShell → "Run as Administrator"
python main.py
```

**Option C — Active Blocking (Admin required)**
```powershell
# Administrator PowerShell
python main.py --live-defense
```

**Option D — Headless (No TUI, API only)**
```powershell
python main.py --demo --headless
```

## List available interfaces:

```powershell
Get-NetAdapter | Where-Object {$_.Status -eq "Up"} | Select-Object Name, InterfaceDescription
```

```
# Output example:
# Name          InterfaceDescription
# ----          --------------------
# Wi-Fi         Intel(R) Wi-Fi 6 AX201 160MHz
# Ethernet      Realtek PCIe GbE Family Controller
```

# Example output:
 ['Ethernet', 'Wi-Fi', 'Loopback']

# Run with specific interface:
```bash
python main.py --interface "Wi-Fi"
```
---

### Windows — What Needs Admin?

| Feature | Normal User | Administrator |
|---------|-------------|---------------|
| Demo mode | ✅ Yes | — |
| REST API | ✅ Yes | — |
| Unit tests | ✅ Yes | — |
| Training | ✅ Yes | — |
| Live packet capture | ❌ No | ✅ Yes |
| IP blocking (netsh) | ❌ No | ✅ Yes |

> **Windows uses `netsh advfirewall` instead of `sudo`/`iptables`**

---

## Installation — Linux

### Step 1: Install Prerequisites

**Ubuntu / Debian:**
```bash
sudo apt update
sudo apt install -y python3.11 python3.11-venv python3-pip \
    libpcap-dev nmap git build-essential
```

**CentOS / RHEL / Fedora:**
```bash
sudo dnf install -y python3.11 python3-pip libpcap-devel git
```

Verify Python version:
```bash
python3.11 --version
```

---

### Step 2: Clone / Enter Project

```bash
cd ~/Desktop/"AI Based Self-Learning Cyber Defense"/sentinel-ai
# or wherever your project is located
```

---

### Step 3: Create Virtual Environment

```bash
python3.11 -m venv .venv
source .venv/bin/activate
```

You will see `(.venv)` in your prompt.

> Every new terminal session: `source .venv/bin/activate`

---

### Step 4: Install Dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

For GPU support (NVIDIA):
```bash
pip install tensorflow[and-cuda]
```

Verify:
```bash
python scripts/verify_system.py
```


---

### Step 5: Run the System

**Option A — Demo Mode (No root needed)**
```bash
python main.py --demo
```

**Option B — Live Capture (root required)**
```bash
sudo python main.py
# or: sudo .venv/bin/python main.py
```

**Option C — Active Blocking (root required)**
```bash
sudo python main.py --live-defense
```

**Option D — Headless (background, no TUI)**
```bash
python main.py --demo --headless &
```

**Option E — Using Makefile shortcuts**
```bash
make run-demo      # Demo mode
make run-live      # Live capture (uses sudo automatically)
make run-defense   # Active blocking (uses sudo)
```

---

### Linux — Permission Summary

| Feature | Regular User | Root (sudo) |
|---------|-------------|-------------|
| Demo mode | ✅ Yes | — |
| REST API | ✅ Yes | — |
| Tests | ✅ Yes | — |
| Training | ✅ Yes | — |
| Live packet capture | ❌ No | ✅ Yes |
| iptables IP blocking | ❌ No | ✅ Yes |

---

## Configuration

All config files are in `config/`:

### `config/default.yaml` — Main Settings
```yaml
system:
  name: "SENTINEL-AI"
  log_level: "INFO"       # DEBUG, INFO, WARNING, ERROR

capture:
  interface: "auto"       # or "eth0", "wlan0", "Wi-Fi"
  queue_size: 10000

ai:
  gpu_enabled: false      # Set true for NVIDIA GPU

redis:
  enabled: false          # Set true if Redis is running
  host: "localhost"
  port: 6379
```

### `config/defense.yaml` — Defense Thresholds
```yaml
thresholds:
  critical: 9.0   # Score >= 9.0 → CRITICAL
  high: 7.0       # Score >= 7.0 → HIGH
  medium: 5.0
  low: 3.0

whitelist:
  - "127.0.0.1"
  - "::1"
  - "192.168.0.0/16"   # Add your local network here
```

### Environment Variables Override
Create a `.env` file (copy from `.env.example`):
```bash
# Windows
copy .env.example .env

# Linux
cp .env.example .env
```

Edit `.env`:
```env
SENTINEL_API_KEY=your-secret-api-key-here
SENTINEL_JWT_SECRET=your-jwt-secret-here
SENTINEL_AUTH_DISABLED=true       # For development
SENTINEL_AI_GPU_ENABLED=false
SENTINEL_LOG_LEVEL=INFO
```

---

## Usage — All Modes

### CLI Flags

```
python main.py [OPTIONS]

  --demo            Simulate traffic (no network capture needed)
  --live-defense    Enable real firewall blocking (needs root/admin)
  --headless        No TUI dashboard (API only)
  --interface TEXT  Network interface (e.g. eth0, Wi-Fi)
  --log-level TEXT  DEBUG | INFO | WARNING | ERROR
  --api-port INT    REST API port (default: 8080)
  --help            Show help message
```

### Mode Comparison

| Mode | Command | Root? | Network? | TUI? |
|------|---------|-------|----------|------|
| Demo | `python main.py --demo` | ❌ | ❌ | ✅ |
| Demo Headless | `python main.py --demo --headless` | ❌ | ❌ | ❌ |
| Live Observe | `python main.py` | ✅ | ✅ | ✅ |
| Live Defense | `python main.py --live-defense` | ✅ | ✅ | ✅ |

---

## Training Your Models

### Step 1: Prepare Data

Export artifacts from your Jupyter notebook:
```bash
python scripts/import_artifacts.py
```

This looks for and copies:
- `scaler.pkl` — RobustScaler
- `label_encoder.pkl` — LabelEncoder
- `selector.pkl` — VarianceThreshold
- `prepared_train_test.npz` — Training data

### Step 2: Train All Models

```bash
# Train CNN + XGBoost + IsolationForest
python scripts/train_all.py

# Train specific model only
python scripts/train_all.py --model cnn
python scripts/train_all.py --model xgb
python scripts/train_all.py --model iso

# Custom epochs
python scripts/train_all.py --epochs 100 --batch-size 256
```

### Step 3: Evaluate

```bash
python training/evaluate.py
```

Output: `artifacts/evaluation_report.json` with:
- Accuracy, Macro F1, ROC-AUC per model
- Per-class precision/recall/F1
- Confusion matrix
- Per-sample inference latency

### Step 4: Export Model

```bash
python scripts/export_model.py
```

Saves trained Keras model to `models/cnn_bilstm_attention/model.h5`

---

## REST API

### Start the API Server

**Windows:**
```powershell
python -m uvicorn sentinel_ai.api.app:app --host 0.0.0.0 --port 8080
```

**Linux:**
```bash
uvicorn sentinel_ai.api.app:app --host 0.0.0.0 --port 8080
```

**Interactive docs:** `http://localhost:8080/docs`
**OpenAPI JSON:** `http://localhost:8080/openapi.json`

### Authentication

Use API key in header:
```bash
curl -H "X-API-Key: sentinel-dev-key-change-in-production" \
     http://localhost:8080/api/v1/status
```

Get JWT token:
```bash
curl "http://localhost:8080/api/v1/auth/token?api_key=sentinel-dev-key-change-in-production"
```

Disable auth (development only) — set in `.env`:
```
SENTINEL_AUTH_DISABLED=true
```

### Key Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health` | Health check (no auth) |
| GET | `/api/v1/status` | Full system status |
| GET | `/api/v1/models` | AI model health |
| GET | `/api/v1/incidents` | Recent threat incidents |
| GET | `/api/v1/blocks` | Currently blocked IPs |
| POST | `/api/v1/blocks` | Manually block an IP |
| DELETE | `/api/v1/blocks/{ip}` | Unblock an IP |
| GET | `/api/v1/threats` | Threat statistics |
| GET | `/api/v1/traffic` | Live traffic stats |
| POST | `/api/v1/predict` | On-demand prediction |
| POST | `/api/v1/reports/generate` | Generate report |

### WebSocket

```javascript
// Real-time threat stream
const ws = new WebSocket(
  "ws://localhost:8080/ws/threats?api_key=sentinel-dev-key-change-in-production"
);
ws.onmessage = (event) => {
  const threat = JSON.parse(event.data);
  console.log(threat.attack_type, threat.score);
};

// System stats every second
const stats = new WebSocket(
  "ws://localhost:8080/ws/stats?api_key=sentinel-dev-key-change-in-production&interval=1"
);
```

---

## Dashboard (TUI)

The Textual TUI dashboard launches automatically with `python main.py`.

### Panels

| Panel | Description |
|-------|-------------|
| Stats Bar | Packets / Flows / Threats / Blocked / Uptime |
| Live Traffic | Color-coded real-time flow table |
| Threat Detections | Score bars, severity, block status |
| AI Status | Model readiness, SHAP features, drift |
| System Metrics | CPU/RAM bars, PPS sparkline |
| Blocked IPs | Active blocks with countdown timers |

### Keyboard Shortcuts

| Key | Action |
|-----|--------|
| `q` | Quit |
| `d` | Toggle demo/live mode |
| `c` | Clear threat log |
| `?` | Show help |

---

## Docker Deployment

### Quick Start

```bash
# Build image
docker build -t sentinel-ai:latest -f docker/Dockerfile .

# Run with Docker Compose (includes Redis)
docker compose -f docker/docker-compose.yml up -d

# View logs
docker compose -f docker/docker-compose.yml logs -f sentinel-ai
```

### Environment Setup for Docker

```bash
# Set required secrets
export SENTINEL_API_KEY="your-production-key"
export SENTINEL_JWT_SECRET="your-jwt-secret"
```

### Docker Capabilities Required

Live packet capture requires:
```yaml
cap_add:
  - NET_ADMIN
  - NET_RAW
```
These are already configured in `docker/docker-compose.yml`.

---

## Kubernetes Deployment

### Deploy

```bash
# Create namespace + all resources
kubectl apply -f k8s/manifests.yaml

# Deploy the application
kubectl apply -f k8s/deployment.yaml

# Check status
kubectl get all -n sentinel
```

### Update Secrets

```bash
kubectl create secret generic sentinel-secrets \
  --namespace sentinel \
  --from-literal=api-key="YOUR_API_KEY" \
  --from-literal=jwt-secret="YOUR_JWT_SECRET" \
  --dry-run=client -o yaml | kubectl apply -f -
```

### Scale

```bash
# Manual scale
kubectl scale deployment sentinel-ai -n sentinel --replicas=3

# HPA is pre-configured (scales 1-5 based on CPU/RAM)
kubectl get hpa -n sentinel
```

---

## Testing

### Run All Tests

```bash
# Windows
pytest tests\ -v

# Linux
pytest tests/ -v
```

### Run Specific Test Suites

```bash
# Unit tests only (no models needed)
pytest tests/unit/ -v

# Integration tests (in-memory DB)
pytest tests/integration/ -v

# With coverage report
pytest tests/ --cov=sentinel_ai --cov-report=html
```

### Test Descriptions

| File | Tests | What It Tests |
|------|-------|---------------|
| `test_threat_scorer.py` | 12 | Score computation, severity levels, frequency multiplier |
| `test_ensemble_predictor.py` | 10 | Async prediction, model voting, JSON serialization |
| `test_ip_blocker.py` | 12 | Blocking, whitelist, CIDR ranges, expiry |
| `test_analytics.py` | 15 | TrafficAnalyzer, ThreatIntelligence, top IPs |
| `test_pipeline.py` | 8 | End-to-end feature → prediction → response |
| `test_database.py` | 9 | SQLite insert, filter, pagination |

---

## Attack Simulation (Lab)

> ⚠️ **ONLY use in authorized lab environments. Never against production systems.**

```bash
# Windows
python scripts\simulate_attack.py --target 127.0.0.1 --scenario portscan

# Linux
python scripts/simulate_attack.py --target 127.0.0.1 --scenario all
```

### Available Scenarios

| Scenario | Description |
|----------|-------------|
| `portscan` | TCP port probe (ports 1-200) |
| `bruteforce` | Rapid SSH connection attempts |
| `ddos` | TCP connection flood |
| `bot` | C2 beacon simulation |
| `sqli` | SQL injection HTTP requests |
| `all` | All scenarios in sequence |

### Options

```
--target    Target IP (default: 127.0.0.1)
--scenario  Attack type (portscan/bruteforce/ddos/bot/sqli/all)
--intensity Number of connections/requests (default: 100)
--delay     Delay between packets in seconds (default: 0.01)
```

---

## Troubleshooting

### Windows

| Error | Fix |
|-------|-----|
| `Npcap not found` | Install from npcap.com with WinPcap mode |
| `Access Denied` on capture | Run PowerShell as Administrator |
| Dashboard shows garbled text | Use Windows Terminal, not CMD |
| `tensorflow` install fails | Use `pip install tensorflow-cpu` |
| `asyncio` event loop error | Already handled — update to Python 3.11+ |
| `ImportError: textual` | `pip install textual>=0.50.0` |

### Linux

| Error | Fix |
|-------|-----|
| `iptables: Permission denied` | Run with `sudo python main.py --live-defense` |
| `pcap: No such device` | Check interface: `ip link show` |
| `libpcap not found` | `sudo apt install libpcap-dev` |
| `CUDA out of memory` | Set `gpu_enabled: false` in `config/default.yaml` |
| Scapy permission error | `sudo setcap cap_net_raw+eip .venv/bin/python` |

### General

| Error | Fix |
|-------|-----|
| Models not found | Run `python scripts/import_artifacts.py` then `python scripts/export_model.py` |
| Low accuracy | Retrain with `python scripts/train_all.py` |
| API auth failing | Set `SENTINEL_AUTH_DISABLED=true` in `.env` for dev |
| Redis connection error | Set `redis.enabled: false` in `config/default.yaml` |

### Pre-flight Check

Always run this first when something doesn't work:
```bash
python scripts/verify_system.py
```

---

## Project Structure

```
sentinel-ai/
│
├── sentinel_ai/                 # Main Python package
│   ├── core/                    # Config, logging, events, exceptions
│   ├── capture/                 # Packet sniffer, flow manager, feature extractor
│   ├── ai/                      # CNN+BiLSTM, XGBoost, IsoForest, SHAP, drift
│   ├── defense/                 # IP blocker, alert manager, response engine
│   ├── storage/                 # SQLite database, Redis client
│   ├── dashboard/               # Textual TUI, 6 panel widgets, custom widgets
│   ├── api/                     # FastAPI app, routes, schemas, auth, WebSocket
│   ├── analytics/               # Traffic analyzer, threat intelligence, reports
│   └── training/                # Trainer, evaluator
│
├── config/                      # YAML configuration files
│   ├── default.yaml
│   ├── models.yaml
│   ├── defense.yaml
│   └── logging.yaml
│
├── models/                      # Trained model files
│   ├── cnn_bilstm_attention/
│   ├── xgboost/
│   ├── isolation_forest/
│   └── river/
│
├── artifacts/                   # Preprocessing artifacts (from notebook)
│   ├── scaler.pkl
│   ├── selector.pkl
│   └── label_encoder.pkl
│
├── scripts/                     # Utility scripts
│   ├── verify_system.py         # Pre-flight check
│   ├── import_artifacts.py      # Import from notebook
│   ├── export_model.py          # Export trained model
│   ├── train_all.py             # Master training pipeline
│   ├── benchmark.py             # Inference latency benchmark
│   └── simulate_attack.py       # Red team simulation
│
├── tests/
│   ├── unit/                    # 49 unit tests
│   ├── integration/             # 17 integration tests
│   └── fixtures/                # Shared pytest fixtures
│
├── training/                    # Training modules
│   ├── trainer.py
│   └── evaluate.py
│
├── docker/
│   ├── Dockerfile
│   └── docker-compose.yml
│
├── k8s/
│   ├── deployment.yaml
│   └── manifests.yaml
│
├── .github/workflows/ci.yml     # GitHub Actions CI/CD
├── main.py                      # CLI entry point
├── requirements.txt             # Production dependencies
├── requirements-dev.txt         # Development dependencies
├── pyproject.toml               # Package config
├── pytest.ini                   # Test config
├── Makefile                     # Dev shortcuts
├── CHANGELOG.md                 # Version history
└── CONTRIBUTING.md              # Contributor guide
```

---

## Quick Reference

### Windows
```powershell
.venv\Scripts\activate
python scripts\verify_system.py        # Check system
python main.py --demo                  # Start (no admin)
python main.py --live-defense          # Start (admin needed)
python -m uvicorn sentinel_ai.api.app:app --port 8080
pytest tests\ -v
python scripts\benchmark.py
python scripts\simulate_attack.py --scenario all
```

### Linux
```bash
source .venv/bin/activate
python scripts/verify_system.py        # Check system
python main.py --demo                  # Start (no root)
sudo python main.py --live-defense     # Start (root needed)
uvicorn sentinel_ai.api.app:app --host 0.0.0.0 --port 8080
pytest tests/ -v
make test                              # All tests via Makefile
make benchmark
make simulate-all
```

---

## License

MIT License — See [LICENSE](LICENSE) for details.

## Security

**Do not open public GitHub issues for vulnerabilities.**
Email: `security@your-org.com` with subject `[SENTINEL-AI SECURITY]`

---

<div align="center">
  <strong>Built with ❤️ for Enterprise Cybersecurity</strong><br>
  TensorFlow • XGBoost • River • Textual • FastAPI • Redis • Docker • Kubernetes
</div>
