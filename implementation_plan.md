# AI-Powered Cloud-Aware NIDS/IPS Platform — Implementation Plan

A professional desktop cybersecurity application that captures network traffic, classifies it using a trained Random Forest model, and presents results in a sleek SOC-style dark UI. Includes cloud log analysis, REST API, and demo mode.

---

## User Review Required

> [!IMPORTANT]
> **PyQt5 vs PyQt6** — The spec mentions PyQt5/PyQt6. I will use **PyQt6** as it is the current maintained version. PyQt5 is largely equivalent but has subtle API differences. Please confirm.

> [!IMPORTANT]
> **Dataset Availability** — The CICIDS2017 and UNSW-NB15 datasets are large (several GB). I will:
> 1. Create a **data preparation script** that downloads/processes these datasets
> 2. Ship a **small synthetic sample** (~500 rows) for demo mode so the app works out-of-the-box
> 3. Pre-train a model on the synthetic sample; users can retrain on full datasets

> [!WARNING]
> **Admin Privileges for Live Capture** — Scapy's `sniff()` requires admin/root privileges. The app will default to **Demo Mode** (simulated traffic) and only attempt live capture when explicitly enabled by the user.

> [!IMPORTANT]
> **Npcap/WinPcap Dependency** — On Windows, Scapy requires Npcap (or legacy WinPcap) installed. The docs will note this prerequisite. The app will gracefully degrade to demo mode if not available.

---

## Proposed Changes

### Project Structure

```
c:\Users\ashan\Desktop\nids\
├── main.py                          # Application entry point
├── config.json                      # Configuration file
├── requirements.txt                 # Python dependencies
├── setup.py                         # Package setup for pip install
├── README.md                        # Project overview
│
├── data/
│   ├── sample_cicids.csv            # Small synthetic sample (~500 rows)
│   ├── sample_unsw.csv              # Small synthetic sample (~500 rows)
│   ├── sample_vpc_flow_logs.json    # Sample AWS VPC flow logs
│   └── prepare_data.py             # Script to download & preprocess full datasets
│
├── models/
│   ├── train_model.py               # Training script (Random Forest)
│   ├── trained_model.joblib         # Pre-trained model (on sample data)
│   ├── label_encoder.joblib         # Label encoder mappings
│   └── scaler.joblib                # Feature scaler
│
├── packet_capture/
│   ├── __init__.py
│   ├── capture.py                   # Live Scapy packet capture (threaded)
│   ├── feature_extractor.py         # Extract ML features from packets/flows
│   └── demo_traffic.py             # Simulated traffic generator for demo mode
│
├── detection_engine/
│   ├── __init__.py
│   ├── detector.py                  # ML inference engine
│   ├── explainer.py                 # Simple feature-based explanations
│   └── rules.py                     # Signature-based rule matching
│
├── response_engine/
│   ├── __init__.py
│   ├── alerter.py                   # Alert generation & management
│   ├── responder.py                 # Simulated IPS actions (block, drop)
│   └── logger.py                    # Structured logging to files
│
├── cloud_monitor/
│   ├── __init__.py
│   ├── vpc_parser.py                # Parse AWS VPC Flow Log format
│   └── anomaly_detector.py          # Statistical anomaly detection on cloud logs
│
├── api/
│   ├── __init__.py
│   └── server.py                    # Flask REST API (/detect, /alerts, /logs)
│
├── ui/
│   ├── __init__.py
│   ├── main_window.py               # Main application window with tab layout
│   ├── dashboard_page.py            # Live Threat Panel + Traffic Summary
│   ├── network_table_page.py        # Network Activity Table
│   ├── alerts_page.py               # Alert Section with filtering
│   ├── cloud_page.py                # Cloud Monitoring view
│   ├── explainer_page.py            # Explainable AI Panel
│   ├── settings_page.py             # Configuration UI
│   └── widgets/
│       ├── __init__.py
│       ├── threat_gauge.py          # Custom threat level gauge widget
│       ├── stat_card.py             # Metric card widget
│       ├── traffic_chart.py         # Real-time traffic chart (matplotlib)
│       └── log_viewer.py           # Scrolling log viewer widget
│
├── styles/
│   └── dark_theme.qss              # Complete QSS dark theme
│
├── logs/
│   └── .gitkeep                    # Log directory (runtime)
│
├── docs/
│   ├── installation.md             # Installation guide
│   ├── user_guide.md               # How to run the app
│   ├── training_guide.md           # How to train the model
│   ├── integration_guide.md        # How to use modules in other projects
│   └── api_reference.md            # REST API documentation
│
└── installer/
    ├── build.py                    # PyInstaller build script
    └── nids_platform.spec          # PyInstaller spec file
```

---

### Phase 1: Foundation & Data Layer

#### [NEW] [requirements.txt](file:///c:/Users/ashan/Desktop/nids/requirements.txt)
- PyQt6, scapy, scikit-learn, pandas, numpy, flask, joblib, matplotlib, psutil

#### [NEW] [config.json](file:///c:/Users/ashan/Desktop/nids/config.json)
- Detection thresholds, feature toggles, API port, log settings, demo mode flag, cloud log path

#### [NEW] [sample_cicids.csv](file:///c:/Users/ashan/Desktop/nids/data/sample_cicids.csv)
- Synthetic 500-row dataset mimicking CICIDS2017 schema: `Flow Duration, Total Fwd Packets, Total Backward Packets, Flow Bytes/s, Flow Packets/s, Fwd Packet Length Mean, Bwd Packet Length Mean, Flow IAT Mean, Fwd IAT Mean, SYN Flag Count, FIN Flag Count, RST Flag Count, PSH Flag Count, ACK Flag Count, Packet Length Mean, Packet Length Std, Label`
- Labels: `BENIGN, DoS, PortScan, DDoS, Bot, Infiltration`

#### [NEW] [sample_unsw.csv](file:///c:/Users/ashan/Desktop/nids/data/sample_unsw.csv)
- Synthetic 500-row dataset mimicking UNSW-NB15 schema with key features: `dur, proto, service, state, spkts, dpkts, sbytes, dbytes, rate, sttl, dttl, sload, dload, attack_cat, label`

#### [NEW] [sample_vpc_flow_logs.json](file:///c:/Users/ashan/Desktop/nids/data/sample_vpc_flow_logs.json)
- 200 simulated AWS VPC Flow Log entries with normal + anomalous patterns

#### [NEW] [prepare_data.py](file:///c:/Users/ashan/Desktop/nids/data/prepare_data.py)
- Download instructions and preprocessing pipeline for full CICIDS2017/UNSW-NB15
- Data cleaning (drop NaN/Inf), feature selection, label encoding, normalization

---

### Phase 2: ML Model Training

#### [NEW] [train_model.py](file:///c:/Users/ashan/Desktop/nids/models/train_model.py)
- Load sample or full dataset
- Feature selection (top 15 features by importance)
- Train/test split (70/30)
- Random Forest classifier (`n_estimators=100`)
- Save model, scaler, and label encoder via joblib
- Print classification report and confusion matrix
- Auto-run on first launch to generate `trained_model.joblib`

#### [NEW] [trained_model.joblib](file:///c:/Users/ashan/Desktop/nids/models/trained_model.joblib)
- Pre-trained on synthetic sample data (generated during build)

---

### Phase 3: Packet Capture & Feature Extraction

#### [NEW] [capture.py](file:///c:/Users/ashan/Desktop/nids/packet_capture/capture.py)
- `PacketCaptureThread(QThread)` — runs Scapy sniff in a background thread
- Emits `packet_captured` signal with raw packet data
- Configurable interface selection, BPF filter
- Graceful start/stop with thread safety

#### [NEW] [feature_extractor.py](file:///c:/Users/ashan/Desktop/nids/packet_capture/feature_extractor.py)
- `FlowAggregator` — maintains flow state (keyed by 5-tuple)
- Extracts features matching the training schema:
  - Packet size, duration, inter-arrival time, protocol, flags, byte counts
- Returns feature vector as numpy array ready for model input

#### [NEW] [demo_traffic.py](file:///c:/Users/ashan/Desktop/nids/packet_capture/demo_traffic.py)
- `DemoTrafficGenerator(QThread)` — generates realistic simulated traffic
- Mixes normal traffic with attack patterns (DoS bursts, port scans, etc.)
- Emits same signal interface as live capture for seamless switching

---

### Phase 4: Detection & Response Engines

#### [NEW] [detector.py](file:///c:/Users/ashan/Desktop/nids/detection_engine/detector.py)
- `DetectionEngine` — loads model, scaler, label encoder
- `predict(features)` → returns `(attack_type, confidence, explanation)`
- Batch and single-packet prediction support

#### [NEW] [explainer.py](file:///c:/Users/ashan/Desktop/nids/detection_engine/explainer.py)
- Feature importance-based explanations
- Generates human-readable reasoning: "High SYN flag count (95th percentile) suggests port scan"
- Top contributing features per prediction

#### [NEW] [rules.py](file:///c:/Users/ashan/Desktop/nids/detection_engine/rules.py)
- Simple signature-based rules (configurable via config.json)
- Pattern matching for known attack signatures
- Complementary to ML detection

#### [NEW] [alerter.py](file:///c:/Users/ashan/Desktop/nids/response_engine/alerter.py)
- `AlertManager` — creates, stores, and manages alerts
- Severity classification (HIGH/MEDIUM/LOW)
- Deduplication and rate limiting
- Export to JSON/CSV

#### [NEW] [responder.py](file:///c:/Users/ashan/Desktop/nids/response_engine/responder.py)
- Simulated IPS actions: block IP, drop packet, rate limit
- Action logging with timestamps
- Configurable auto-response rules

#### [NEW] [logger.py](file:///c:/Users/ashan/Desktop/nids/response_engine/logger.py)
- Structured JSON logging to `logs/` directory
- Log rotation (size-based)
- Separate files for alerts, traffic, system events

---

### Phase 5: Cloud Monitoring

#### [NEW] [vpc_parser.py](file:///c:/Users/ashan/Desktop/nids/cloud_monitor/vpc_parser.py)
- Parse AWS VPC Flow Log format (version 2)
- Extract: source IP, dest IP, port, protocol, bytes, packets, action
- Normalize timestamps

#### [NEW] [anomaly_detector.py](file:///c:/Users/ashan/Desktop/nids/cloud_monitor/anomaly_detector.py)
- Statistical anomaly detection (Z-score based)
- Detect: unusual IP activity, traffic spikes, port scanning patterns
- Configurable thresholds

---

### Phase 6: REST API

#### [NEW] [server.py](file:///c:/Users/ashan/Desktop/nids/api/server.py)
- Flask server running in a background thread
- Endpoints:
  - `POST /detect` — submit packet features, get classification
  - `GET /alerts` — retrieve alerts with filtering (severity, time range)
  - `GET /logs` — retrieve system logs
  - `GET /status` — system health check
- JSON responses with proper error handling

---

### Phase 7: UI (PyQt6 + QSS)

#### [NEW] [dark_theme.qss](file:///c:/Users/ashan/Desktop/nids/styles/dark_theme.qss)
- Complete SOC-style dark theme:
  - Background: `#0a0a0f` (near-black with slight blue)
  - Panels: `#1a1a2e` (dark navy)
  - Accent: `#00d4ff` (cyan) for primary actions
  - Alerts: `#ff4444` (red/HIGH), `#ffaa00` (amber/MEDIUM), `#00e676` (green/NORMAL)
  - Text: `#e0e0e0`, `#ffffff`
  - Borders: `#2a2a3e`
- Styled: QPushButton, QTableWidget, QTabWidget, QGroupBox, QScrollBar, QLineEdit, QComboBox, QProgressBar

#### [NEW] [main_window.py](file:///c:/Users/ashan/Desktop/nids/ui/main_window.py)
- `MainWindow(QMainWindow)` — sidebar navigation + stacked pages
- System tray integration
- Status bar with connection info, packet count, threat level
- Menu bar with File, View, Tools, Help

#### [NEW] [dashboard_page.py](file:///c:/Users/ashan/Desktop/nids/ui/dashboard_page.py)
- **Stat Cards Row**: Total Packets, Threats Detected, Active Alerts, System Uptime
- **Live Threat Panel**: Real-time scrolling list of detected threats with severity badges
- **Traffic Summary Chart**: Matplotlib-based line chart showing packets/sec over time
- **Threat Distribution**: Pie/donut chart of attack type distribution

#### [NEW] [network_table_page.py](file:///c:/Users/ashan/Desktop/nids/ui/network_table_page.py)
- `QTableWidget` with columns: Time, Src IP, Dst IP, Protocol, Size, Classification, Confidence, Action
- Search/filter bar
- Row color coding by severity
- Right-click context menu (block IP, view details, export)
- Pagination for large datasets

#### [NEW] [alerts_page.py](file:///c:/Users/ashan/Desktop/nids/ui/alerts_page.py)
- Filterable alert list (by severity, type, time)
- Alert detail panel (expandable)
- Acknowledge/dismiss functionality
- Export alerts (JSON/CSV)

#### [NEW] [cloud_page.py](file:///c:/Users/ashan/Desktop/nids/ui/cloud_page.py)
- Upload/parse VPC flow logs
- Anomaly detection results table
- IP activity heatmap
- Traffic spike visualization

#### [NEW] [explainer_page.py](file:///c:/Users/ashan/Desktop/nids/ui/explainer_page.py)
- Select a detection event → see feature contribution breakdown
- Bar chart of feature importance for that prediction
- Human-readable explanation text
- Model confidence gauge

#### [NEW] [settings_page.py](file:///c:/Users/ashan/Desktop/nids/ui/settings_page.py)
- Detection thresholds
- Enable/disable features (live capture, API, cloud monitor)
- Network interface selection
- Custom rules editor
- Theme selection

#### Custom Widgets
- **[NEW] [stat_card.py](file:///c:/Users/ashan/Desktop/nids/ui/widgets/stat_card.py)** — Metric card with icon, value, label, trend indicator
- **[NEW] [threat_gauge.py](file:///c:/Users/ashan/Desktop/nids/ui/widgets/threat_gauge.py)** — Circular gauge showing overall threat level
- **[NEW] [traffic_chart.py](file:///c:/Users/ashan/Desktop/nids/ui/widgets/traffic_chart.py)** — Embedded matplotlib chart with dark theme
- **[NEW] [log_viewer.py](file:///c:/Users/ashan/Desktop/nids/ui/widgets/log_viewer.py)** — Auto-scrolling log display widget

---

### Phase 8: Documentation & Distribution

#### [NEW] [installation.md](file:///c:/Users/ashan/Desktop/nids/docs/installation.md)
- Prerequisites (Python 3.9+, Npcap for Windows)
- pip install instructions
- Executable download instructions

#### [NEW] [user_guide.md](file:///c:/Users/ashan/Desktop/nids/docs/user_guide.md)
- App walkthrough, feature descriptions, screenshots

#### [NEW] [training_guide.md](file:///c:/Users/ashan/Desktop/nids/docs/training_guide.md)
- How to obtain CICIDS2017/UNSW-NB15 datasets
- Running prepare_data.py and train_model.py

#### [NEW] [integration_guide.md](file:///c:/Users/ashan/Desktop/nids/docs/integration_guide.md)
- How to import detection_engine, packet_capture, etc. as standalone modules
- Code examples

#### [NEW] [api_reference.md](file:///c:/Users/ashan/Desktop/nids/docs/api_reference.md)
- REST API endpoints, request/response formats, examples

#### [NEW] [build.py](file:///c:/Users/ashan/Desktop/nids/installer/build.py)
- PyInstaller build automation script

---

## Build Order

| Phase | Components | Est. Files |
|-------|-----------|------------|
| 1 | Foundation: requirements.txt, config.json, sample data, main.py skeleton | 7 |
| 2 | ML: train_model.py, generate pre-trained model | 2 |
| 3 | Capture: capture.py, feature_extractor.py, demo_traffic.py | 4 |
| 4 | Detection: detector.py, explainer.py, rules.py, alerter.py, responder.py, logger.py | 7 |
| 5 | Cloud: vpc_parser.py, anomaly_detector.py | 3 |
| 6 | API: server.py | 2 |
| 7 | UI: QSS theme, all pages, all widgets, main_window.py | 12 |
| 8 | Docs & installer | 7 |
| **Total** | | **~44 files** |

---

## Open Questions

> [!IMPORTANT]
> 1. **PyQt5 or PyQt6?** — I plan to use PyQt6. Confirm?
> 2. **Should the app auto-train the model on first run**, or ship with a pre-trained model ready to go?
> 3. **Do you want matplotlib for charts**, or should I use pyqtgraph (faster, more native-feeling for real-time data)?
> 4. **API server** — should it start automatically with the app, or be toggled on/off by the user?

---

## Verification Plan

### Automated Tests
1. **Model Training**: Run `train_model.py` on sample data → verify model saves and achieves >90% accuracy on synthetic data
2. **Feature Extraction**: Unit test feature extractor with sample packets → verify output shape matches model input
3. **Detection Engine**: Feed known attack patterns → verify correct classification
4. **API**: Start Flask server → test all endpoints with curl/requests
5. **Build**: Run PyInstaller build script → verify .exe launches

### Manual Verification
1. **Launch App** → verify dashboard loads with demo data
2. **Demo Mode** → verify simulated traffic flows through pipeline → threats appear in UI
3. **Cloud Monitor** → load sample VPC logs → verify anomalies detected
4. **Explainer** → click detection event → verify explanation panel populates
5. **Settings** → change thresholds → verify detection behavior changes
6. **Export** → export alerts as JSON/CSV → verify file contents
