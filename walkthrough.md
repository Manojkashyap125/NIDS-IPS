# AI-Powered Cloud-Aware NIDS/IPS Platform — Walkthrough

## What Was Built

A complete professional desktop cybersecurity application with **44 files** across **8 modules**:

### Project Structure
```
nids/
├── main.py                          # Application orchestrator
├── config.json                      # Centralized configuration
├── requirements.txt                 # Python dependencies
├── setup.py                         # pip-installable package
├── README.md                        # Project documentation
├── data/
│   ├── prepare_data.py             # Synthetic data generator
│   ├── sample_cicids.csv           # 500-row CICIDS2017-style dataset
│   ├── sample_unsw.csv             # 500-row UNSW-NB15-style dataset
│   └── sample_vpc_flow_logs.json   # 200 AWS VPC flow log entries
├── models/
│   ├── train_model.py              # Random Forest training script
│   ├── trained_model.joblib        # Pre-trained model
│   ├── scaler.joblib               # Feature scaler
│   ├── label_encoder.joblib        # Label encoder
│   └── feature_names.joblib        # Feature name list
├── packet_capture/
│   ├── capture.py                  # Live Scapy capture (threaded)
│   ├── feature_extractor.py        # Flow aggregation + feature extraction
│   └── demo_traffic.py             # Simulated traffic generator
├── detection_engine/
│   ├── detector.py                 # ML inference engine
│   ├── explainer.py                # XAI explanations
│   └── rules.py                    # Signature-based rule engine (7 rules)
├── response_engine/
│   ├── alerter.py                  # Alert management + deduplication
│   ├── responder.py                # IPS actions (block/drop/rate-limit)
│   └── logger.py                   # Structured JSON logging
├── cloud_monitor/
│   ├── vpc_parser.py               # AWS VPC Flow Log parser
│   └── anomaly_detector.py         # Z-score anomaly detection
├── api/
│   └── server.py                   # Flask REST API (6 endpoints)
├── ui/
│   ├── main_window.py              # Sidebar + stacked pages
│   ├── dashboard_page.py           # Stats, gauge, chart, threat feed
│   ├── network_table_page.py       # Searchable packet table
│   ├── alerts_page.py              # Alert management + filtering
│   ├── cloud_page.py               # VPC log analysis
│   ├── explainer_page.py           # XAI visualization
│   ├── settings_page.py            # Configuration UI
│   └── widgets/                    # Reusable custom widgets
│       ├── stat_card.py            # Metric card with trends
│       ├── threat_gauge.py         # Animated circular gauge
│       ├── traffic_chart.py        # Real-time matplotlib chart
│       └── log_viewer.py           # Auto-scrolling log display
├── styles/
│   └── dark_theme.qss             # Complete SOC-style dark theme
├── docs/                           # 5 documentation guides
├── installer/
│   └── build.py                   # PyInstaller build script
└── logs/                          # Runtime log directory
```

---

## Key Features Implemented

| Feature | Details |
|---------|---------|
| **ML Detection** | Random Forest trained on 26 features, 6 attack classes |
| **Real-time Pipeline** | Packet → Feature Extraction → ML Prediction → Alert → UI |
| **Demo Mode** | Simulated traffic with DoS, PortScan, DDoS, Bot, Infiltration |
| **Live Capture** | Scapy-based capture with graceful degradation |
| **Rule Engine** | 7 built-in signatures + custom rule support |
| **Alert System** | Deduplication, rate limiting, severity classification |
| **IPS Response** | Auto-block, rate-limit, drop packet simulation |
| **Cloud Monitor** | VPC Flow Log parsing + Z-score anomaly detection |
| **Explainable AI** | Feature importance, key indicators, recommendations |
| **REST API** | 6 endpoints: /detect, /alerts, /logs, /blocked, /status, /model/importance |
| **Dark Theme** | Professional SOC-style QSS with cyan accent, severity colors |

---

## Verification

| Check | Result |
|-------|--------|
| Dependencies install | ✅ All packages installed |
| Sample data generation | ✅ 500-row CICIDS, 500-row UNSW, 200 VPC entries |
| Model training | ✅ Trained on sample data |
| Application launch | ✅ Running with demo traffic, no crashes |
| Detection pipeline | ✅ ML + rule engine processing packets |
| UI rendering | ✅ Dashboard, tables, gauges, charts active |

---

## How to Run

```bash
cd c:\Users\ashan\Desktop\nids
python main.py
```

The app auto-generates data and trains the model on first run. To retrain on real datasets, see [docs/training_guide.md](file:///c:/Users/ashan/Desktop/nids/docs/training_guide.md).
