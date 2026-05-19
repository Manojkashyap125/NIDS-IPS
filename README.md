# AI-Powered Cloud-Aware NIDS/IPS Platform

A professional Network Intrusion Detection and Prevention System with ML-powered threat classification, explainable AI, cloud log analysis, and a sleek SOC-style dark UI.

![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)
![PyQt6](https://img.shields.io/badge/UI-PyQt6-green.svg)
![License](https://img.shields.io/badge/License-MIT-yellow.svg)

## Features

- **ML-Based Detection** — Random Forest classifier trained on CICIDS2017/UNSW-NB15 datasets
- **Real-Time Monitoring** — Live packet capture with Scapy or built-in demo traffic
- **Explainable AI** — Understand *why* threats were detected with feature analysis
- **Cloud Monitoring** — Parse and analyze AWS VPC Flow Logs for anomalies
- **IPS Response** — Simulate IP blocking, packet dropping, and rate limiting
- **REST API** — Integrate with SIEM tools via `/detect`, `/alerts`, `/logs` endpoints
- **Professional UI** — Dark SOC-style dashboard with real-time charts and threat gauge
- **Demo Mode** — Works out-of-the-box with simulated traffic and pre-trained model

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run the application
python main.py
```

The application will automatically:
- Generate synthetic sample datasets
- Train an initial ML model
- Launch in Demo Mode with simulated traffic

## Project Structure

```
nids/
├── main.py                 # Application entry point
├── config.json             # Configuration
├── requirements.txt        # Dependencies
├── data/                   # Datasets and preparation scripts
├── models/                 # ML model training and artifacts
├── packet_capture/         # Live/demo packet capture + feature extraction
├── detection_engine/       # ML detector, explainer, rule engine
├── response_engine/        # Alerts, IPS actions, logging
├── cloud_monitor/          # VPC Flow Log parser + anomaly detection
├── api/                    # REST API server
├── ui/                     # PyQt6 UI pages and widgets
├── styles/                 # QSS dark theme
├── logs/                   # Runtime log files
├── docs/                   # Documentation
└── installer/              # Distribution build scripts
```

## Documentation

- [Installation Guide](docs/installation.md)
- [User Guide](docs/user_guide.md)
- [Model Training Guide](docs/training_guide.md)
- [Integration Guide](docs/integration_guide.md)
- [API Reference](docs/api_reference.md)

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Language | Python 3.9+ |
| UI | PyQt6 + QSS |
| ML | Scikit-learn (Random Forest) |
| Capture | Scapy |
| API | Flask |
| Data | Pandas, NumPy |

## License

MIT License — Free to use, modify, and distribute.
