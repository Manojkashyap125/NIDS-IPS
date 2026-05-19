# Installation Guide

## Prerequisites

- **Python 3.9+** — Download from [python.org](https://www.python.org/downloads/)
- **Npcap** (Windows, optional) — Required for live packet capture. Download from [npcap.com](https://npcap.com)
  - During installation, check "Install Npcap in WinPcap API-compatible Mode"
  - Not required for Demo Mode

## Installation

### Option 1: From Source (Recommended)

```bash
# Clone or download the project
cd nids

# Create virtual environment (recommended)
python -m venv venv
venv\Scripts\activate  # Windows
# source venv/bin/activate  # Linux/macOS

# Install dependencies
pip install -r requirements.txt
```

### Option 2: Using setup.py

```bash
pip install -e .
```

### Option 3: Pre-built Executable

Download the latest `.exe` from the releases page (if available) and run directly.

## Verify Installation

```bash
python -c "import PyQt6; import sklearn; import pandas; print('All dependencies OK')"
```

## First Run

```bash
python main.py
```

On first run, the application will:
1. Generate synthetic sample datasets in `data/`
2. Train the ML model on sample data
3. Launch the UI in Demo Mode

## Troubleshooting

| Issue | Solution |
|-------|----------|
| `ModuleNotFoundError: PyQt6` | Run `pip install PyQt6` |
| `Permission denied` on capture | Run as Administrator |
| `Npcap not found` | Install Npcap from npcap.com |
| Model not loading | Run `python models/train_model.py` |
