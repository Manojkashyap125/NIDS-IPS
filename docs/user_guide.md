# User Guide

## Starting the Application

```bash
python main.py
```

## Dashboard

The main dashboard shows:
- **Stat Cards** — Total packets, threats detected, active alerts, blocked IPs
- **Threat Gauge** — Overall threat level (0–100) with color coding
- **Traffic Chart** — Real-time packets/sec and threats/sec over time
- **Live Threat Feed** — Scrolling list of detected threats with severity badges
- **System Log** — Activity log with color-coded entries

## Network Activity

- View all captured packets in real-time
- **Search** by IP, protocol, or classification
- **Filter** by protocol (TCP/UDP/ICMP) or attack class
- **Right-click** any row to block the source IP
- **Pause/Resume** the live feed
- **Export** visible data to CSV

## Alerts

- View all security alerts with severity indicators
- **Filter** by severity level (HIGH/MEDIUM/LOW)
- **Acknowledge** alerts to mark them as reviewed
- **Export** alerts as JSON or CSV
- Click any alert to see detailed information

## Cloud Monitoring

1. Click **Load Sample Data** or **Load VPC Log File** to import logs
2. Click **Run Anomaly Detection** to analyze
3. View detected anomalies with severity and recommendations
4. Browse individual flow log entries

## Explainable AI

- Select any detection event from the left panel
- View the **confidence gauge** for that prediction
- See **feature contributions** in the bar chart
- Read **key indicators** that triggered the detection
- Follow **recommendations** for incident response

## Settings

- **Detection** — Toggle ML/rule detection, adjust thresholds
- **Capture** — Switch between Demo/Live mode, set BPF filters
- **Response** — Enable/disable auto-blocking
- **Cloud** — Configure anomaly detection sensitivity
- **API** — Enable REST API, configure host/port
- **UI** — Adjust refresh rate and table limits

## Keyboard Shortcuts

| Shortcut | Action |
|----------|--------|
| Ctrl+Q | Exit application |

## Demo Mode vs Live Mode

- **Demo Mode** (default): Generates simulated traffic mixing normal and attack patterns
- **Live Mode**: Captures real traffic via Scapy (requires admin and Npcap)

Switch modes in Settings → Packet Capture.
