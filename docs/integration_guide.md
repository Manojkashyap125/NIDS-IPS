# Integration Guide

## Using Modules Independently

Each module in this project is designed to be reusable. You can import them into your own Python projects.

### Detection Engine

```python
from detection_engine.detector import DetectionEngine

engine = DetectionEngine(model_dir="path/to/models")
engine.load_model()

features = {
    "Flow Duration": 1000,
    "Total Fwd Packets": 10,
    "SYN Flag Count": 5,
    # ... all 26 features
}

result = engine.predict(features)
print(result)
# {'label': 'PortScan', 'confidence': 0.92, 'is_threat': True, ...}
```

### Explainable AI

```python
from detection_engine.explainer import DetectionExplainer

explainer = DetectionExplainer(engine)
explanation = explainer.explain(features, result)
print(explanation["summary"])
print(explanation["key_indicators"])
print(explanation["recommendations"])
```

### Alert Manager

```python
from response_engine.alerter import AlertManager

alerts = AlertManager(max_alerts=10000)
alert = alerts.create_alert(
    alert_type="ML",
    severity="HIGH",
    source_ip="198.51.100.42",
    dest_ip="192.168.1.10",
    protocol="TCP",
    description="DoS attack detected",
    confidence=0.95,
    attack_label="DoS"
)
```

### Cloud Log Analysis

```python
from cloud_monitor.vpc_parser import VPCFlowLogParser
from cloud_monitor.anomaly_detector import CloudAnomalyDetector

parser = VPCFlowLogParser()
entries = parser.parse_file("vpc_logs.json")

detector = CloudAnomalyDetector(z_threshold=2.5)
anomalies = detector.analyze_vpc_logs(entries)

for anomaly in anomalies:
    print(f"[{anomaly['severity']}] {anomaly['description']}")
```

### Rule Engine

```python
from detection_engine.rules import RuleEngine, Rule

engine = RuleEngine()

# Add custom rule
custom_rule = Rule(
    rule_id="CUSTOM-001",
    name="Custom SSH Alert",
    description="Alert on SSH connections",
    conditions=[
        {"field": "dst_port", "operator": "==", "value": "22"},
        {"field": "protocol", "operator": "==", "value": "TCP"},
    ],
    severity="MEDIUM",
    attack_type="Reconnaissance",
)
engine.add_rule(custom_rule)

# Evaluate against packet
matches = engine.evaluate({"dst_port": "22", "protocol": "TCP", "src_ip": "10.0.0.1"})
```

## REST API Integration

Start the API server and integrate with any tool:

```bash
# Enable API in config.json, then:
python main.py
```

Or start standalone:

```python
from api.server import APIServer
from detection_engine.detector import DetectionEngine

engine = DetectionEngine()
engine.load_model()

api = APIServer(detection_engine=engine, host="0.0.0.0", port=5000)
api.start()
```

See [API Reference](api_reference.md) for endpoint details.
