# REST API Reference

Base URL: `http://127.0.0.1:5000/api`

## Endpoints

### GET /api/status

System health check.

**Response:**
```json
{
  "status": "online",
  "model_loaded": true,
  "classes": ["BENIGN", "Bot", "DDoS", "DoS", "Infiltration", "PortScan"],
  "blocked_ips": 3,
  "total_alerts": 42
}
```

---

### POST /api/detect

Submit packet features for ML classification.

**Request:**
```json
{
  "features": {
    "Flow Duration": 1000,
    "Total Fwd Packets": 50,
    "SYN Flag Count": 10,
    "Flow Packets/s": 5000
  }
}
```

**Response:**
```json
{
  "label": "PortScan",
  "confidence": 0.92,
  "is_threat": true,
  "probabilities": {
    "BENIGN": 0.03,
    "PortScan": 0.92,
    "DoS": 0.05
  }
}
```

---

### GET /api/alerts

Retrieve security alerts.

**Query Parameters:**
- `severity` (optional): Filter by "HIGH", "MEDIUM", or "LOW"
- `limit` (optional): Max alerts to return (default: 100)
- `offset` (optional): Pagination offset

**Response:**
```json
{
  "alerts": [...],
  "stats": {
    "total_alerts": 42,
    "unacknowledged": 15,
    "by_severity": {"HIGH": 10, "MEDIUM": 20, "LOW": 12}
  },
  "total": 42
}
```

---

### POST /api/alerts/{alert_id}/acknowledge

Mark an alert as acknowledged.

**Response:**
```json
{
  "status": "acknowledged",
  "alert_id": "ALT-000042"
}
```

---

### GET /api/logs

Retrieve system logs.

**Query Parameters:**
- `category`: "system", "alerts", "traffic", or "response"
- `lines` (optional): Number of lines (default: 100)

---

### GET /api/blocked

Get blocked IP list.

**Response:**
```json
{
  "blocked_ips": ["198.51.100.42", "203.0.113.99"],
  "stats": {
    "blocked_ips": 2,
    "auto_blocks": 1,
    "manual_blocks": 1
  }
}
```

---

### POST /api/blocked

Block an IP address.

**Request:**
```json
{
  "ip": "198.51.100.42",
  "reason": "Repeated DoS attempts"
}
```

---

### DELETE /api/blocked/{ip}

Unblock an IP address.

---

### GET /api/model/importance

Get feature importance values from the trained model.

**Response:**
```json
{
  "feature_importance": {
    "Flow Packets/s": 0.15,
    "SYN Flag Count": 0.12,
    "Total Fwd Packets": 0.10
  }
}
```
