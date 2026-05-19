"""
Alert Management Module for NIDS/IPS Platform
Creates, stores, deduplicates, and manages security alerts.
"""

import time
import json
import csv
import os
import hashlib
from collections import defaultdict
from PyQt6.QtCore import QObject, pyqtSignal


class Alert:
    """Represents a single security alert."""

    _counter = 0

    def __init__(self, alert_type, severity, source_ip, dest_ip, protocol,
                 description, confidence=0.0, attack_label="Unknown",
                 rule_id=None, details=None):
        Alert._counter += 1
        self.alert_id = f"ALT-{Alert._counter:06d}"
        self.timestamp = time.time()
        self.alert_type = alert_type  # "ML" or "RULE"
        self.severity = severity  # "HIGH", "MEDIUM", "LOW"
        self.source_ip = source_ip
        self.dest_ip = dest_ip
        self.protocol = protocol
        self.description = description
        self.confidence = confidence
        self.attack_label = attack_label
        self.rule_id = rule_id
        self.details = details or {}
        self.acknowledged = False
        self.response_action = None

    def to_dict(self):
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp)),
            "alert_type": self.alert_type,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "protocol": self.protocol,
            "description": self.description,
            "confidence": self.confidence,
            "attack_label": self.attack_label,
            "rule_id": self.rule_id,
            "acknowledged": self.acknowledged,
            "response_action": self.response_action,
            "details": self.details,
        }


class AlertManager(QObject):
    """Manages security alerts with deduplication and rate limiting."""

    alert_created = pyqtSignal(dict)
    alert_count_updated = pyqtSignal(int)

    def __init__(self, max_alerts=10000, rate_limit=100, parent=None):
        super().__init__(parent)
        self.alerts = []
        self.max_alerts = max_alerts
        self.rate_limit = rate_limit  # max alerts per minute
        self._recent_hashes = {}
        self._alerts_this_minute = 0
        self._minute_start = time.time()
        self._severity_counts = defaultdict(int)

    def create_alert(self, alert_type, severity, source_ip, dest_ip, protocol,
                     description, confidence=0.0, attack_label="Unknown",
                     rule_id=None, details=None):
        """Create a new alert with deduplication and rate limiting."""
        # Rate limiting
        now = time.time()
        if now - self._minute_start > 60:
            self._alerts_this_minute = 0
            self._minute_start = now

        if self._alerts_this_minute >= self.rate_limit:
            return None

        # Deduplication (same src/dst/type within 10 seconds)
        dedup_key = hashlib.md5(
            f"{source_ip}{dest_ip}{attack_label}{severity}".encode()
        ).hexdigest()

        if dedup_key in self._recent_hashes:
            if now - self._recent_hashes[dedup_key] < 10:
                return None

        self._recent_hashes[dedup_key] = now

        # Clean old dedup entries
        if len(self._recent_hashes) > 1000:
            cutoff = now - 60
            self._recent_hashes = {
                k: v for k, v in self._recent_hashes.items() if v > cutoff
            }

        # Create alert
        alert = Alert(
            alert_type=alert_type,
            severity=severity,
            source_ip=source_ip,
            dest_ip=dest_ip,
            protocol=protocol,
            description=description,
            confidence=confidence,
            attack_label=attack_label,
            rule_id=rule_id,
            details=details,
        )

        self.alerts.append(alert)
        self._alerts_this_minute += 1
        self._severity_counts[severity] += 1

        # Trim old alerts if over limit
        if len(self.alerts) > self.max_alerts:
            self.alerts = self.alerts[-self.max_alerts:]

        alert_dict = alert.to_dict()
        self.alert_created.emit(alert_dict)
        self.alert_count_updated.emit(len(self.alerts))

        return alert_dict

    def get_alerts(self, severity=None, limit=100, offset=0, acknowledged=None):
        """Get alerts with optional filtering."""
        filtered = self.alerts

        if severity:
            filtered = [a for a in filtered if a.severity == severity]

        if acknowledged is not None:
            filtered = [a for a in filtered if a.acknowledged == acknowledged]

        # Most recent first
        filtered = sorted(filtered, key=lambda a: a.timestamp, reverse=True)

        return [a.to_dict() for a in filtered[offset:offset + limit]]

    def acknowledge_alert(self, alert_id):
        """Mark an alert as acknowledged."""
        for alert in self.alerts:
            if alert.alert_id == alert_id:
                alert.acknowledged = True
                return True
        return False

    def get_stats(self):
        """Get alert statistics."""
        now = time.time()
        last_hour = [a for a in self.alerts if now - a.timestamp < 3600]
        last_24h = [a for a in self.alerts if now - a.timestamp < 86400]

        return {
            "total_alerts": len(self.alerts),
            "unacknowledged": sum(1 for a in self.alerts if not a.acknowledged),
            "last_hour": len(last_hour),
            "last_24h": len(last_24h),
            "by_severity": dict(self._severity_counts),
            "by_type": self._count_by_field("attack_label"),
            "top_sources": self._get_top_sources(10),
        }

    def _count_by_field(self, field):
        """Count alerts by a specific field."""
        counts = defaultdict(int)
        for alert in self.alerts:
            counts[getattr(alert, field, "Unknown")] += 1
        return dict(counts)

    def _get_top_sources(self, n=10):
        """Get top source IPs by alert count."""
        counts = defaultdict(int)
        for alert in self.alerts:
            counts[alert.source_ip] += 1
        return sorted(counts.items(), key=lambda x: x[1], reverse=True)[:n]

    def export_alerts_json(self, filepath):
        """Export all alerts to JSON."""
        with open(filepath, "w") as f:
            json.dump([a.to_dict() for a in self.alerts], f, indent=2)

    def export_alerts_csv(self, filepath):
        """Export all alerts to CSV."""
        if not self.alerts:
            return

        fields = list(self.alerts[0].to_dict().keys())
        fields.remove("details")

        with open(filepath, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for alert in self.alerts:
                writer.writerow(alert.to_dict())

    def clear_alerts(self):
        """Clear all alerts."""
        self.alerts.clear()
        self._severity_counts.clear()
        self.alert_count_updated.emit(0)
