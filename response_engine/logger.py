"""
Structured Logging System for NIDS/IPS Platform
JSON-based logging with rotation and categorized log files.
"""

import os
import time
import json
import logging
from logging.handlers import RotatingFileHandler
from datetime import datetime


class NIDSLogger:
    """Centralized logging system with structured JSON output."""

    def __init__(self, log_dir="logs", max_size_mb=50, max_files=10):
        self.log_dir = log_dir
        self.max_size_bytes = max_size_mb * 1024 * 1024
        self.max_files = max_files
        os.makedirs(log_dir, exist_ok=True)

        # Separate loggers for different categories
        self.alert_logger = self._create_logger("alerts", "alerts.log")
        self.traffic_logger = self._create_logger("traffic", "traffic.log")
        self.system_logger = self._create_logger("system", "system.log")
        self.response_logger = self._create_logger("response", "response.log")

    def _create_logger(self, name, filename):
        """Create a logger with rotating file handler."""
        logger = logging.getLogger(f"nids.{name}")
        logger.setLevel(logging.DEBUG)

        # Remove existing handlers
        logger.handlers.clear()

        filepath = os.path.join(self.log_dir, filename)
        handler = RotatingFileHandler(
            filepath,
            maxBytes=self.max_size_bytes,
            backupCount=self.max_files,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)

        return logger

    def _format_entry(self, level, category, message, **kwargs):
        """Create a structured log entry."""
        entry = {
            "timestamp": datetime.now().isoformat(),
            "epoch": time.time(),
            "level": level,
            "category": category,
            "message": message,
        }
        entry.update(kwargs)
        return json.dumps(entry)

    def log_alert(self, alert_dict):
        """Log a security alert."""
        entry = self._format_entry(
            "WARNING", "alert",
            f"Alert: {alert_dict.get('attack_label', 'Unknown')} "
            f"from {alert_dict.get('source_ip', '?')}",
            alert_id=alert_dict.get("alert_id"),
            severity=alert_dict.get("severity"),
            source_ip=alert_dict.get("source_ip"),
            dest_ip=alert_dict.get("dest_ip"),
            protocol=alert_dict.get("protocol"),
            confidence=alert_dict.get("confidence"),
            attack_label=alert_dict.get("attack_label"),
            description=alert_dict.get("description"),
        )
        self.alert_logger.warning(entry)

    def log_traffic(self, pkt_info, classification=None):
        """Log a traffic event."""
        entry = self._format_entry(
            "INFO", "traffic",
            f"{pkt_info.get('protocol', '?')} {pkt_info.get('src_ip', '?')}:"
            f"{pkt_info.get('src_port', '?')} -> {pkt_info.get('dst_ip', '?')}:"
            f"{pkt_info.get('dst_port', '?')}",
            src_ip=pkt_info.get("src_ip"),
            dst_ip=pkt_info.get("dst_ip"),
            src_port=pkt_info.get("src_port"),
            dst_port=pkt_info.get("dst_port"),
            protocol=pkt_info.get("protocol"),
            size=pkt_info.get("size"),
            classification=classification,
        )
        self.traffic_logger.info(entry)

    def log_response(self, action_dict):
        """Log an IPS response action."""
        entry = self._format_entry(
            "WARNING", "response",
            f"IPS Action: {action_dict.get('action_type', '?')} on "
            f"{action_dict.get('target_ip', '?')}",
            action_id=action_dict.get("action_id"),
            action_type=action_dict.get("action_type"),
            target_ip=action_dict.get("target_ip"),
            reason=action_dict.get("reason"),
            severity=action_dict.get("severity"),
            auto=action_dict.get("auto"),
        )
        self.response_logger.warning(entry)

    def log_system(self, message, level="INFO", **kwargs):
        """Log a system event."""
        entry = self._format_entry(level, "system", message, **kwargs)

        if level == "ERROR":
            self.system_logger.error(entry)
        elif level == "WARNING":
            self.system_logger.warning(entry)
        else:
            self.system_logger.info(entry)

    def get_recent_logs(self, category="system", lines=100):
        """Read recent log entries."""
        log_files = {
            "alerts": "alerts.log",
            "traffic": "traffic.log",
            "system": "system.log",
            "response": "response.log",
        }

        filepath = os.path.join(self.log_dir, log_files.get(category, "system.log"))

        if not os.path.exists(filepath):
            return []

        try:
            with open(filepath, "r", encoding="utf-8") as f:
                all_lines = f.readlines()

            entries = []
            for line in all_lines[-lines:]:
                line = line.strip()
                if line:
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        entries.append({"message": line, "level": "INFO"})

            return entries
        except Exception:
            return []
