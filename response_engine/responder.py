"""
IPS Response Engine for NIDS/IPS Platform
Simulates intrusion prevention actions (block IP, drop packet, rate limit).
"""

import time
import json
import os
from collections import defaultdict
from PyQt6.QtCore import QObject, pyqtSignal


class ResponseAction:
    """Represents a single IPS response action."""

    _counter = 0

    def __init__(self, action_type, target_ip, reason, severity, auto=False):
        ResponseAction._counter += 1
        self.action_id = f"ACT-{ResponseAction._counter:06d}"
        self.timestamp = time.time()
        self.action_type = action_type  # "BLOCK_IP", "DROP_PACKET", "RATE_LIMIT", "LOG_ONLY"
        self.target_ip = target_ip
        self.reason = reason
        self.severity = severity
        self.auto = auto
        self.active = True

    def to_dict(self):
        return {
            "action_id": self.action_id,
            "timestamp": self.timestamp,
            "timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp)),
            "action_type": self.action_type,
            "target_ip": self.target_ip,
            "reason": self.reason,
            "severity": self.severity,
            "auto": self.auto,
            "active": self.active,
        }


class IPSResponder(QObject):
    """Manages IPS response actions."""

    action_taken = pyqtSignal(dict)
    ip_blocked = pyqtSignal(str)
    ip_unblocked = pyqtSignal(str)

    def __init__(self, auto_block_enabled=False, auto_block_threshold=0.95,
                 max_blocked_ips=500, blocked_ips_file=None, parent=None):
        super().__init__(parent)
        self.auto_block_enabled = auto_block_enabled
        self.auto_block_threshold = auto_block_threshold
        self.max_blocked_ips = max_blocked_ips
        self.blocked_ips = set()
        self.rate_limited_ips = {}
        self.actions = []
        self._blocked_ips_file = blocked_ips_file
        self._ip_threat_scores = defaultdict(list)

        if blocked_ips_file and os.path.exists(blocked_ips_file):
            self._load_blocked_ips()

    def process_detection(self, detection_result, pkt_info):
        """Process a detection result and decide on response."""
        label = detection_result.get("label", "BENIGN")
        confidence = detection_result.get("confidence", 0.0)
        is_threat = detection_result.get("is_threat", False)
        source_ip = pkt_info.get("src_ip", "")

        if not is_threat or not source_ip:
            return None

        # Track threat scores
        self._ip_threat_scores[source_ip].append(confidence)

        # Check if auto-block should trigger
        if (self.auto_block_enabled and
                confidence >= self.auto_block_threshold and
                source_ip not in self.blocked_ips):
            return self.block_ip(source_ip, f"Auto-blocked: {label} ({confidence:.1%})",
                                 severity="HIGH", auto=True)

        # Check for repeated threats from same IP
        recent_scores = self._ip_threat_scores[source_ip][-10:]
        if len(recent_scores) >= 5 and sum(s > 0.7 for s in recent_scores) >= 3:
            if source_ip not in self.blocked_ips and self.auto_block_enabled:
                return self.block_ip(source_ip,
                                     f"Auto-blocked: Repeated threats ({label})",
                                     severity="HIGH", auto=True)

        return None

    def block_ip(self, ip, reason, severity="HIGH", auto=False):
        """Simulate blocking an IP address."""
        if ip in self.blocked_ips:
            return None

        if len(self.blocked_ips) >= self.max_blocked_ips:
            return None

        self.blocked_ips.add(ip)
        action = ResponseAction("BLOCK_IP", ip, reason, severity, auto)
        self.actions.append(action)

        action_dict = action.to_dict()
        self.action_taken.emit(action_dict)
        self.ip_blocked.emit(ip)

        self._save_blocked_ips()
        return action_dict

    def unblock_ip(self, ip):
        """Remove an IP from the blocklist."""
        if ip in self.blocked_ips:
            self.blocked_ips.discard(ip)
            action = ResponseAction("UNBLOCK_IP", ip, "Manual unblock", "LOW", False)
            self.actions.append(action)
            self.action_taken.emit(action.to_dict())
            self.ip_unblocked.emit(ip)
            self._save_blocked_ips()
            return True
        return False

    def rate_limit_ip(self, ip, reason, duration=300):
        """Simulate rate limiting an IP."""
        self.rate_limited_ips[ip] = time.time() + duration
        action = ResponseAction("RATE_LIMIT", ip, reason, "MEDIUM")
        self.actions.append(action)
        self.action_taken.emit(action.to_dict())
        return action.to_dict()

    def drop_packet(self, pkt_info, reason):
        """Simulate dropping a packet."""
        ip = pkt_info.get("src_ip", "Unknown")
        action = ResponseAction("DROP_PACKET", ip, reason, "MEDIUM")
        self.actions.append(action)
        self.action_taken.emit(action.to_dict())
        return action.to_dict()

    def is_blocked(self, ip):
        """Check if an IP is blocked."""
        return ip in self.blocked_ips

    def is_rate_limited(self, ip):
        """Check if an IP is rate limited."""
        if ip in self.rate_limited_ips:
            if time.time() < self.rate_limited_ips[ip]:
                return True
            del self.rate_limited_ips[ip]
        return False

    def get_blocked_ips(self):
        """Get list of blocked IPs."""
        return list(self.blocked_ips)

    def get_actions(self, limit=100):
        """Get recent actions."""
        return [a.to_dict() for a in sorted(
            self.actions, key=lambda a: a.timestamp, reverse=True
        )[:limit]]

    def get_stats(self):
        """Get response statistics."""
        return {
            "blocked_ips": len(self.blocked_ips),
            "rate_limited_ips": len(self.rate_limited_ips),
            "total_actions": len(self.actions),
            "auto_blocks": sum(1 for a in self.actions if a.auto and a.action_type == "BLOCK_IP"),
            "manual_blocks": sum(1 for a in self.actions if not a.auto and a.action_type == "BLOCK_IP"),
        }

    def _save_blocked_ips(self):
        """Save blocked IPs to file."""
        if self._blocked_ips_file:
            os.makedirs(os.path.dirname(self._blocked_ips_file), exist_ok=True)
            with open(self._blocked_ips_file, "w") as f:
                json.dump(list(self.blocked_ips), f, indent=2)

    def _load_blocked_ips(self):
        """Load blocked IPs from file."""
        try:
            with open(self._blocked_ips_file, "r") as f:
                self.blocked_ips = set(json.load(f))
        except (json.JSONDecodeError, FileNotFoundError):
            self.blocked_ips = set()
