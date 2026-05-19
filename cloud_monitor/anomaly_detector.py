"""
Cloud Log Anomaly Detector for NIDS/IPS Platform
Statistical anomaly detection on cloud infrastructure logs.
"""

import numpy as np
from collections import defaultdict
from datetime import datetime


class CloudAnomalyDetector:
    """Detects anomalies in cloud log data using statistical methods."""

    def __init__(self, z_threshold=2.5, spike_multiplier=3.0):
        self.z_threshold = z_threshold
        self.spike_multiplier = spike_multiplier
        self.anomalies = []

    def analyze_vpc_logs(self, entries):
        """Run full anomaly analysis on VPC flow log entries."""
        self.anomalies = []

        if not entries:
            return self.anomalies

        # Run all detection methods
        self._detect_unusual_ip_activity(entries)
        self._detect_traffic_spikes(entries)
        self._detect_port_scanning(entries)
        self._detect_high_rejection_rate(entries)
        self._detect_unusual_data_transfer(entries)

        # Sort by severity
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        self.anomalies.sort(key=lambda x: severity_order.get(x["severity"], 99))

        return self.anomalies

    def _detect_unusual_ip_activity(self, entries):
        """Detect IPs with unusually high activity."""
        ip_counts = defaultdict(int)
        for entry in entries:
            ip_counts[entry["src_ip"]] += 1

        if len(ip_counts) < 3:
            return

        counts = np.array(list(ip_counts.values()))
        mean = np.mean(counts)
        std = np.std(counts)

        if std == 0:
            return

        for ip, count in ip_counts.items():
            z_score = (count - mean) / std
            if z_score > self.z_threshold:
                self.anomalies.append({
                    "type": "Unusual IP Activity",
                    "severity": "HIGH" if z_score > 4 else "MEDIUM",
                    "source_ip": ip,
                    "description": (
                        f"IP {ip} has {count} connections "
                        f"(Z-score: {z_score:.2f}, mean: {mean:.1f})"
                    ),
                    "z_score": round(z_score, 2),
                    "value": count,
                    "threshold": round(mean + self.z_threshold * std, 1),
                    "recommendation": "Investigate source IP for potential scanning or attack",
                })

    def _detect_traffic_spikes(self, entries):
        """Detect sudden spikes in traffic volume."""
        # Group by time window (5-minute buckets)
        time_buckets = defaultdict(int)
        for entry in entries:
            bucket = entry.get("start_time", 0) // 300  # 5 min buckets
            time_buckets[bucket] += entry.get("bytes", 0)

        if len(time_buckets) < 3:
            return

        volumes = np.array(list(time_buckets.values()))
        median = np.median(volumes)

        for bucket, volume in time_buckets.items():
            if median > 0 and volume > median * self.spike_multiplier:
                timestamp = datetime.fromtimestamp(bucket * 300).strftime("%Y-%m-%d %H:%M")
                self.anomalies.append({
                    "type": "Traffic Spike",
                    "severity": "HIGH" if volume > median * 5 else "MEDIUM",
                    "source_ip": "Multiple",
                    "description": (
                        f"Traffic spike at {timestamp}: {volume:,} bytes "
                        f"({volume/median:.1f}x median of {median:,.0f} bytes)"
                    ),
                    "z_score": round(volume / max(median, 1), 2),
                    "value": volume,
                    "threshold": round(median * self.spike_multiplier),
                    "recommendation": "Check for DDoS or large data transfer",
                })

    def _detect_port_scanning(self, entries):
        """Detect potential port scanning activity."""
        ip_ports = defaultdict(set)
        for entry in entries:
            ip_ports[entry["src_ip"]].add(entry.get("dst_port", 0))

        for ip, ports in ip_ports.items():
            if len(ports) > 10:
                self.anomalies.append({
                    "type": "Port Scanning",
                    "severity": "HIGH",
                    "source_ip": ip,
                    "description": (
                        f"IP {ip} accessed {len(ports)} unique ports "
                        f"(potential port scan)"
                    ),
                    "z_score": 0,
                    "value": len(ports),
                    "threshold": 10,
                    "recommendation": "Block source IP and review firewall rules",
                })

    def _detect_high_rejection_rate(self, entries):
        """Detect IPs with high rejection rates."""
        ip_stats = defaultdict(lambda: {"accept": 0, "reject": 0})
        for entry in entries:
            src = entry["src_ip"]
            if entry.get("action") == "ACCEPT":
                ip_stats[src]["accept"] += 1
            else:
                ip_stats[src]["reject"] += 1

        for ip, stats in ip_stats.items():
            total = stats["accept"] + stats["reject"]
            if total >= 5 and stats["reject"] / total > 0.5:
                self.anomalies.append({
                    "type": "High Rejection Rate",
                    "severity": "MEDIUM",
                    "source_ip": ip,
                    "description": (
                        f"IP {ip}: {stats['reject']}/{total} connections rejected "
                        f"({stats['reject']/total:.0%} rejection rate)"
                    ),
                    "z_score": 0,
                    "value": stats["reject"] / total,
                    "threshold": 0.5,
                    "recommendation": "Review security group rules and source IP reputation",
                })

    def _detect_unusual_data_transfer(self, entries):
        """Detect unusually large data transfers."""
        ip_bytes = defaultdict(int)
        for entry in entries:
            ip_bytes[entry["src_ip"]] += entry.get("bytes", 0)

        if len(ip_bytes) < 3:
            return

        volumes = np.array(list(ip_bytes.values()))
        mean = np.mean(volumes)
        std = np.std(volumes)

        if std == 0:
            return

        for ip, total_bytes in ip_bytes.items():
            z_score = (total_bytes - mean) / std
            if z_score > self.z_threshold:
                self.anomalies.append({
                    "type": "Unusual Data Transfer",
                    "severity": "HIGH" if total_bytes > 1000000 else "MEDIUM",
                    "source_ip": ip,
                    "description": (
                        f"IP {ip} transferred {total_bytes:,} bytes "
                        f"(Z-score: {z_score:.2f})"
                    ),
                    "z_score": round(z_score, 2),
                    "value": total_bytes,
                    "threshold": round(mean + self.z_threshold * std),
                    "recommendation": "Investigate for potential data exfiltration",
                })

    def get_summary(self):
        """Get anomaly detection summary."""
        severity_counts = defaultdict(int)
        type_counts = defaultdict(int)

        for a in self.anomalies:
            severity_counts[a["severity"]] += 1
            type_counts[a["type"]] += 1

        return {
            "total_anomalies": len(self.anomalies),
            "by_severity": dict(severity_counts),
            "by_type": dict(type_counts),
            "anomalies": self.anomalies,
        }
