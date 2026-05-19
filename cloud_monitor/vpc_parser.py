"""
AWS VPC Flow Log Parser for NIDS/IPS Platform
Parses real-format AWS VPC Flow Logs for analysis.
"""

import json
import os
from datetime import datetime


class VPCFlowLogParser:
    """Parses AWS VPC Flow Log entries."""

    PROTOCOL_MAP = {
        1: "ICMP",
        6: "TCP",
        17: "UDP",
        47: "GRE",
        50: "ESP",
        58: "ICMPv6",
    }

    def __init__(self):
        self.entries = []
        self.stats = {
            "total_entries": 0,
            "accepted": 0,
            "rejected": 0,
            "total_bytes": 0,
            "total_packets": 0,
            "unique_sources": set(),
            "unique_destinations": set(),
        }

    def parse_file(self, filepath):
        """Parse a VPC Flow Log JSON file."""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Log file not found: {filepath}")

        with open(filepath, "r") as f:
            raw_entries = json.load(f)

        self.entries = []
        for raw in raw_entries:
            entry = self._parse_entry(raw)
            if entry:
                self.entries.append(entry)

        self._compute_stats()
        return self.entries

    def _parse_entry(self, raw):
        """Parse a single VPC Flow Log entry."""
        try:
            protocol_num = raw.get("protocol", 0)
            protocol_name = self.PROTOCOL_MAP.get(protocol_num, f"PROTO-{protocol_num}")

            entry = {
                "version": raw.get("version", 2),
                "account_id": raw.get("account_id", ""),
                "interface_id": raw.get("interface_id", ""),
                "src_ip": raw.get("srcaddr", ""),
                "dst_ip": raw.get("dstaddr", ""),
                "src_port": raw.get("srcport", 0),
                "dst_port": raw.get("dstport", 0),
                "protocol": protocol_name,
                "protocol_num": protocol_num,
                "packets": raw.get("packets", 0),
                "bytes": raw.get("bytes", 0),
                "start_time": raw.get("start", 0),
                "end_time": raw.get("end", 0),
                "action": raw.get("action", "ACCEPT"),
                "log_status": raw.get("log_status", "OK"),
                "start_str": datetime.fromtimestamp(
                    raw.get("start", 0)
                ).strftime("%Y-%m-%d %H:%M:%S") if raw.get("start", 0) > 0 else "",
                "end_str": datetime.fromtimestamp(
                    raw.get("end", 0)
                ).strftime("%Y-%m-%d %H:%M:%S") if raw.get("end", 0) > 0 else "",
                "duration": raw.get("end", 0) - raw.get("start", 0),
                "bytes_per_packet": (
                    raw.get("bytes", 0) / max(raw.get("packets", 1), 1)
                ),
            }
            return entry

        except Exception as e:
            print(f"[!] Error parsing VPC flow log entry: {e}")
            return None

    def _compute_stats(self):
        """Compute aggregate statistics."""
        self.stats = {
            "total_entries": len(self.entries),
            "accepted": sum(1 for e in self.entries if e["action"] == "ACCEPT"),
            "rejected": sum(1 for e in self.entries if e["action"] == "REJECT"),
            "total_bytes": sum(e["bytes"] for e in self.entries),
            "total_packets": sum(e["packets"] for e in self.entries),
            "unique_sources": len(set(e["src_ip"] for e in self.entries)),
            "unique_destinations": len(set(e["dst_ip"] for e in self.entries)),
        }

    def get_entries_by_ip(self, ip):
        """Get all entries involving a specific IP."""
        return [e for e in self.entries if e["src_ip"] == ip or e["dst_ip"] == ip]

    def get_entries_by_action(self, action):
        """Get entries filtered by action (ACCEPT/REJECT)."""
        return [e for e in self.entries if e["action"] == action]

    def get_ip_summary(self):
        """Get traffic summary per source IP."""
        ip_data = {}
        for entry in self.entries:
            src = entry["src_ip"]
            if src not in ip_data:
                ip_data[src] = {
                    "ip": src,
                    "total_bytes": 0,
                    "total_packets": 0,
                    "connections": 0,
                    "rejected": 0,
                    "unique_destinations": set(),
                    "ports_accessed": set(),
                }
            ip_data[src]["total_bytes"] += entry["bytes"]
            ip_data[src]["total_packets"] += entry["packets"]
            ip_data[src]["connections"] += 1
            if entry["action"] == "REJECT":
                ip_data[src]["rejected"] += 1
            ip_data[src]["unique_destinations"].add(entry["dst_ip"])
            ip_data[src]["ports_accessed"].add(entry["dst_port"])

        # Convert sets to counts for JSON serialization
        for ip in ip_data:
            ip_data[ip]["unique_destinations"] = len(ip_data[ip]["unique_destinations"])
            ip_data[ip]["ports_accessed"] = len(ip_data[ip]["ports_accessed"])

        return sorted(ip_data.values(), key=lambda x: x["total_bytes"], reverse=True)
