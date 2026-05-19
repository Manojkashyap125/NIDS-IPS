"""
Signature-Based Rule Engine for NIDS/IPS Platform
Complements ML detection with configurable pattern matching rules.
"""

import re
import json
import os


class Rule:
    """Represents a single detection rule."""

    def __init__(self, rule_id, name, description, conditions, severity="MEDIUM",
                 attack_type="Unknown", enabled=True):
        self.rule_id = rule_id
        self.name = name
        self.description = description
        self.conditions = conditions  # list of condition dicts
        self.severity = severity
        self.attack_type = attack_type
        self.enabled = enabled
        self.hit_count = 0

    def match(self, pkt_info):
        """Check if a packet matches all conditions."""
        if not self.enabled:
            return False

        for condition in self.conditions:
            if not self._check_condition(condition, pkt_info):
                return False

        self.hit_count += 1
        return True

    def _check_condition(self, condition, pkt_info):
        """Check a single condition against packet info."""
        field = condition.get("field")
        operator = condition.get("operator", "==")
        value = condition.get("value")

        if field not in pkt_info:
            return False

        actual = pkt_info[field]

        try:
            if operator == "==":
                return str(actual) == str(value)
            elif operator == "!=":
                return str(actual) != str(value)
            elif operator == ">":
                return float(actual) > float(value)
            elif operator == "<":
                return float(actual) < float(value)
            elif operator == ">=":
                return float(actual) >= float(value)
            elif operator == "<=":
                return float(actual) <= float(value)
            elif operator == "in":
                return str(actual) in value
            elif operator == "not_in":
                return str(actual) not in value
            elif operator == "contains":
                return str(value) in str(actual)
            elif operator == "regex":
                return bool(re.search(str(value), str(actual)))
        except (ValueError, TypeError):
            return False

        return False

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "conditions": self.conditions,
            "severity": self.severity,
            "attack_type": self.attack_type,
            "enabled": self.enabled,
            "hit_count": self.hit_count,
        }


class RuleEngine:
    """Manages and evaluates detection rules."""

    def __init__(self):
        self.rules = []
        self._load_default_rules()

    def _load_default_rules(self):
        """Load built-in detection rules."""
        defaults = [
            Rule(
                rule_id="R001",
                name="SYN Flood Detection",
                description="Detects potential SYN flood (SYN flag without established connection)",
                conditions=[
                    {"field": "protocol", "operator": "==", "value": "TCP"},
                    {"field": "flags", "operator": "contains", "value": "S"},
                    {"field": "size", "operator": "<", "value": 100},
                ],
                severity="HIGH",
                attack_type="DoS",
            ),
            Rule(
                rule_id="R002",
                name="Port Scan Detection",
                description="Detects potential port scanning to well-known ports",
                conditions=[
                    {"field": "protocol", "operator": "==", "value": "TCP"},
                    {"field": "flags", "operator": "==", "value": "S"},
                    {"field": "dst_port", "operator": "<", "value": 1024},
                ],
                severity="MEDIUM",
                attack_type="PortScan",
            ),
            Rule(
                rule_id="R003",
                name="Suspicious C2 Port",
                description="Detects traffic to known C2/backdoor ports",
                conditions=[
                    {"field": "dst_port", "operator": "in",
                     "value": ["4444", "5555", "6666", "31337", "8888"]},
                ],
                severity="HIGH",
                attack_type="Bot",
            ),
            Rule(
                rule_id="R004",
                name="Large Packet to SSH",
                description="Detects unusually large packets to SSH (possible data exfil)",
                conditions=[
                    {"field": "dst_port", "operator": "==", "value": "22"},
                    {"field": "size", "operator": ">", "value": 1000},
                ],
                severity="MEDIUM",
                attack_type="Infiltration",
            ),
            Rule(
                rule_id="R005",
                name="ICMP Flood",
                description="Detects high-rate ICMP traffic (ping flood)",
                conditions=[
                    {"field": "protocol", "operator": "==", "value": "ICMP"},
                    {"field": "size", "operator": ">", "value": 500},
                ],
                severity="MEDIUM",
                attack_type="DoS",
            ),
            Rule(
                rule_id="R006",
                name="RDP Brute Force",
                description="Detects connections to RDP port (potential brute force)",
                conditions=[
                    {"field": "dst_port", "operator": "==", "value": "3389"},
                    {"field": "protocol", "operator": "==", "value": "TCP"},
                ],
                severity="HIGH",
                attack_type="Infiltration",
            ),
            Rule(
                rule_id="R007",
                name="SMB Scanning",
                description="Detects connections to SMB port (potential lateral movement)",
                conditions=[
                    {"field": "dst_port", "operator": "==", "value": "445"},
                    {"field": "protocol", "operator": "==", "value": "TCP"},
                ],
                severity="HIGH",
                attack_type="Reconnaissance",
            ),
        ]

        self.rules = defaults

    def evaluate(self, pkt_info):
        """Evaluate all rules against a packet. Returns list of matched rules."""
        matches = []
        for rule in self.rules:
            if rule.match(pkt_info):
                matches.append(rule.to_dict())
        return matches

    def add_rule(self, rule):
        """Add a new rule."""
        self.rules.append(rule)

    def remove_rule(self, rule_id):
        """Remove a rule by ID."""
        self.rules = [r for r in self.rules if r.rule_id != rule_id]

    def enable_rule(self, rule_id):
        for r in self.rules:
            if r.rule_id == rule_id:
                r.enabled = True

    def disable_rule(self, rule_id):
        for r in self.rules:
            if r.rule_id == rule_id:
                r.enabled = False

    def get_rules(self):
        return [r.to_dict() for r in self.rules]

    def load_rules_from_file(self, filepath):
        """Load rules from a JSON file."""
        with open(filepath, "r") as f:
            rules_data = json.load(f)
        for rd in rules_data:
            rule = Rule(**rd)
            self.rules.append(rule)

    def save_rules_to_file(self, filepath):
        """Save rules to a JSON file."""
        with open(filepath, "w") as f:
            json.dump([r.to_dict() for r in self.rules], f, indent=2)

    def get_stats(self):
        """Get rule matching statistics."""
        return {
            "total_rules": len(self.rules),
            "enabled_rules": sum(1 for r in self.rules if r.enabled),
            "total_hits": sum(r.hit_count for r in self.rules),
            "rules_by_hits": sorted(
                [{"name": r.name, "hits": r.hit_count} for r in self.rules],
                key=lambda x: x["hits"],
                reverse=True,
            ),
        }
