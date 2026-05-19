"""
Explainable AI Module for NIDS/IPS Platform
Generates human-readable explanations for detection results.
"""

import numpy as np


class DetectionExplainer:
    """Generates explanations for ML detection results."""

    # Thresholds for feature-level explanations
    FEATURE_THRESHOLDS = {
        "Flow Duration": {
            "low": 1000,
            "high": 1000000,
            "low_msg": "Very short flow duration suggests scanning or flooding",
            "high_msg": "Long flow duration may indicate persistent connection or data exfiltration",
        },
        "Total Fwd Packets": {
            "high": 100,
            "high_msg": "High forward packet count suggests flooding or data transfer attack",
        },
        "Flow Bytes/s": {
            "high": 100000,
            "high_msg": "High byte rate indicates potential DoS or data exfiltration",
        },
        "Flow Packets/s": {
            "high": 1000,
            "high_msg": "High packet rate suggests flooding attack",
        },
        "SYN Flag Count": {
            "high": 3,
            "high_msg": "Elevated SYN flags suggest SYN flood or port scanning",
        },
        "RST Flag Count": {
            "high": 3,
            "high_msg": "Multiple RST flags indicate connection resets (common in scanning)",
        },
        "Flow IAT Mean": {
            "low": 500,
            "low_msg": "Very low inter-arrival time suggests automated/bot traffic",
        },
        "Down/Up Ratio": {
            "low": 0.1,
            "low_msg": "Very low downstream ratio suggests one-way flooding",
        },
        "Packet Length Mean": {
            "low": 60,
            "low_msg": "Very small packet sizes typical of scanning or SYN floods",
        },
    }

    ATTACK_DESCRIPTIONS = {
        "DoS": "Denial of Service attack — flooding target with traffic to exhaust resources",
        "DDoS": "Distributed Denial of Service — coordinated flood from multiple sources",
        "PortScan": "Port scanning — probing multiple ports to discover open services",
        "Bot": "Bot/C2 activity — compromised host communicating with command server",
        "Infiltration": "Network infiltration — unauthorized access attempt or lateral movement",
        "BENIGN": "Normal legitimate network traffic",
        "Normal": "Normal legitimate network traffic",
        "Fuzzers": "Fuzzing attack — sending malformed data to discover vulnerabilities",
        "Reconnaissance": "Network reconnaissance — gathering information about targets",
        "Shellcode": "Shellcode injection — attempt to execute malicious code via network",
        "Backdoors": "Backdoor activity — using hidden access mechanism",
        "Exploits": "Exploit activity — leveraging known vulnerabilities",
        "Generic": "Generic attack pattern detected",
        "Worms": "Worm activity — self-propagating malware",
    }

    def __init__(self, detection_engine=None):
        self.detection_engine = detection_engine

    def explain(self, features_dict, prediction_result):
        """
        Generate a human-readable explanation for a detection result.

        Args:
            features_dict: Dictionary of feature name -> value
            prediction_result: Output from DetectionEngine.predict()

        Returns:
            dict with explanation components
        """
        label = prediction_result.get("label", "Unknown")
        confidence = prediction_result.get("confidence", 0.0)
        probabilities = prediction_result.get("probabilities", {})

        # Build explanation
        explanation = {
            "summary": self._generate_summary(label, confidence),
            "attack_description": self.ATTACK_DESCRIPTIONS.get(label, "Unknown attack type"),
            "confidence_level": self._confidence_level(confidence),
            "key_indicators": self._find_key_indicators(features_dict),
            "feature_contributions": self._get_feature_contributions(features_dict),
            "risk_level": self._assess_risk(label, confidence),
            "recommendations": self._generate_recommendations(label, confidence),
            "alternative_classifications": self._format_alternatives(probabilities, label),
        }

        return explanation

    def _generate_summary(self, label, confidence):
        """Generate a one-line summary."""
        if label in ("BENIGN", "Normal"):
            return f"Traffic classified as normal with {confidence:.1%} confidence."

        severity = "HIGH" if confidence > 0.9 else "MEDIUM" if confidence > 0.7 else "LOW"
        return (
            f"{severity} CONFIDENCE: {label} attack detected "
            f"({confidence:.1%} confidence)"
        )

    def _confidence_level(self, confidence):
        """Categorize confidence level."""
        if confidence >= 0.95:
            return "Very High"
        elif confidence >= 0.85:
            return "High"
        elif confidence >= 0.7:
            return "Medium"
        elif confidence >= 0.5:
            return "Low"
        return "Very Low"

    def _find_key_indicators(self, features_dict):
        """Identify which features triggered the detection."""
        indicators = []

        for feature, thresholds in self.FEATURE_THRESHOLDS.items():
            value = features_dict.get(feature)
            if value is None:
                continue

            if "high" in thresholds and value > thresholds["high"]:
                indicators.append({
                    "feature": feature,
                    "value": value,
                    "threshold": thresholds["high"],
                    "direction": "above",
                    "explanation": thresholds["high_msg"],
                })
            elif "low" in thresholds and value < thresholds["low"]:
                indicators.append({
                    "feature": feature,
                    "value": value,
                    "threshold": thresholds["low"],
                    "direction": "below",
                    "explanation": thresholds["low_msg"],
                })

        return sorted(indicators, key=lambda x: abs(x["value"] - x["threshold"]), reverse=True)

    def _get_feature_contributions(self, features_dict):
        """Get feature importance contributions for this prediction."""
        if not self.detection_engine or not self.detection_engine.is_loaded:
            return []

        importance = self.detection_engine.get_feature_importance()
        contributions = []

        for feature, imp in importance.items():
            value = features_dict.get(feature, 0)
            contributions.append({
                "feature": feature,
                "importance": imp,
                "value": value,
            })

        return sorted(contributions, key=lambda x: x["importance"], reverse=True)[:10]

    def _assess_risk(self, label, confidence):
        """Assess overall risk level."""
        if label in ("BENIGN", "Normal"):
            return {"level": "LOW", "color": "#00e676", "score": 0.1}

        if confidence >= 0.9:
            if label in ("DDoS", "DoS", "Infiltration", "Backdoors", "Shellcode"):
                return {"level": "CRITICAL", "color": "#ff1744", "score": 1.0}
            return {"level": "HIGH", "color": "#ff4444", "score": 0.85}
        elif confidence >= 0.7:
            return {"level": "MEDIUM", "color": "#ffaa00", "score": 0.6}
        else:
            return {"level": "LOW", "color": "#00e676", "score": 0.3}

    def _generate_recommendations(self, label, confidence):
        """Generate actionable recommendations."""
        recs = []

        if label in ("BENIGN", "Normal"):
            recs.append("No action required — traffic appears normal")
            return recs

        if confidence >= 0.9:
            recs.append("IMMEDIATE: Consider blocking source IP")
            recs.append("Alert SOC team for investigation")

        if label in ("DoS", "DDoS"):
            recs.append("Enable rate limiting on target service")
            recs.append("Check target service availability")
            recs.append("Consider upstream traffic filtering")
        elif label == "PortScan":
            recs.append("Monitor source IP for follow-up attacks")
            recs.append("Review firewall rules for exposed services")
            recs.append("Verify no unauthorized services are running")
        elif label == "Bot":
            recs.append("Isolate potentially compromised host")
            recs.append("Run malware scan on affected system")
            recs.append("Block C2 IP at firewall level")
        elif label == "Infiltration":
            recs.append("Investigate affected host for compromise")
            recs.append("Check for lateral movement indicators")
            recs.append("Review authentication logs")
        else:
            recs.append("Investigate traffic pattern further")
            recs.append("Check affected hosts for compromise indicators")

        recs.append("Log event for forensic analysis")
        return recs

    def _format_alternatives(self, probabilities, primary_label):
        """Format alternative classification probabilities."""
        alts = []
        for label, prob in sorted(probabilities.items(), key=lambda x: x[1], reverse=True):
            if label != primary_label and prob > 0.01:
                alts.append({"label": label, "probability": prob})
        return alts[:5]
