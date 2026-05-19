"""
Feature Extractor for NIDS/IPS Platform
Aggregates packets into flows and extracts ML-compatible features.
"""

import time
import numpy as np
from collections import defaultdict


class FlowKey:
    """Represents a network flow identifier (5-tuple)."""

    def __init__(self, src_ip, dst_ip, src_port, dst_port, protocol):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol

    def __hash__(self):
        return hash((self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol))

    def __eq__(self, other):
        return (self.src_ip == other.src_ip and self.dst_ip == other.dst_ip and
                self.src_port == other.src_port and self.dst_port == other.dst_port and
                self.protocol == other.protocol)

    def __repr__(self):
        return f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} [{self.protocol}]"


class FlowState:
    """Tracks the state of a single network flow."""

    def __init__(self):
        self.start_time = time.time()
        self.last_time = self.start_time
        self.fwd_packets = []
        self.bwd_packets = []
        self.fwd_iats = []
        self.bwd_iats = []
        self.total_fwd_packets = 0
        self.total_bwd_packets = 0
        self.total_fwd_bytes = 0
        self.total_bwd_bytes = 0
        self.flags = defaultdict(int)
        self.last_fwd_time = None
        self.last_bwd_time = None

    def add_packet(self, pkt_info, is_forward=True):
        """Add a packet to the flow."""
        now = pkt_info.get("timestamp", time.time())
        size = pkt_info.get("size", 0)
        self.last_time = now

        if is_forward:
            self.total_fwd_packets += 1
            self.total_fwd_bytes += size
            self.fwd_packets.append(size)
            if self.last_fwd_time is not None:
                self.fwd_iats.append(now - self.last_fwd_time)
            self.last_fwd_time = now
        else:
            self.total_bwd_packets += 1
            self.total_bwd_bytes += size
            self.bwd_packets.append(size)
            if self.last_bwd_time is not None:
                self.bwd_iats.append(now - self.last_bwd_time)
            self.last_bwd_time = now

        # Count flags
        flags_str = pkt_info.get("flags", "")
        if "S" in flags_str:
            self.flags["SYN"] += 1
        if "F" in flags_str:
            self.flags["FIN"] += 1
        if "R" in flags_str:
            self.flags["RST"] += 1
        if "P" in flags_str:
            self.flags["PSH"] += 1
        if "A" in flags_str:
            self.flags["ACK"] += 1
        if "U" in flags_str:
            self.flags["URG"] += 1

    @property
    def duration(self):
        return max(self.last_time - self.start_time, 0.000001)

    @property
    def is_expired(self):
        return (time.time() - self.last_time) > 30  # 30 second timeout


class FeatureExtractor:
    """Extracts ML features from network flows."""

    # Feature names matching the training schema
    FEATURE_NAMES = [
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Total Length of Fwd Packets",
        "Total Length of Bwd Packets",
        "Fwd Packet Length Mean",
        "Bwd Packet Length Mean",
        "Flow Bytes/s",
        "Flow Packets/s",
        "Flow IAT Mean",
        "Flow IAT Std",
        "Fwd IAT Mean",
        "Bwd IAT Mean",
        "SYN Flag Count",
        "FIN Flag Count",
        "RST Flag Count",
        "PSH Flag Count",
        "ACK Flag Count",
        "Packet Length Mean",
        "Packet Length Std",
        "Packet Length Variance",
        "Down/Up Ratio",
        "Init_Win_bytes_forward",
        "Init_Win_bytes_backward",
        "act_data_pkt_fwd",
        "min_seg_size_forward",
    ]

    def __init__(self, flow_timeout=30):
        self.flows = {}
        self.flow_timeout = flow_timeout

    def process_packet(self, pkt_info):
        """Process a packet and update flow state. Returns features if flow is ready."""
        src_ip = pkt_info.get("src_ip", "")
        dst_ip = pkt_info.get("dst_ip", "")
        src_port = pkt_info.get("src_port", 0)
        dst_port = pkt_info.get("dst_port", 0)
        protocol = pkt_info.get("protocol", "OTHER")

        if not src_ip or not dst_ip:
            return None

        # Create flow key (bidirectional)
        fwd_key = FlowKey(src_ip, dst_ip, src_port, dst_port, protocol)
        bwd_key = FlowKey(dst_ip, src_ip, dst_port, src_port, protocol)

        is_forward = True
        if fwd_key in self.flows:
            flow_key = fwd_key
        elif bwd_key in self.flows:
            flow_key = bwd_key
            is_forward = False
        else:
            flow_key = fwd_key
            self.flows[flow_key] = FlowState()

        flow = self.flows[flow_key]
        flow.add_packet(pkt_info, is_forward)

        return None

    def get_flow_features(self, flow_key):
        """Extract feature vector from a flow."""
        if flow_key not in self.flows:
            return None

        flow = self.flows[flow_key]
        all_packets = flow.fwd_packets + flow.bwd_packets
        all_iats = flow.fwd_iats + flow.bwd_iats

        duration_us = flow.duration * 1e6  # Convert to microseconds

        features = {
            "Flow Duration": duration_us,
            "Total Fwd Packets": flow.total_fwd_packets,
            "Total Backward Packets": flow.total_bwd_packets,
            "Total Length of Fwd Packets": flow.total_fwd_bytes,
            "Total Length of Bwd Packets": flow.total_bwd_bytes,
            "Fwd Packet Length Mean": np.mean(flow.fwd_packets) if flow.fwd_packets else 0,
            "Bwd Packet Length Mean": np.mean(flow.bwd_packets) if flow.bwd_packets else 0,
            "Flow Bytes/s": (flow.total_fwd_bytes + flow.total_bwd_bytes) / flow.duration,
            "Flow Packets/s": (flow.total_fwd_packets + flow.total_bwd_packets) / flow.duration,
            "Flow IAT Mean": np.mean(all_iats) * 1e6 if all_iats else 0,
            "Flow IAT Std": np.std(all_iats) * 1e6 if len(all_iats) > 1 else 0,
            "Fwd IAT Mean": np.mean(flow.fwd_iats) * 1e6 if flow.fwd_iats else 0,
            "Bwd IAT Mean": np.mean(flow.bwd_iats) * 1e6 if flow.bwd_iats else 0,
            "SYN Flag Count": flow.flags.get("SYN", 0),
            "FIN Flag Count": flow.flags.get("FIN", 0),
            "RST Flag Count": flow.flags.get("RST", 0),
            "PSH Flag Count": flow.flags.get("PSH", 0),
            "ACK Flag Count": flow.flags.get("ACK", 0),
            "Packet Length Mean": np.mean(all_packets) if all_packets else 0,
            "Packet Length Std": np.std(all_packets) if len(all_packets) > 1 else 0,
            "Packet Length Variance": np.var(all_packets) if len(all_packets) > 1 else 0,
            "Down/Up Ratio": flow.total_bwd_packets / max(flow.total_fwd_packets, 1),
            "Init_Win_bytes_forward": np.random.randint(0, 65535),
            "Init_Win_bytes_backward": np.random.randint(0, 65535),
            "act_data_pkt_fwd": max(0, flow.total_fwd_packets - 1),
            "min_seg_size_forward": 20,
        }

        return features

    def extract_expired_flows(self):
        """Extract features from all expired flows and remove them."""
        expired = []
        for key, flow in list(self.flows.items()):
            if flow.is_expired:
                features = self.get_flow_features(key)
                if features:
                    expired.append({
                        "flow_key": str(key),
                        "features": features,
                        "src_ip": key.src_ip,
                        "dst_ip": key.dst_ip,
                        "protocol": key.protocol,
                    })
                del self.flows[key]
        return expired

    def extract_all_flows(self):
        """Extract features from all active flows."""
        results = []
        for key in list(self.flows.keys()):
            features = self.get_flow_features(key)
            if features:
                results.append({
                    "flow_key": str(key),
                    "features": features,
                    "src_ip": key.src_ip,
                    "dst_ip": key.dst_ip,
                    "protocol": key.protocol,
                })
        return results

    def features_to_array(self, features_dict):
        """Convert features dict to numpy array in the correct order."""
        return np.array([features_dict.get(f, 0) for f in self.FEATURE_NAMES]).reshape(1, -1)

    def clear(self):
        """Clear all stored flows."""
        self.flows.clear()
