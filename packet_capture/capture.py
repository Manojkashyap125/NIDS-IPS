"""
Live Packet Capture Module
Uses Scapy for real-time network traffic capture in a background thread.
"""

import time
import traceback
from PyQt6.QtCore import QThread, pyqtSignal

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, conf
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


class PacketCaptureThread(QThread):
    """Background thread for live packet capture using Scapy."""

    packet_captured = pyqtSignal(dict)
    capture_error = pyqtSignal(str)
    capture_started = pyqtSignal()
    capture_stopped = pyqtSignal()
    stats_updated = pyqtSignal(dict)

    def __init__(self, interface="auto", bpf_filter="ip", parent=None):
        super().__init__(parent)
        self.interface = interface
        self.bpf_filter = bpf_filter
        self._running = False
        self._packet_count = 0
        self._start_time = None

    def run(self):
        """Start packet capture."""
        if not SCAPY_AVAILABLE:
            self.capture_error.emit(
                "Scapy is not installed. Install with: pip install scapy"
            )
            return

        self._running = True
        self._packet_count = 0
        self._start_time = time.time()

        try:
            iface = None if self.interface == "auto" else self.interface
            self.capture_started.emit()

            sniff(
                iface=iface,
                filter=self.bpf_filter,
                prn=self._process_packet,
                store=0,
                stop_filter=lambda _: not self._running,
            )
        except PermissionError:
            self.capture_error.emit(
                "Permission denied. Run as Administrator for live capture."
            )
        except OSError as e:
            self.capture_error.emit(
                f"Capture error: {e}\nMake sure Npcap is installed (Windows)."
            )
        except Exception as e:
            self.capture_error.emit(f"Capture error: {traceback.format_exc()}")
        finally:
            self._running = False
            self.capture_stopped.emit()

    def _process_packet(self, packet):
        """Extract basic info from a captured packet."""
        if not self._running:
            return

        self._packet_count += 1
        pkt_info = {
            "timestamp": time.time(),
            "size": len(packet),
            "src_ip": "",
            "dst_ip": "",
            "protocol": "OTHER",
            "src_port": 0,
            "dst_port": 0,
            "flags": "",
            "ttl": 0,
            "raw_summary": packet.summary() if hasattr(packet, 'summary') else str(packet),
        }

        if packet.haslayer(IP):
            ip_layer = packet[IP]
            pkt_info["src_ip"] = ip_layer.src
            pkt_info["dst_ip"] = ip_layer.dst
            pkt_info["ttl"] = ip_layer.ttl
            pkt_info["protocol"] = self._get_protocol(packet)

            if packet.haslayer(TCP):
                tcp_layer = packet[TCP]
                pkt_info["src_port"] = tcp_layer.sport
                pkt_info["dst_port"] = tcp_layer.dport
                pkt_info["flags"] = str(tcp_layer.flags)
            elif packet.haslayer(UDP):
                udp_layer = packet[UDP]
                pkt_info["src_port"] = udp_layer.sport
                pkt_info["dst_port"] = udp_layer.dport

        self.packet_captured.emit(pkt_info)

        # Emit stats every 100 packets
        if self._packet_count % 100 == 0:
            elapsed = time.time() - self._start_time
            self.stats_updated.emit({
                "total_packets": self._packet_count,
                "elapsed_seconds": elapsed,
                "packets_per_second": self._packet_count / max(elapsed, 0.001),
            })

    @staticmethod
    def _get_protocol(packet):
        """Determine the protocol of a packet."""
        if packet.haslayer(TCP):
            return "TCP"
        elif packet.haslayer(UDP):
            return "UDP"
        elif packet.haslayer(ICMP):
            return "ICMP"
        return "OTHER"

    def stop(self):
        """Stop the capture thread."""
        self._running = False

    @property
    def is_capturing(self):
        return self._running

    @property
    def packet_count(self):
        return self._packet_count

    @staticmethod
    def get_available_interfaces():
        """List available network interfaces."""
        if not SCAPY_AVAILABLE:
            return []
        try:
            from scapy.arch import get_if_list
            return get_if_list()
        except Exception:
            return []
