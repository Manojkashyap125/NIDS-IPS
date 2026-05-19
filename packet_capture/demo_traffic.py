"""
Demo Traffic Generator for NIDS/IPS Platform
Generates simulated network traffic for testing without live capture.
"""

import time
import random
import numpy as np
from PyQt6.QtCore import QThread, pyqtSignal


class DemoTrafficGenerator(QThread):
    """Generates realistic simulated network traffic."""

    packet_captured = pyqtSignal(dict)
    capture_error = pyqtSignal(str)
    capture_started = pyqtSignal()
    capture_stopped = pyqtSignal()
    stats_updated = pyqtSignal(dict)

    # Common IPs for simulation
    INTERNAL_IPS = [
        "192.168.1.10", "192.168.1.25", "192.168.1.50",
        "192.168.1.100", "192.168.1.150", "10.0.0.5",
        "10.0.0.10", "10.0.0.20", "10.0.1.5", "10.0.1.15",
    ]
    EXTERNAL_IPS = [
        "8.8.8.8", "1.1.1.1", "151.101.1.140", "93.184.216.34",
        "104.16.132.229", "13.107.42.14", "172.217.14.206",
    ]
    ATTACKER_IPS = [
        "198.51.100.42", "203.0.113.99", "192.0.2.77",
        "45.33.32.156", "185.220.101.35",
    ]

    NORMAL_PORTS = [80, 443, 53, 8080, 8443, 3000, 5432, 3306, 22, 25]
    ATTACK_PORTS = [445, 3389, 1433, 23, 4444, 5555, 6666, 31337]

    def __init__(self, rate=5, parent=None):
        """
        Args:
            rate: Packets per second to generate (approximate)
        """
        super().__init__(parent)
        self.rate = rate
        self._running = False
        self._packet_count = 0
        self._start_time = None
        self._attack_mode = None
        self._attack_start = 0
        self._attack_duration = 0

    def run(self):
        """Generate traffic in a loop."""
        self._running = True
        self._packet_count = 0
        self._start_time = time.time()

        self.capture_started.emit()

        try:
            while self._running:
                # Decide traffic type
                pkt = self._generate_packet()
                self.packet_captured.emit(pkt)
                self._packet_count += 1

                # Emit stats every 50 packets
                if self._packet_count % 50 == 0:
                    elapsed = time.time() - self._start_time
                    self.stats_updated.emit({
                        "total_packets": self._packet_count,
                        "elapsed_seconds": elapsed,
                        "packets_per_second": self._packet_count / max(elapsed, 0.001),
                    })

                # Rate limiting
                delay = 1.0 / max(self.rate, 1)
                jitter = random.uniform(-delay * 0.3, delay * 0.3)
                time.sleep(max(0.01, delay + jitter))

        except Exception as e:
            self.capture_error.emit(f"Demo traffic error: {e}")
        finally:
            self._running = False
            self.capture_stopped.emit()

    def _generate_packet(self):
        """Generate a single simulated packet."""
        now = time.time()

        # Periodically trigger attack scenarios
        if self._attack_mode is None and random.random() < 0.02:
            self._start_attack()

        if self._attack_mode and (now - self._attack_start) > self._attack_duration:
            self._attack_mode = None

        if self._attack_mode:
            return self._generate_attack_packet()
        else:
            return self._generate_normal_packet()

    def _generate_normal_packet(self):
        """Generate a normal traffic packet."""
        is_outbound = random.random() > 0.4

        if is_outbound:
            src_ip = random.choice(self.INTERNAL_IPS)
            dst_ip = random.choice(self.EXTERNAL_IPS)
        else:
            src_ip = random.choice(self.EXTERNAL_IPS)
            dst_ip = random.choice(self.INTERNAL_IPS)

        protocol = random.choices(["TCP", "UDP", "ICMP"], weights=[0.7, 0.25, 0.05])[0]
        dst_port = random.choice(self.NORMAL_PORTS)
        src_port = random.randint(1024, 65535)

        flags = ""
        if protocol == "TCP":
            flags = random.choice(["S", "SA", "A", "PA", "FA", "A"])

        return {
            "timestamp": time.time(),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": protocol,
            "src_port": src_port,
            "dst_port": dst_port,
            "size": random.randint(40, 1500),
            "flags": flags,
            "ttl": random.choice([64, 128, 255]),
            "raw_summary": f"{protocol} {src_ip}:{src_port} > {dst_ip}:{dst_port}",
        }

    def _start_attack(self):
        """Initiate an attack scenario."""
        self._attack_mode = random.choice(["dos", "portscan", "ddos", "bot", "infiltration"])
        self._attack_start = time.time()
        self._attack_duration = random.uniform(3, 15)

    def _generate_attack_packet(self):
        """Generate an attack packet based on current attack mode."""
        attacker_ip = random.choice(self.ATTACKER_IPS)
        target_ip = random.choice(self.INTERNAL_IPS)

        if self._attack_mode == "dos":
            return {
                "timestamp": time.time(),
                "src_ip": attacker_ip,
                "dst_ip": target_ip,
                "protocol": "TCP",
                "src_port": random.randint(1024, 65535),
                "dst_port": random.choice([80, 443]),
                "size": random.randint(40, 120),
                "flags": "S",
                "ttl": random.randint(40, 64),
                "raw_summary": f"TCP SYN flood {attacker_ip} > {target_ip}:80",
            }

        elif self._attack_mode == "portscan":
            return {
                "timestamp": time.time(),
                "src_ip": attacker_ip,
                "dst_ip": target_ip,
                "protocol": "TCP",
                "src_port": random.randint(1024, 65535),
                "dst_port": random.randint(1, 1024),
                "size": random.randint(40, 60),
                "flags": "S",
                "ttl": random.choice([64, 128]),
                "raw_summary": f"TCP SYN scan {attacker_ip} > {target_ip}",
            }

        elif self._attack_mode == "ddos":
            # Multiple source IPs
            src = random.choice(self.ATTACKER_IPS + [
                f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
            ])
            return {
                "timestamp": time.time(),
                "src_ip": src,
                "dst_ip": target_ip,
                "protocol": random.choice(["TCP", "UDP"]),
                "src_port": random.randint(1024, 65535),
                "dst_port": 80,
                "size": random.randint(40, 200),
                "flags": "S" if random.random() > 0.3 else "",
                "ttl": random.randint(30, 128),
                "raw_summary": f"DDoS flood {src} > {target_ip}:80",
            }

        elif self._attack_mode == "bot":
            return {
                "timestamp": time.time(),
                "src_ip": target_ip,  # Bot calls out from internal
                "dst_ip": attacker_ip,
                "protocol": "TCP",
                "src_port": random.randint(1024, 65535),
                "dst_port": random.choice([4444, 5555, 8888, 31337]),
                "size": random.randint(100, 800),
                "flags": random.choice(["PA", "A"]),
                "ttl": 64,
                "raw_summary": f"Bot C2 callback {target_ip} > {attacker_ip}",
            }

        else:  # infiltration
            return {
                "timestamp": time.time(),
                "src_ip": attacker_ip,
                "dst_ip": target_ip,
                "protocol": "TCP",
                "src_port": random.randint(1024, 65535),
                "dst_port": random.choice([22, 3389, 445, 139]),
                "size": random.randint(200, 1400),
                "flags": random.choice(["PA", "A", "SA"]),
                "ttl": random.choice([64, 128]),
                "raw_summary": f"Infiltration {attacker_ip} > {target_ip}",
            }

    def stop(self):
        """Stop the traffic generator."""
        self._running = False

    @property
    def is_capturing(self):
        return self._running

    @property
    def packet_count(self):
        return self._packet_count

    def set_rate(self, rate):
        """Change the generation rate."""
        self.rate = max(1, min(rate, 1000))
