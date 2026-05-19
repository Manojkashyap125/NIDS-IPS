"""
AI-Powered Cloud-Aware NIDS/IPS Platform
=========================================
Main application entry point.

Orchestrates all modules:
  - ML Detection Engine
  - Packet Capture / Demo Traffic
  - Feature Extraction
  - Rule Engine
  - Alert Management
  - IPS Response
  - REST API
  - PyQt6 UI
"""

import sys
import os
import json
import time
import traceback

# Ensure project root is on path
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PROJECT_ROOT)

from PyQt6.QtWidgets import QApplication
from PyQt6.QtCore import QTimer

from ui.main_window import MainWindow
from detection_engine.detector import DetectionEngine
from detection_engine.explainer import DetectionExplainer
from detection_engine.rules import RuleEngine
from packet_capture.feature_extractor import FeatureExtractor
from packet_capture.demo_traffic import DemoTrafficGenerator
from response_engine.alerter import AlertManager
from response_engine.responder import IPSResponder
from response_engine.logger import NIDSLogger


def load_config():
    """Load configuration from config.json."""
    config_path = os.path.join(PROJECT_ROOT, "config.json")
    if os.path.exists(config_path):
        with open(config_path, "r") as f:
            return json.load(f), config_path
    return {}, config_path


def ensure_data_exists():
    """Generate sample data if it doesn't exist."""
    sample_path = os.path.join(PROJECT_ROOT, "data", "sample_cicids.csv")
    if not os.path.exists(sample_path):
        print("[*] Generating sample datasets...")
        sys.path.insert(0, os.path.join(PROJECT_ROOT, "data"))
        from prepare_data import generate_sample_cicids, generate_sample_unsw, generate_sample_vpc_logs
        generate_sample_cicids()
        generate_sample_unsw()
        generate_sample_vpc_logs()


def ensure_model_exists():
    """Train model if it doesn't exist."""
    model_path = os.path.join(PROJECT_ROOT, "models", "trained_model.joblib")
    if not os.path.exists(model_path):
        print("[*] Training initial model on sample data...")
        sys.path.insert(0, os.path.join(PROJECT_ROOT, "models"))
        from train_model import load_and_prepare_data, train_model
        df = load_and_prepare_data()
        train_model(df)


class NIDSApplication:
    """Main application controller that connects all modules."""

    def __init__(self):
        self.config, self.config_path = load_config()
        self.app = QApplication(sys.argv)
        self.app.setApplicationName("NIDS/IPS Platform")

        # Load QSS theme
        self._load_stylesheet()

        # Initialize components
        self._init_engines()
        self._init_ui()
        self._connect_signals()
        self._start_pipeline()

    def _load_stylesheet(self):
        """Load the QSS dark theme."""
        qss_path = os.path.join(PROJECT_ROOT, "styles", "dark_theme.qss")
        if os.path.exists(qss_path):
            with open(qss_path, "r") as f:
                self.app.setStyleSheet(f.read())

    def _init_engines(self):
        """Initialize all backend engines."""
        # Logger
        log_dir = os.path.join(PROJECT_ROOT, "logs")
        self.logger = NIDSLogger(log_dir=log_dir)
        self.logger.log_system("Application starting...")

        # Detection Engine
        self.detection_engine = DetectionEngine(
            model_dir=os.path.join(PROJECT_ROOT, "models")
        )
        model_loaded = self.detection_engine.load_model()

        # Explainer
        self.explainer = DetectionExplainer(self.detection_engine)

        # Rule Engine
        self.rule_engine = RuleEngine()

        # Feature Extractor
        self.feature_extractor = FeatureExtractor(
            flow_timeout=self.config.get("capture", {}).get("flow_timeout_seconds", 30)
        )

        # Alert Manager
        self.alert_manager = AlertManager(
            max_alerts=10000,
            rate_limit=self.config.get("detection", {}).get("max_alerts_per_minute", 100),
        )

        # IPS Responder
        response_cfg = self.config.get("response", {})
        self.responder = IPSResponder(
            auto_block_enabled=response_cfg.get("auto_block_enabled", False),
            auto_block_threshold=response_cfg.get("auto_block_threshold", 0.95),
            max_blocked_ips=response_cfg.get("max_blocked_ips", 500),
            blocked_ips_file=os.path.join(PROJECT_ROOT, response_cfg.get("blocked_ips_file", "logs/blocked_ips.json")),
        )

        # Traffic generator (demo mode)
        self.traffic_generator = DemoTrafficGenerator(rate=5)

        # Optional: API server
        self.api_server = None
        if self.config.get("api", {}).get("enabled", False):
            self._start_api()

        # Stats
        self._total_packets = 0
        self._total_threats = 0
        self._packets_this_second = 0
        self._threats_this_second = 0

    def _init_ui(self):
        """Initialize the main window."""
        self.window = MainWindow(
            config=self.config,
            config_path=self.config_path,
            detection_engine=self.detection_engine,
            explainer=self.explainer,
        )

        # Update model status
        self.window.set_model_status(
            self.detection_engine.is_loaded,
            self.detection_engine.classes,
        )

        # Set mode
        demo = self.config.get("app", {}).get("demo_mode", True)
        self.window.set_mode(demo=demo)

        self.window.show()

    def _connect_signals(self):
        """Connect signals between components."""
        self._connect_traffic_generator_signals(self.traffic_generator)

        # Alert manager → UI
        self.alert_manager.alert_created.connect(self._handle_alert)

        # Responder → UI
        self.responder.action_taken.connect(self._handle_response_action)

        # Network table block requests
        self.window.network_page.block_ip_requested.connect(
            lambda ip: self.responder.block_ip(ip, "Manual block from UI")
        )

        # Settings changes
        self.window.settings_page.settings_changed.connect(self._on_settings_changed)

        # Alerts page acknowledge
        self.window.alerts_page.acknowledge_requested.connect(
            self.alert_manager.acknowledge_alert
        )

        # Cloud page ML threats → alert pipeline
        self.window.cloud_page.cloud_threat_detected.connect(
            self._handle_cloud_threat
        )

        # UI capture controls
        self.window.capture_start_requested.connect(self._start_capture)
        self.window.capture_stop_requested.connect(self._stop_capture)
        self.window.capture_restart_requested.connect(self._restart_capture)
        self.window.capture_mode_changed.connect(self._on_capture_mode_changed)
        self.window.iface_combo.currentIndexChanged.connect(self._on_interface_selection_changed)

        # UI refresh timer
        self._refresh_timer = QTimer()
        self._refresh_timer.timeout.connect(self._update_ui_stats)
        refresh_rate = self.config.get("ui", {}).get("refresh_rate_ms", 1000)
        self._refresh_timer.start(refresh_rate)

        # Flow extraction timer (check for expired flows every 5 seconds)
        self._flow_timer = QTimer()
        self._flow_timer.timeout.connect(self._process_expired_flows)
        self._flow_timer.start(5000)

    def _connect_traffic_generator_signals(self, generator):
        """Connect the demo traffic generator signals to the UI and pipeline."""
        generator.packet_captured.connect(self._process_packet)
        generator.capture_started.connect(
            lambda: self.window.dashboard_page.add_system_log("Traffic capture started", "INFO")
        )
        generator.capture_error.connect(
            lambda e: self.window.dashboard_page.add_system_log(f"Capture error: {e}", "WARNING")
        )
        generator.capture_stopped.connect(
            lambda: self.window.dashboard_page.add_system_log("Traffic capture stopped", "INFO")
        )

    def _start_capture(self):
        """Start capture in the currently selected capture mode."""
        demo = self.config.get("app", {}).get("demo_mode", True)
        started = False

        if demo:
            if hasattr(self, "traffic_generator") and self.traffic_generator.isRunning():
                started = True
            else:
                self.traffic_generator = DemoTrafficGenerator(
                    rate=self.traffic_generator.rate if hasattr(self, "traffic_generator") else 5
                )
                self._connect_traffic_generator_signals(self.traffic_generator)
                self.traffic_generator.start()
                self.window.dashboard_page.add_system_log("Demo traffic started", "INFO")
                started = True
        else:
            started = self._start_live_capture()

        if started:
            self.window.set_capturing(True)
        else:
            self.window.set_capturing(False)

    def _stop_capture(self):
        """Stop any running capture pipeline."""
        stopped = False
        if hasattr(self, "traffic_generator") and self.traffic_generator.isRunning():
            self.traffic_generator.stop()
            self.traffic_generator.wait(2000)
            stopped = True

        if hasattr(self, "live_capture") and getattr(self, "live_capture", None) is not None:
            self.live_capture.stop()
            self.live_capture.wait(2000)
            stopped = True

        if stopped:
            self.window.dashboard_page.add_system_log("Capture stopped", "INFO")
        self.window.set_capturing(False)

    def _restart_capture(self):
        """Restart the active capture pipeline."""
        self._stop_capture()
        self._start_capture()

    def _on_capture_mode_changed(self, demo_mode):
        """Change application capture mode."""
        current_demo = self.config.get("app", {}).get("demo_mode", True)
        self.config.setdefault("app", {})["demo_mode"] = demo_mode

        mode_label = "Demo" if demo_mode else "Live"
        self.window.dashboard_page.add_system_log(f"Capture mode changed to {mode_label}", "INFO")

        if self.window._capture_active:
            self._restart_capture()

    def _on_interface_selection_changed(self, index):
        """Handle selection changes in the interface dropdown."""
        if index == 0:
            self._on_capture_mode_changed(True)
        else:
            self._on_capture_mode_changed(False)
            interface = self.window.iface_combo.currentText()
            capture_cfg = self.config.setdefault("capture", {})
            capture_cfg["interface"] = interface

    def _start_pipeline(self):
        """Start the data processing pipeline."""
        demo = self.config.get("app", {}).get("demo_mode", True)

        self.window.dashboard_page.add_system_log("Initializing detection pipeline...", "INFO")

        if self.detection_engine.is_loaded:
            self.window.dashboard_page.add_system_log(
                f"ML model loaded: {len(self.detection_engine.classes)} classes", "INFO"
            )
        else:
            self.window.dashboard_page.add_system_log(
                "ML model not available — using rule-based detection only", "WARNING"
            )

        self.window.dashboard_page.add_system_log(
            f"Rule engine loaded: {len(self.rule_engine.rules)} rules active", "INFO"
        )

        if demo:
            self.window.dashboard_page.add_system_log("Starting demo traffic generator...", "INFO")
            self.traffic_generator.start()
            self.window.set_capturing(True)
        else:
            self.window.dashboard_page.add_system_log(
                "Live capture mode — ensure Npcap is installed and run as admin", "WARNING"
            )
            self._start_live_capture()
            self.window.set_capturing(True)

    def _process_packet(self, pkt_info):
        """Process a single packet — add to UI immediately, queue ML analysis."""
        self._total_packets += 1
        self._packets_this_second += 1

        # Feed to feature extractor (lightweight)
        self.feature_extractor.process_packet(pkt_info)

        classification = ""
        confidence = 0.0
        is_threat = False

        # Quick rule check (fast, no ML)
        if self.config.get("detection", {}).get("enable_rule_detection", True):
            rule_matches = self.rule_engine.evaluate(pkt_info)
            for match in rule_matches:
                self.alert_manager.create_alert(
                    alert_type="RULE",
                    severity=match.get("severity", "MEDIUM"),
                    source_ip=pkt_info.get("src_ip", ""),
                    dest_ip=pkt_info.get("dst_ip", ""),
                    protocol=pkt_info.get("protocol", ""),
                    description=match.get("description", "Rule matched"),
                    attack_label=match.get("attack_type", "Unknown"),
                    rule_id=match.get("rule_id"),
                )

        # ML inference — run inline only if model loaded and ML detection is enabled
        if self.detection_engine.is_loaded and self.config.get("detection", {}).get("enable_ml_detection", True):
            try:
                features = self._packet_to_features(pkt_info)
                result = self.detection_engine.predict(features)
                classification = result.get("label", "Unknown")
                confidence = result.get("confidence", 0.0)
                is_threat = result.get("is_threat", False)

                if is_threat:
                    self._total_threats += 1
                    self._threats_this_second += 1

                    detect_cfg = self.config.get("detection", {})
                    if confidence >= detect_cfg.get("alert_threshold_high", 0.9):
                        severity = "HIGH"
                    elif confidence >= detect_cfg.get("alert_threshold_medium", 0.7):
                        severity = "MEDIUM"
                    else:
                        severity = "LOW"

                    self.alert_manager.create_alert(
                        alert_type="ML",
                        severity=severity,
                        source_ip=pkt_info.get("src_ip", ""),
                        dest_ip=pkt_info.get("dst_ip", ""),
                        protocol=pkt_info.get("protocol", ""),
                        description=f"{classification} detected with {confidence:.1%} confidence",
                        confidence=confidence,
                        attack_label=classification,
                    )

                    # Only generate expensive explanation for HIGH severity
                    if severity == "HIGH":
                        explanation = self.explainer.explain(features, result)
                        event_data = {
                            "label": classification,
                            "src_ip": pkt_info.get("src_ip", ""),
                            "confidence": confidence,
                        }
                        self.window.explainer_page.add_event(event_data, explanation)

                    self.responder.process_detection(result, pkt_info)
            except Exception as e:
                self.logger.log_system(f"Packet processing error: {e}", level="ERROR")
                self.window.dashboard_page.add_system_log(
                    f"Packet processing error: {e}", "ERROR"
                )

        self.logger.log_traffic(pkt_info, classification)

        # Add to packet inspector (buffered — won't freeze UI)
        self.window.network_page.add_packet(pkt_info, classification, confidence)

    def _packet_to_features(self, pkt_info):
        """Convert a single packet to ML feature dict (simplified)."""
        size = pkt_info.get("size", 0)
        flags = pkt_info.get("flags", "")

        return {
            "Flow Duration": 1000,
            "Total Fwd Packets": 1,
            "Total Backward Packets": 0,
            "Total Length of Fwd Packets": size,
            "Total Length of Bwd Packets": 0,
            "Fwd Packet Length Mean": size,
            "Bwd Packet Length Mean": 0,
            "Flow Bytes/s": size * 10,
            "Flow Packets/s": 10,
            "Flow IAT Mean": 100000,
            "Flow IAT Std": 50000,
            "Fwd IAT Mean": 100000,
            "Bwd IAT Mean": 0,
            "SYN Flag Count": flags.count("S"),
            "FIN Flag Count": flags.count("F"),
            "RST Flag Count": flags.count("R"),
            "PSH Flag Count": flags.count("P"),
            "ACK Flag Count": flags.count("A"),
            "Packet Length Mean": size,
            "Packet Length Std": 0,
            "Packet Length Variance": 0,
            "Down/Up Ratio": 0,
            "Init_Win_bytes_forward": 65535,
            "Init_Win_bytes_backward": 0,
            "act_data_pkt_fwd": 0,
            "min_seg_size_forward": 20,
        }

    def _process_expired_flows(self):
        """Process flows that have timed out."""
        expired = self.feature_extractor.extract_expired_flows()
        for flow_data in expired:
            if self.detection_engine.is_loaded:
                result = self.detection_engine.predict(flow_data["features"])
                if result.get("is_threat"):
                    self.alert_manager.create_alert(
                        alert_type="ML",
                        severity="HIGH" if result["confidence"] > 0.9 else "MEDIUM",
                        source_ip=flow_data.get("src_ip", ""),
                        dest_ip=flow_data.get("dst_ip", ""),
                        protocol=flow_data.get("protocol", ""),
                        description=f"Flow analysis: {result['label']} ({result['confidence']:.1%})",
                        confidence=result["confidence"],
                        attack_label=result["label"],
                    )
                    self.responder.process_detection(result, flow_data)

    def _handle_alert(self, alert_dict):
        """Handle a new alert from the alert manager."""
        # Log it
        self.logger.log_alert(alert_dict)

        # Add to alerts page
        self.window.alerts_page.add_alert(alert_dict)

        # Add to dashboard threat feed
        self.window.dashboard_page.add_threat_entry(
            alert_dict.get("attack_label", "Unknown"),
            alert_dict.get("source_ip", ""),
            alert_dict.get("confidence", 0),
            alert_dict.get("severity", "LOW"),
        )

        # Dashboard log
        severity = alert_dict.get("severity", "LOW")
        self.window.dashboard_page.add_system_log(
            f"Alert: {alert_dict.get('attack_label')} from {alert_dict.get('source_ip')} "
            f"({alert_dict.get('confidence', 0):.0%})",
            severity,
        )

    def _handle_response_action(self, action_dict):
        """Handle an IPS response action."""
        self.logger.log_response(action_dict)
        self.window.dashboard_page.add_system_log(
            f"IPS: {action_dict.get('action_type')} — {action_dict.get('target_ip')}",
            "WARNING",
        )

    def _handle_cloud_threat(self, threat_info):
        """Handle a threat detected from cloud VPC log analysis."""
        self.alert_manager.create_alert(
            alert_type=threat_info.get("alert_type", "ML"),
            severity=threat_info.get("severity", "MEDIUM"),
            source_ip=threat_info.get("source_ip", ""),
            dest_ip=threat_info.get("dest_ip", ""),
            protocol=threat_info.get("protocol", ""),
            description=threat_info.get("description", "Cloud threat detected"),
            confidence=threat_info.get("confidence", 0.0),
            attack_label=threat_info.get("attack_label", "Unknown"),
        )

    def _update_ui_stats(self):
        """Periodic UI stats update."""
        alert_stats = self.alert_manager.get_stats()
        blocked_count = len(self.responder.blocked_ips)

        # Dashboard stats
        self.window.dashboard_page.update_stats(
            total_packets=self._total_packets,
            total_threats=self._total_threats,
            active_alerts=alert_stats.get("unacknowledged", 0),
            blocked_ips=blocked_count,
        )

        # Traffic chart
        self.window.dashboard_page.update_chart(
            self._packets_this_second,
            self._threats_this_second,
        )

        # Threat level (based on recent threats)
        if self._packets_this_second > 0:
            threat_ratio = self._threats_this_second / max(self._packets_this_second, 1)
            threat_level = min(100, int(threat_ratio * 200) + (alert_stats.get("last_hour", 0) // 5))
        else:
            threat_level = max(0, self.window.dashboard_page._threat_level - 1)

        self.window.dashboard_page.update_threat_level(threat_level)

        # Status bar
        pps = self._packets_this_second
        self.window.update_status(
            mode="Demo" if self.config.get("app", {}).get("demo_mode", True) else "Live",
            packets=self._total_packets,
            threats=self._total_threats,
            pps=pps,
        )

        # Reset per-second counters
        self._packets_this_second = 0
        self._threats_this_second = 0

    def _on_settings_changed(self, new_config):
        """Handle settings changes."""
        self.config = new_config
        self.window.dashboard_page.add_system_log("Settings updated", "INFO")

    def _start_live_capture(self):
        """Start live packet capture."""
        try:
            if hasattr(self, "live_capture") and getattr(self, "live_capture", None) is not None:
                if self.live_capture.isRunning():
                    return True

            from packet_capture.capture import PacketCaptureThread
            capture_cfg = self.config.get("capture", {})
            self.live_capture = PacketCaptureThread(
                interface=capture_cfg.get("interface", "auto"),
                bpf_filter=capture_cfg.get("bpf_filter", "ip"),
            )
            self.live_capture.packet_captured.connect(self._process_packet)
            self.live_capture.capture_error.connect(
                lambda e: self.window.dashboard_page.add_system_log(f"Capture error: {e}", "WARNING")
            )
            self.live_capture.capture_started.connect(
                lambda: self.window.dashboard_page.add_system_log("Live capture started", "INFO")
            )
            self.live_capture.capture_stopped.connect(
                lambda: self.window.dashboard_page.add_system_log("Live capture stopped", "INFO")
            )
            self.live_capture.start()
            return True
        except Exception as e:
            self.window.dashboard_page.add_system_log(
                f"Failed to start live capture: {e}", "WARNING"
            )
            return False

    def _start_api(self):
        """Start the REST API server."""
        try:
            from api.server import APIServer
            api_cfg = self.config.get("api", {})
            self.api_server = APIServer(
                detection_engine=self.detection_engine,
                alert_manager=self.alert_manager,
                responder=self.responder,
                nids_logger=self.logger,
                host=api_cfg.get("host", "127.0.0.1"),
                port=api_cfg.get("port", 5000),
            )
            self.api_server.start()
            self.window.dashboard_page.add_system_log(
                f"API server started on {api_cfg.get('host')}:{api_cfg.get('port')}", "INFO"
            )
        except Exception as e:
            self.window.dashboard_page.add_system_log(
                f"Failed to start API: {e}", "WARNING"
            )

    def run(self):
        """Start the application event loop."""
        return self.app.exec()

    def cleanup(self):
        """Cleanup resources on exit."""
        if hasattr(self, 'traffic_generator') and self.traffic_generator.isRunning():
            self.traffic_generator.stop()
            self.traffic_generator.wait(2000)
        if self.api_server:
            self.api_server.stop()
        self.logger.log_system("Application stopped")


def main():
    """Application entry point."""
    print("=" * 60)
    print("  AI-Powered Cloud-Aware NIDS/IPS Platform")
    print("  Version 1.0.0")
    print("=" * 60)
    print()

    # Ensure data and model exist
    try:
        ensure_data_exists()
        ensure_model_exists()
    except Exception as e:
        print(f"[!] Setup error: {e}")
        traceback.print_exc()

    # Start application
    nids_app = NIDSApplication()

    try:
        exit_code = nids_app.run()
    finally:
        nids_app.cleanup()

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
