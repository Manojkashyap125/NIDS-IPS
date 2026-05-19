"""
Settings Page for NIDS/IPS Platform
Configuration UI for detection thresholds, features, and network settings.
"""

import json
import os
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QGroupBox,
    QCheckBox, QDoubleSpinBox, QSpinBox, QComboBox, QPushButton,
    QLineEdit, QFormLayout, QScrollArea, QMessageBox
)
from PyQt6.QtCore import Qt, pyqtSignal


class SettingsPage(QWidget):
    """Application settings and configuration page."""

    settings_changed = pyqtSignal(dict)

    def __init__(self, config=None, config_path=None, parent=None):
        super().__init__(parent)
        self.config = config or {}
        self.config_path = config_path
        self._setup_ui()
        self._load_from_config()

    def _setup_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(20, 16, 20, 16)
        main_layout.setSpacing(12)

        # Title
        title = QLabel("Settings")
        title.setObjectName("PageTitle")
        main_layout.addWidget(title)

        subtitle = QLabel("Configure detection, capture, and response parameters")
        subtitle.setObjectName("SubText")
        main_layout.addWidget(subtitle)

        # Scroll area for settings groups
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; }")

        scroll_widget = QWidget()
        scroll_layout = QVBoxLayout(scroll_widget)
        scroll_layout.setSpacing(16)

        # === Detection Settings ===
        detect_group = QGroupBox("Detection Engine")
        detect_layout = QFormLayout()
        detect_layout.setSpacing(10)

        self.enable_ml = QCheckBox("Enable ML Detection")
        detect_layout.addRow(self.enable_ml)

        self.enable_rules = QCheckBox("Enable Rule-Based Detection")
        detect_layout.addRow(self.enable_rules)

        self.confidence_threshold = QDoubleSpinBox()
        self.confidence_threshold.setRange(0.0, 1.0)
        self.confidence_threshold.setSingleStep(0.05)
        self.confidence_threshold.setDecimals(2)
        detect_layout.addRow("Confidence Threshold:", self.confidence_threshold)

        self.alert_threshold_high = QDoubleSpinBox()
        self.alert_threshold_high.setRange(0.0, 1.0)
        self.alert_threshold_high.setSingleStep(0.05)
        self.alert_threshold_high.setDecimals(2)
        detect_layout.addRow("High Alert Threshold:", self.alert_threshold_high)

        self.alert_threshold_medium = QDoubleSpinBox()
        self.alert_threshold_medium.setRange(0.0, 1.0)
        self.alert_threshold_medium.setSingleStep(0.05)
        self.alert_threshold_medium.setDecimals(2)
        detect_layout.addRow("Medium Alert Threshold:", self.alert_threshold_medium)

        self.max_alerts_min = QSpinBox()
        self.max_alerts_min.setRange(1, 10000)
        detect_layout.addRow("Max Alerts/Minute:", self.max_alerts_min)

        detect_group.setLayout(detect_layout)
        scroll_layout.addWidget(detect_group)

        # === Capture Settings ===
        capture_group = QGroupBox("Packet Capture")
        capture_layout = QFormLayout()
        capture_layout.setSpacing(10)

        self.demo_mode = QCheckBox("Demo Mode (simulated traffic)")
        capture_layout.addRow(self.demo_mode)

        self.enable_live = QCheckBox("Enable Live Capture")
        capture_layout.addRow(self.enable_live)

        self.interface_combo = QComboBox()
        self.interface_combo.addItem("auto")
        capture_layout.addRow("Network Interface:", self.interface_combo)

        self.bpf_filter = QLineEdit()
        self.bpf_filter.setPlaceholderText("e.g., ip, tcp port 80")
        capture_layout.addRow("BPF Filter:", self.bpf_filter)

        self.flow_timeout = QSpinBox()
        self.flow_timeout.setRange(5, 300)
        self.flow_timeout.setSuffix(" seconds")
        capture_layout.addRow("Flow Timeout:", self.flow_timeout)

        self.demo_rate = QSpinBox()
        self.demo_rate.setRange(1, 100)
        self.demo_rate.setSuffix(" pkt/s")
        capture_layout.addRow("Demo Traffic Rate:", self.demo_rate)

        capture_group.setLayout(capture_layout)
        scroll_layout.addWidget(capture_group)

        # === Response Settings ===
        response_group = QGroupBox("Response Engine (IPS)")
        response_layout = QFormLayout()
        response_layout.setSpacing(10)

        self.auto_block = QCheckBox("Auto-Block Threatening IPs")
        response_layout.addRow(self.auto_block)

        self.auto_block_threshold = QDoubleSpinBox()
        self.auto_block_threshold.setRange(0.5, 1.0)
        self.auto_block_threshold.setSingleStep(0.05)
        self.auto_block_threshold.setDecimals(2)
        response_layout.addRow("Auto-Block Threshold:", self.auto_block_threshold)

        self.max_blocked = QSpinBox()
        self.max_blocked.setRange(10, 10000)
        response_layout.addRow("Max Blocked IPs:", self.max_blocked)

        response_group.setLayout(response_layout)
        scroll_layout.addWidget(response_group)

        # === Cloud Settings ===
        cloud_group = QGroupBox("Cloud Monitoring")
        cloud_layout = QFormLayout()
        cloud_layout.setSpacing(10)

        self.enable_cloud = QCheckBox("Enable Cloud Monitoring")
        cloud_layout.addRow(self.enable_cloud)

        self.z_threshold = QDoubleSpinBox()
        self.z_threshold.setRange(1.0, 5.0)
        self.z_threshold.setSingleStep(0.1)
        self.z_threshold.setDecimals(1)
        cloud_layout.addRow("Anomaly Z-Score Threshold:", self.z_threshold)

        self.spike_multiplier = QDoubleSpinBox()
        self.spike_multiplier.setRange(1.5, 10.0)
        self.spike_multiplier.setSingleStep(0.5)
        self.spike_multiplier.setDecimals(1)
        cloud_layout.addRow("Traffic Spike Multiplier:", self.spike_multiplier)

        cloud_group.setLayout(cloud_layout)
        scroll_layout.addWidget(cloud_group)

        # === API Settings ===
        api_group = QGroupBox("REST API")
        api_layout = QFormLayout()
        api_layout.setSpacing(10)

        self.enable_api = QCheckBox("Enable REST API")
        api_layout.addRow(self.enable_api)

        self.api_host = QLineEdit()
        api_layout.addRow("Host:", self.api_host)

        self.api_port = QSpinBox()
        self.api_port.setRange(1000, 65535)
        api_layout.addRow("Port:", self.api_port)

        api_group.setLayout(api_layout)
        scroll_layout.addWidget(api_group)

        # === UI Settings ===
        ui_group = QGroupBox("User Interface")
        ui_layout = QFormLayout()
        ui_layout.setSpacing(10)

        self.refresh_rate = QSpinBox()
        self.refresh_rate.setRange(100, 5000)
        self.refresh_rate.setSuffix(" ms")
        ui_layout.addRow("UI Refresh Rate:", self.refresh_rate)

        self.max_table_rows = QSpinBox()
        self.max_table_rows.setRange(100, 50000)
        ui_layout.addRow("Max Table Rows:", self.max_table_rows)

        ui_group.setLayout(ui_layout)
        scroll_layout.addWidget(ui_group)

        scroll_layout.addStretch()
        scroll.setWidget(scroll_widget)
        main_layout.addWidget(scroll)

        # Buttons
        btn_layout = QHBoxLayout()
        btn_layout.addStretch()

        reset_btn = QPushButton("Reset to Defaults")
        reset_btn.clicked.connect(self._reset_defaults)
        btn_layout.addWidget(reset_btn)

        save_btn = QPushButton("💾 Save Settings")
        save_btn.setObjectName("PrimaryButton")
        save_btn.clicked.connect(self._save_settings)
        btn_layout.addWidget(save_btn)

        main_layout.addLayout(btn_layout)

    def _load_from_config(self):
        """Load current config values into UI widgets."""
        detection = self.config.get("detection", {})
        self.enable_ml.setChecked(detection.get("enable_ml_detection", True))
        self.enable_rules.setChecked(detection.get("enable_rule_detection", True))
        self.confidence_threshold.setValue(detection.get("confidence_threshold", 0.7))
        self.alert_threshold_high.setValue(detection.get("alert_threshold_high", 0.9))
        self.alert_threshold_medium.setValue(detection.get("alert_threshold_medium", 0.7))
        self.max_alerts_min.setValue(detection.get("max_alerts_per_minute", 100))

        capture = self.config.get("capture", {})
        self.demo_mode.setChecked(self.config.get("app", {}).get("demo_mode", True))
        self.enable_live.setChecked(capture.get("enable_live_capture", False))
        self.bpf_filter.setText(capture.get("bpf_filter", "ip"))
        self.flow_timeout.setValue(capture.get("flow_timeout_seconds", 30))
        self.demo_rate.setValue(5)

        response = self.config.get("response", {})
        self.auto_block.setChecked(response.get("auto_block_enabled", False))
        self.auto_block_threshold.setValue(response.get("auto_block_threshold", 0.95))
        self.max_blocked.setValue(response.get("max_blocked_ips", 500))

        cloud = self.config.get("cloud", {})
        self.enable_cloud.setChecked(cloud.get("enable_cloud_monitor", True))
        self.z_threshold.setValue(cloud.get("anomaly_z_threshold", 2.5))
        self.spike_multiplier.setValue(cloud.get("traffic_spike_multiplier", 3.0))

        api = self.config.get("api", {})
        self.enable_api.setChecked(api.get("enabled", False))
        self.api_host.setText(api.get("host", "127.0.0.1"))
        self.api_port.setValue(api.get("port", 5000))

        ui = self.config.get("ui", {})
        self.refresh_rate.setValue(ui.get("refresh_rate_ms", 1000))
        self.max_table_rows.setValue(ui.get("max_table_rows", 5000))

    def _save_settings(self):
        """Save settings to config file."""
        self.config.setdefault("app", {})["demo_mode"] = self.demo_mode.isChecked()

        self.config["detection"] = {
            "enable_ml_detection": self.enable_ml.isChecked(),
            "enable_rule_detection": self.enable_rules.isChecked(),
            "confidence_threshold": self.confidence_threshold.value(),
            "alert_threshold_high": self.alert_threshold_high.value(),
            "alert_threshold_medium": self.alert_threshold_medium.value(),
            "max_alerts_per_minute": self.max_alerts_min.value(),
            "model_path": self.config.get("detection", {}).get("model_path", "models/trained_model.joblib"),
            "scaler_path": self.config.get("detection", {}).get("scaler_path", "models/scaler.joblib"),
            "label_encoder_path": self.config.get("detection", {}).get("label_encoder_path", "models/label_encoder.joblib"),
        }

        self.config["capture"] = {
            "enable_live_capture": self.enable_live.isChecked(),
            "interface": self.interface_combo.currentText(),
            "bpf_filter": self.bpf_filter.text(),
            "flow_timeout_seconds": self.flow_timeout.value(),
            "max_packets_in_memory": self.config.get("capture", {}).get("max_packets_in_memory", 10000),
        }

        self.config["response"] = {
            "auto_block_enabled": self.auto_block.isChecked(),
            "auto_block_threshold": self.auto_block_threshold.value(),
            "max_blocked_ips": self.max_blocked.value(),
            "blocked_ips_file": self.config.get("response", {}).get("blocked_ips_file", "logs/blocked_ips.json"),
        }

        self.config["cloud"] = {
            "enable_cloud_monitor": self.enable_cloud.isChecked(),
            "anomaly_z_threshold": self.z_threshold.value(),
            "traffic_spike_multiplier": self.spike_multiplier.value(),
            "vpc_log_path": self.config.get("cloud", {}).get("vpc_log_path", "data/sample_vpc_flow_logs.json"),
        }

        self.config["api"] = {
            "enabled": self.enable_api.isChecked(),
            "host": self.api_host.text(),
            "port": self.api_port.value(),
            "cors_enabled": True,
        }

        self.config["ui"] = {
            "theme": "dark",
            "refresh_rate_ms": self.refresh_rate.value(),
            "max_table_rows": self.max_table_rows.value(),
            "show_system_tray": True,
        }

        if self.config_path:
            try:
                with open(self.config_path, "w") as f:
                    json.dump(self.config, f, indent=4)
                QMessageBox.information(self, "Settings Saved",
                                        "Settings saved successfully.\nSome changes require a restart.")
            except Exception as e:
                QMessageBox.warning(self, "Error", f"Failed to save: {e}")

        self.settings_changed.emit(self.config)

    def _reset_defaults(self):
        """Reset to default configuration."""
        defaults_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "config.json"
        )
        try:
            with open(defaults_path, "r") as f:
                self.config = json.load(f)
            self._load_from_config()
            QMessageBox.information(self, "Reset", "Settings reset to defaults.")
        except Exception as e:
            QMessageBox.warning(self, "Error", f"Failed to reset: {e}")
