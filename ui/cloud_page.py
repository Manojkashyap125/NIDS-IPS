"""
Cloud Monitoring Page for NIDS/IPS Platform
Upload and analyze cloud infrastructure logs (AWS VPC Flow Logs).
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QTableWidget, QTableWidgetItem,
    QPushButton, QFrame, QHeaderView, QFileDialog, QTextEdit
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor

from cloud_monitor.vpc_parser import VPCFlowLogParser
from cloud_monitor.anomaly_detector import CloudAnomalyDetector


class CloudPage(QWidget):
    """Cloud monitoring page with VPC Flow Log analysis."""

    # Signal emitted when ML detects a threat in cloud logs
    cloud_threat_detected = pyqtSignal(dict)

    def __init__(self, config=None, detection_engine=None, explainer=None, explainer_page=None, parent=None):
        super().__init__(parent)
        self.config = config or {}
        self.detection_engine = detection_engine
        self.explainer = explainer
        self.explainer_page = explainer_page
        self.parser = VPCFlowLogParser()
        self.detector = CloudAnomalyDetector(
            z_threshold=self.config.get("cloud", {}).get("anomaly_z_threshold", 2.5),
            spike_multiplier=self.config.get("cloud", {}).get("traffic_spike_multiplier", 3.0),
        )
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        # Title
        title = QLabel("Cloud Monitoring")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        subtitle = QLabel("Analyze AWS VPC Flow Logs for anomalies and threats")
        subtitle.setObjectName("SubText")
        layout.addWidget(subtitle)

        # Action bar
        action_frame = QFrame()
        action_frame.setObjectName("Panel")
        action_layout = QHBoxLayout(action_frame)
        action_layout.setContentsMargins(12, 8, 12, 8)

        load_btn = QPushButton("📂 Load VPC Log File")
        load_btn.setObjectName("PrimaryButton")
        load_btn.clicked.connect(self._load_file)
        action_layout.addWidget(load_btn)

        load_sample_btn = QPushButton("📋 Load Sample Data")
        load_sample_btn.clicked.connect(self._load_sample)
        action_layout.addWidget(load_sample_btn)

        analyze_btn = QPushButton("🔍 Run Anomaly Detection")
        analyze_btn.setObjectName("PrimaryButton")
        analyze_btn.clicked.connect(self._run_analysis)
        self.analyze_btn = analyze_btn
        action_layout.addWidget(analyze_btn)

        action_layout.addStretch()

        self.status_label = QLabel("No data loaded")
        self.status_label.setObjectName("SubText")
        action_layout.addWidget(self.status_label)

        layout.addWidget(action_frame)

        # Stats cards
        stats_layout = QHBoxLayout()
        stats_layout.setSpacing(10)

        self.stat_entries = QLabel("Entries: 0")
        self.stat_entries.setStyleSheet(
            "color: #00d4ff; font-weight: 600; font-size: 14px;"
            "background-color: #14141e; border: 1px solid #1e1e32;"
            "border-radius: 6px; padding: 8px 16px;"
        )
        stats_layout.addWidget(self.stat_entries)

        self.stat_anomalies = QLabel("Anomalies: 0")
        self.stat_anomalies.setStyleSheet(
            "color: #ff4444; font-weight: 600; font-size: 14px;"
            "background-color: #14141e; border: 1px solid #1e1e32;"
            "border-radius: 6px; padding: 8px 16px;"
        )
        stats_layout.addWidget(self.stat_anomalies)

        self.stat_accepted = QLabel("Accepted: 0")
        self.stat_accepted.setStyleSheet(
            "color: #00e676; font-weight: 600; font-size: 14px;"
            "background-color: #14141e; border: 1px solid #1e1e32;"
            "border-radius: 6px; padding: 8px 16px;"
        )
        stats_layout.addWidget(self.stat_accepted)

        self.stat_rejected = QLabel("Rejected: 0")
        self.stat_rejected.setStyleSheet(
            "color: #ffaa00; font-weight: 600; font-size: 14px;"
            "background-color: #14141e; border: 1px solid #1e1e32;"
            "border-radius: 6px; padding: 8px 16px;"
        )
        stats_layout.addWidget(self.stat_rejected)

        stats_layout.addStretch()
        layout.addLayout(stats_layout)

        # Anomalies Table
        anomaly_label = QLabel("Detected Anomalies")
        anomaly_label.setObjectName("SectionTitle")
        layout.addWidget(anomaly_label)

        self.anomaly_table = QTableWidget()
        self.anomaly_table.setColumnCount(5)
        self.anomaly_table.setHorizontalHeaderLabels([
            "Severity", "Type", "Source IP", "Description", "Recommendation"
        ])
        self.anomaly_table.setAlternatingRowColors(True)
        self.anomaly_table.verticalHeader().setVisible(False)
        self.anomaly_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)

        header = self.anomaly_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(0, 80)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(1, 160)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(2, 140)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)

        layout.addWidget(self.anomaly_table)

        # Flow Log Table
        flow_label = QLabel("Flow Log Entries")
        flow_label.setObjectName("SectionTitle")
        layout.addWidget(flow_label)

        self.flow_table = QTableWidget()
        self.flow_table.setColumnCount(8)
        self.flow_table.setHorizontalHeaderLabels([
            "Time", "Source IP", "Src Port", "Dest IP",
            "Dst Port", "Protocol", "Bytes", "Action"
        ])
        self.flow_table.setAlternatingRowColors(True)
        self.flow_table.verticalHeader().setVisible(False)
        self.flow_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)

        fheader = self.flow_table.horizontalHeader()
        fheader.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)

        layout.addWidget(self.flow_table)

    def _load_file(self):
        """Open file dialog to load VPC flow log."""
        filepath, _ = QFileDialog.getOpenFileName(
            self, "Load VPC Flow Log", "", "JSON Files (*.json);;All Files (*)"
        )
        if filepath:
            self._parse_file(filepath)

    def _load_sample(self):
        """Load the sample VPC flow log."""
        import os
        sample_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "data", "sample_vpc_flow_logs.json"
        )
        if os.path.exists(sample_path):
            self._parse_file(sample_path)
        else:
            self.status_label.setText("Sample data not found. Run prepare_data.py first.")

    def _parse_file(self, filepath):
        """Parse a VPC flow log file and display entries."""
        try:
            entries = self.parser.parse_file(filepath)
            stats = self.parser.stats

            self.stat_entries.setText(f"Entries: {stats['total_entries']}")
            self.stat_accepted.setText(f"Accepted: {stats['accepted']}")
            self.stat_rejected.setText(f"Rejected: {stats['rejected']}")

            # Populate flow table
            self.flow_table.setRowCount(0)
            for entry in entries:
                row = self.flow_table.rowCount()
                self.flow_table.insertRow(row)

                data = [
                    entry.get("start_str", ""),
                    entry.get("src_ip", ""),
                    str(entry.get("src_port", "")),
                    entry.get("dst_ip", ""),
                    str(entry.get("dst_port", "")),
                    entry.get("protocol", ""),
                    f"{entry.get('bytes', 0):,}",
                    entry.get("action", ""),
                ]

                for col, text in enumerate(data):
                    item = QTableWidgetItem(text)
                    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    if col == 7:
                        if text == "REJECT":
                            item.setForeground(QColor("#ff4444"))
                        else:
                            item.setForeground(QColor("#00e676"))
                    self.flow_table.setItem(row, col, item)

            self.status_label.setText(f"Loaded {len(entries)} entries — running analysis...")

            # Auto-run anomaly detection + ML analysis
            self._run_analysis()
            self._run_ml_analysis()

        except Exception as e:
            self.status_label.setText(f"Error: {e}")

    def _run_analysis(self):
        """Run anomaly detection on loaded entries."""
        if not self.parser.entries:
            self.status_label.setText("Load data first")
            return

        anomalies = self.detector.analyze_vpc_logs(self.parser.entries)
        self.stat_anomalies.setText(f"Anomalies: {len(anomalies)}")

        # Populate anomaly table
        self.anomaly_table.setRowCount(0)
        severity_colors = {
            "CRITICAL": "#ff1744", "HIGH": "#ff4444",
            "MEDIUM": "#ffaa00", "LOW": "#00e676"
        }

        for anomaly in anomalies:
            row = self.anomaly_table.rowCount()
            self.anomaly_table.insertRow(row)

            severity = anomaly.get("severity", "LOW")
            color = QColor(severity_colors.get(severity, "#6666aa"))

            data = [
                severity,
                anomaly.get("type", ""),
                anomaly.get("source_ip", ""),
                anomaly.get("description", ""),
                anomaly.get("recommendation", ""),
            ]

            for col, text in enumerate(data):
                item = QTableWidgetItem(text)
                if col == 0:
                    item.setForeground(color)
                    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.anomaly_table.setItem(row, col, item)

        self.status_label.setText(f"Analysis complete: {len(anomalies)} anomalies found")

    def _run_ml_analysis(self):
        """Run ML detection engine on VPC log entries and feed results to Explainer."""
        if not self.detection_engine or not self.detection_engine.is_loaded:
            return
        if not self.parser.entries:
            return

        from PyQt6.QtWidgets import QApplication

        ml_threats = 0
        total = len(self.parser.entries)

        for i, entry in enumerate(self.parser.entries):
            # Keep UI responsive — process events every 10 entries
            if i % 10 == 0:
                QApplication.processEvents()
                self.status_label.setText(
                    f"ML analysis: {i}/{total} entries processed... "
                    f"({ml_threats} threats found)"
                )

            try:
                features = self._vpc_entry_to_features(entry)
                result = self.detection_engine.predict(features)

                if result.get("is_threat"):
                    ml_threats += 1
                    confidence = result.get("confidence", 0.0)
                    label = result.get("label", "Unknown")

                    # Determine severity
                    if confidence >= 0.9:
                        severity = "HIGH"
                    elif confidence >= 0.7:
                        severity = "MEDIUM"
                    else:
                        severity = "LOW"

                    # Emit alert signal so it appears in Alerts tab
                    self.cloud_threat_detected.emit({
                        "alert_type": "ML",
                        "severity": severity,
                        "source_ip": entry.get("src_ip", ""),
                        "dest_ip": entry.get("dst_ip", ""),
                        "protocol": entry.get("protocol", ""),
                        "description": f"Cloud log: {label} detected with {confidence:.1%} confidence",
                        "confidence": confidence,
                        "attack_label": label,
                    })

                    # Feed the Explainer page
                    if self.explainer and self.explainer_page:
                        explanation = self.explainer.explain(features, result)
                        event_data = {
                            "label": label,
                            "src_ip": entry.get("src_ip", ""),
                            "confidence": confidence,
                        }
                        self.explainer_page.add_event(event_data, explanation)

            except Exception as e:
                print(f"[!] ML analysis error for cloud entry: {e}")
                continue

        if ml_threats > 0:
            self.status_label.setText(
                f"Analysis complete: {len(self.detector.anomalies)} anomalies, "
                f"{ml_threats} ML threats detected"
            )
        else:
            self.status_label.setText(
                f"Analysis complete: {len(self.detector.anomalies)} anomalies, "
                f"no ML threats in {total} entries"
            )

    def _vpc_entry_to_features(self, entry):
        """Convert a VPC flow log entry to the ML feature dictionary."""
        duration_s = max(entry.get("duration", 1), 1)
        duration_us = duration_s * 1_000_000  # microseconds
        packets = max(entry.get("packets", 1), 1)
        total_bytes = entry.get("bytes", 0)
        bytes_per_sec = total_bytes / duration_s if duration_s > 0 else 0
        packets_per_sec = packets / duration_s if duration_s > 0 else 0
        avg_pkt_len = total_bytes / packets if packets > 0 else 0
        is_rejected = 1 if entry.get("action") == "REJECT" else 0

        # Heuristic: high dst_port variety is scan-like → proxy via SYN count
        syn_heuristic = 1 if entry.get("dst_port", 0) > 1024 else 0

        return {
            "Flow Duration": duration_us,
            "Total Fwd Packets": packets,
            "Total Backward Packets": 0,
            "Total Length of Fwd Packets": total_bytes,
            "Total Length of Bwd Packets": 0,
            "Fwd Packet Length Mean": avg_pkt_len,
            "Bwd Packet Length Mean": 0,
            "Flow Bytes/s": bytes_per_sec,
            "Flow Packets/s": packets_per_sec,
            "Flow IAT Mean": duration_us / packets if packets > 1 else duration_us,
            "Flow IAT Std": 0,
            "Fwd IAT Mean": duration_us / packets if packets > 1 else duration_us,
            "Bwd IAT Mean": 0,
            "SYN Flag Count": syn_heuristic,
            "FIN Flag Count": 0,
            "RST Flag Count": is_rejected,
            "PSH Flag Count": 0,
            "ACK Flag Count": 1 - is_rejected,
            "Packet Length Mean": avg_pkt_len,
            "Packet Length Std": 0,
            "Packet Length Variance": 0,
            "Down/Up Ratio": 0,
            "Init_Win_bytes_forward": 65535,
            "Init_Win_bytes_backward": 0,
            "act_data_pkt_fwd": packets,
            "min_seg_size_forward": 20,
        }
