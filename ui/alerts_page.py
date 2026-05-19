"""
Alerts Page for NIDS/IPS Platform
Displays and manages security alerts with filtering and export.
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QTableWidget, QTableWidgetItem,
    QComboBox, QPushButton, QFrame, QHeaderView, QTextEdit, QSplitter
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor
import time


class AlertsPage(QWidget):
    """Security alerts management page."""

    export_json_requested = pyqtSignal()
    export_csv_requested = pyqtSignal()
    acknowledge_requested = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._alerts_data = []
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        # Title
        title = QLabel("Security Alerts")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        subtitle = QLabel("Monitor, investigate, and manage security alerts")
        subtitle.setObjectName("SubText")
        layout.addWidget(subtitle)

        # Stats bar
        stats_frame = QFrame()
        stats_frame.setObjectName("Panel")
        stats_layout = QHBoxLayout(stats_frame)
        stats_layout.setContentsMargins(16, 10, 16, 10)

        self.total_label = QLabel("Total: 0")
        self.total_label.setStyleSheet("color: #c0c0e0; font-weight: 600;")
        stats_layout.addWidget(self.total_label)

        self.high_label = QLabel("🔴 High: 0")
        self.high_label.setStyleSheet("color: #ff4444; font-weight: 600;")
        stats_layout.addWidget(self.high_label)

        self.medium_label = QLabel("🟡 Medium: 0")
        self.medium_label.setStyleSheet("color: #ffaa00; font-weight: 600;")
        stats_layout.addWidget(self.medium_label)

        self.low_label = QLabel("🟢 Low: 0")
        self.low_label.setStyleSheet("color: #00e676; font-weight: 600;")
        stats_layout.addWidget(self.low_label)

        stats_layout.addStretch()

        # Filters
        self.severity_filter = QComboBox()
        self.severity_filter.addItems(["All Severities", "HIGH", "MEDIUM", "LOW"])
        self.severity_filter.currentTextChanged.connect(self._apply_filter)
        self.severity_filter.setFixedWidth(130)
        stats_layout.addWidget(self.severity_filter)

        ack_btn = QPushButton("✓ Acknowledge")
        ack_btn.clicked.connect(self._acknowledge_selected)
        stats_layout.addWidget(ack_btn)

        export_json_btn = QPushButton("📄 JSON")
        export_json_btn.clicked.connect(self.export_json_requested.emit)
        stats_layout.addWidget(export_json_btn)

        export_csv_btn = QPushButton("📊 CSV")
        export_csv_btn.clicked.connect(self.export_csv_requested.emit)
        stats_layout.addWidget(export_csv_btn)

        clear_btn = QPushButton("🗑 Clear All")
        clear_btn.setObjectName("DangerButton")
        clear_btn.clicked.connect(self.clear_alerts)
        stats_layout.addWidget(clear_btn)

        layout.addWidget(stats_frame)

        # Splitter: table + detail panel
        splitter = QSplitter(Qt.Orientation.Vertical)

        # Alert Table
        self.table = QTableWidget()
        self.table.setColumnCount(8)
        self.table.setHorizontalHeaderLabels([
            "Time", "Alert ID", "Severity", "Attack Type",
            "Source IP", "Dest IP", "Confidence", "Status"
        ])
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.currentCellChanged.connect(lambda row, col, prev_row, prev_col: self._show_detail(row))

        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(0, 90)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(1, 100)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(2, 80)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(3, 110)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(6, 90)
        header.setSectionResizeMode(7, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(7, 80)

        splitter.addWidget(self.table)

        # Detail Panel
        detail_frame = QFrame()
        detail_frame.setObjectName("Panel")
        detail_layout = QVBoxLayout(detail_frame)
        detail_layout.setContentsMargins(12, 10, 12, 10)

        detail_title = QLabel("Alert Details")
        detail_title.setObjectName("SectionTitle")
        detail_layout.addWidget(detail_title)

        self.detail_text = QTextEdit()
        self.detail_text.setReadOnly(True)
        self.detail_text.setStyleSheet("""
            QTextEdit {
                background-color: #0a0a12;
                border: 1px solid #1a1a2c;
                border-radius: 6px;
                padding: 8px;
                color: #c0c0d0;
                font-family: "Cascadia Code", "Consolas", monospace;
                font-size: 12px;
            }
        """)
        detail_layout.addWidget(self.detail_text)
        detail_frame.setMaximumHeight(200)

        splitter.addWidget(detail_frame)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)

        layout.addWidget(splitter)

    def add_alert(self, alert_dict):
        """Add a new alert to the table."""
        self._alerts_data.append(alert_dict)

        row = self.table.rowCount()
        self.table.insertRow(row)

        severity = alert_dict.get("severity", "LOW")
        severity_colors = {
            "HIGH": "#ff4444", "MEDIUM": "#ffaa00",
            "LOW": "#00e676", "CRITICAL": "#ff1744"
        }
        color = QColor(severity_colors.get(severity, "#6666aa"))

        ts = alert_dict.get("timestamp_str", "")
        if not ts:
            ts = time.strftime("%H:%M:%S", time.localtime(alert_dict.get("timestamp", time.time())))

        items_data = [
            ts,
            alert_dict.get("alert_id", ""),
            severity,
            alert_dict.get("attack_label", "Unknown"),
            alert_dict.get("source_ip", ""),
            alert_dict.get("dest_ip", ""),
            f"{alert_dict.get('confidence', 0):.0%}",
            "ACK" if alert_dict.get("acknowledged") else "NEW",
        ]

        for col, text in enumerate(items_data):
            item = QTableWidgetItem(text)
            item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            if col == 2:  # Severity column
                item.setForeground(color)
            elif col == 7:  # Status
                if text == "NEW":
                    item.setForeground(QColor("#ff4444"))
                else:
                    item.setForeground(QColor("#00e676"))

            self.table.setItem(row, col, item)

        self.table.scrollToBottom()
        self._update_stats()

    def _show_detail(self, row):
        """Show detailed information for the selected alert."""
        if row < 0 or row >= len(self._alerts_data):
            return

        alert = self._alerts_data[row]
        detail = (
            f"Alert ID:     {alert.get('alert_id', 'N/A')}\n"
            f"Timestamp:    {alert.get('timestamp_str', 'N/A')}\n"
            f"Severity:     {alert.get('severity', 'N/A')}\n"
            f"Attack Type:  {alert.get('attack_label', 'N/A')}\n"
            f"Description:  {alert.get('description', 'N/A')}\n"
            f"Source IP:    {alert.get('source_ip', 'N/A')}\n"
            f"Dest IP:      {alert.get('dest_ip', 'N/A')}\n"
            f"Protocol:     {alert.get('protocol', 'N/A')}\n"
            f"Confidence:   {alert.get('confidence', 0):.1%}\n"
            f"Type:         {alert.get('alert_type', 'N/A')}\n"
            f"Rule ID:      {alert.get('rule_id', 'N/A')}\n"
            f"Acknowledged: {alert.get('acknowledged', False)}\n"
        )
        self.detail_text.setPlainText(detail)

    def _acknowledge_selected(self):
        """Acknowledge the selected alert."""
        row = self.table.currentRow()
        if row < 0 or row >= len(self._alerts_data):
            return

        alert_id = self._alerts_data[row].get("alert_id")
        if alert_id:
            self._alerts_data[row]["acknowledged"] = True
            status_item = self.table.item(row, 7)
            if status_item:
                status_item.setText("ACK")
                status_item.setForeground(QColor("#00e676"))
            self.acknowledge_requested.emit(alert_id)

    def _apply_filter(self):
        """Filter alerts by severity."""
        severity = self.severity_filter.currentText()
        for row in range(self.table.rowCount()):
            if severity == "All Severities":
                self.table.setRowHidden(row, False)
            else:
                sev_item = self.table.item(row, 2)
                if sev_item:
                    self.table.setRowHidden(row, sev_item.text() != severity)

    def _update_stats(self):
        """Update the stats labels."""
        total = len(self._alerts_data)
        high = sum(1 for a in self._alerts_data if a.get("severity") == "HIGH")
        medium = sum(1 for a in self._alerts_data if a.get("severity") == "MEDIUM")
        low = sum(1 for a in self._alerts_data if a.get("severity") == "LOW")

        self.total_label.setText(f"Total: {total}")
        self.high_label.setText(f"🔴 High: {high}")
        self.medium_label.setText(f"🟡 Medium: {medium}")
        self.low_label.setText(f"🟢 Low: {low}")

    def clear_alerts(self):
        """Clear all alerts."""
        self.table.setRowCount(0)
        self._alerts_data.clear()
        self.detail_text.clear()
        self._update_stats()
