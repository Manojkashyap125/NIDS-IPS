"""
Dashboard Page for NIDS/IPS Platform
Main overview with stat cards, threat gauge, traffic chart, and live threat list.

Layout (top → bottom):
  1. Title + subtitle          (fixed)
  2. Stat cards row            (fixed height)
  3. Gauge + chart row         (fixed height)
  4. Threat feed + system log  (fixed height, internal scroll)

The outer page is wrapped in a QScrollArea so nothing is ever hidden if the
window is smaller than the content.
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QScrollArea, QSizePolicy
)
from PyQt6.QtCore import Qt
from ui.widgets.stat_card import StatCard
from ui.widgets.threat_gauge import ThreatGauge
from ui.widgets.traffic_chart import TrafficChart
from ui.widgets.log_viewer import LogViewer


class DashboardPage(QWidget):
    """Main dashboard page with overview metrics and live data."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._setup_ui()
        self._threat_level = 0
        self._total_packets = 0
        self._total_threats = 0
        self._packets_per_sec = 0
        self._threats_per_sec = 0

    # ─────────────────────────────────────────────────────────────
    # UI Construction
    # ─────────────────────────────────────────────────────────────

    def _setup_ui(self):
        # ── Outer: scroll area fills the whole tab ──────────────
        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(0, 0, 0, 0)
        outer_layout.setSpacing(0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        outer_layout.addWidget(scroll)

        # ── Inner content widget ────────────────────────────────
        content = QWidget()
        content.setObjectName("DashboardContent")
        scroll.setWidget(content)

        main_layout = QVBoxLayout(content)
        main_layout.setContentsMargins(20, 16, 20, 16)
        main_layout.setSpacing(14)

        # ── 1. Page header ──────────────────────────────────────
        title = QLabel("Dashboard")
        title.setObjectName("PageTitle")
        main_layout.addWidget(title)

        subtitle = QLabel("Real-time network security overview")
        subtitle.setObjectName("SubText")
        main_layout.addWidget(subtitle)

        # ── 2. Stat cards ───────────────────────────────────────
        cards_layout = QHBoxLayout()
        cards_layout.setSpacing(12)

        self.card_packets = StatCard(
            "Total Packets", "0", "📦", "#00d4ff", card_type="normal")
        self.card_threats = StatCard(
            "Threats Detected", "0", "⚠", "#ff4444", card_type="critical")
        self.card_alerts = StatCard(
            "Active Alerts", "0", "🔔", "#ffaa00", card_type="warning")
        self.card_blocked = StatCard(
            "Blocked IPs", "0", "🛡", "#00e676", card_type="normal")

        for card in (self.card_packets, self.card_threats,
                     self.card_alerts, self.card_blocked):
            cards_layout.addWidget(card)

        main_layout.addLayout(cards_layout)

        # ── 3. Middle row: Threat Gauge + Traffic Chart ─────────
        middle_layout = QHBoxLayout()
        middle_layout.setSpacing(14)

        # Threat Gauge panel (fixed width)
        gauge_panel = QFrame()
        gauge_panel.setObjectName("Panel")
        gauge_panel.setFixedWidth(260)
        gauge_panel.setMinimumHeight(270)
        gauge_layout = QVBoxLayout(gauge_panel)
        gauge_layout.setContentsMargins(12, 12, 12, 12)
        gauge_layout.setSpacing(4)

        gauge_title = QLabel("Threat Level")
        gauge_title.setObjectName("SectionTitle")
        gauge_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        gauge_layout.addWidget(gauge_title)

        self.threat_gauge = ThreatGauge()
        self.threat_gauge.setMinimumSize(210, 210)
        self.threat_gauge.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        gauge_layout.addWidget(self.threat_gauge, alignment=Qt.AlignmentFlag.AlignCenter)

        middle_layout.addWidget(gauge_panel)

        # Traffic chart (stretches to fill remaining width)
        self.traffic_chart = TrafficChart(title="Network Traffic (packets/sec)")
        self.traffic_chart.setMinimumHeight(270)
        middle_layout.addWidget(self.traffic_chart, stretch=1)

        main_layout.addLayout(middle_layout)

        # ── 4. Bottom row: Live Threat Feed + System Activity ───
        bottom_layout = QHBoxLayout()
        bottom_layout.setSpacing(14)

        # Live Threat Feed panel
        threat_panel = QFrame()
        threat_panel.setObjectName("Panel")
        threat_panel.setMinimumHeight(220)
        threat_panel.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        threat_layout = QVBoxLayout(threat_panel)
        threat_layout.setContentsMargins(12, 10, 12, 10)
        threat_layout.setSpacing(6)

        # Feed header with scroll hint badge
        feed_header = QHBoxLayout()
        threat_title = QLabel("Live Threat Feed")
        threat_title.setObjectName("SectionTitle")
        feed_header.addWidget(threat_title)
        feed_header.addStretch()

        scroll_hint = QLabel("↕ scroll")
        scroll_hint.setStyleSheet(
            "color: #555570; font-size: 10px; padding: 2px 6px; "
            "border: 1px solid #2e2e3e; border-radius: 3px;"
        )
        feed_header.addWidget(scroll_hint)
        threat_layout.addLayout(feed_header)

        # Scrollable threat list
        self.threat_scroll = QScrollArea()
        self.threat_scroll.setWidgetResizable(True)
        self.threat_scroll.setStyleSheet(
            "QScrollArea { border: none; background: transparent; }"
        )

        self.threat_list_widget = QWidget()
        self.threat_list_layout = QVBoxLayout(self.threat_list_widget)
        self.threat_list_layout.setContentsMargins(0, 0, 0, 0)
        self.threat_list_layout.setSpacing(4)
        self.threat_list_layout.addStretch()

        self.threat_scroll.setWidget(self.threat_list_widget)
        threat_layout.addWidget(self.threat_scroll)

        bottom_layout.addWidget(threat_panel, stretch=1)

        # System Activity log
        self.system_log = LogViewer(title="System Activity")
        self.system_log.setMinimumHeight(220)
        self.system_log.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        bottom_layout.addWidget(self.system_log, stretch=1)

        main_layout.addLayout(bottom_layout)

        # Push everything upward; no bottom stretch so cards don't grow weird
        main_layout.addStretch(1)

    # ─────────────────────────────────────────────────────────────
    # Public update API
    # ─────────────────────────────────────────────────────────────

    def update_stats(self, total_packets, total_threats, active_alerts, blocked_ips):
        """Update the stat cards."""
        self.card_packets.set_value(f"{total_packets:,}")
        self.card_threats.set_value(f"{total_threats:,}")
        self.card_alerts.set_value(f"{active_alerts:,}")
        self.card_blocked.set_value(f"{blocked_ips:,}")

    def update_threat_level(self, level):
        """Update the threat gauge (0–100)."""
        self.threat_gauge.set_value(level)
        self._threat_level = level

    def update_chart(self, packets_per_sec, threats_per_sec=0):
        """Add data point to the traffic chart."""
        self.traffic_chart.add_data_point(packets_per_sec, threats_per_sec)

    def add_threat_entry(self, label, src_ip, confidence, severity):
        """Add a new entry to the live threat feed."""
        colors = {
            "HIGH": "#ff4444", "MEDIUM": "#ffaa00",
            "LOW": "#4ec94e", "CRITICAL": "#ff1744"
        }
        color = colors.get(severity, "#969696")

        entry = QLabel(
            f'<span style="color:{color};font-weight:bold;">[{severity}]</span> '
            f'<span style="color:#ffffff;">{label}</span> '
            f'<span style="color:#969696;">from {src_ip}</span> '
            f'<span style="color:{color};font-weight:bold;">{confidence:.0%}</span>'
        )
        entry.setStyleSheet(
            f"background-color:#252526; border-left:3px solid {color}; "
            f"border-radius:3px; padding:5px 8px; font-size:11px;"
        )
        entry.setWordWrap(True)

        self.threat_list_layout.insertWidget(
            self.threat_list_layout.count() - 1, entry
        )

        # Keep at most 50 entries
        while self.threat_list_layout.count() > 51:
            item = self.threat_list_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        # Auto-scroll threat feed to bottom
        self.threat_scroll.verticalScrollBar().setValue(
            self.threat_scroll.verticalScrollBar().maximum()
        )

    def add_system_log(self, message, level="INFO"):
        """Add an entry to the system log."""
        self.system_log.add_log(message, level)
