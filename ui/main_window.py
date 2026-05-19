"""
Main Window for NIDS/IPS Platform — Wireshark-Style
Toolbar + Display Filter + Tabbed Views (Packet Inspector, Dashboard, Alerts, Cloud, XAI, Settings)
"""

from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QTabWidget, QFrame, QStatusBar, QMenuBar, QMenu, QMessageBox,
    QFileDialog, QApplication, QToolBar, QLineEdit, QComboBox, QSizePolicy
)
from PyQt6.QtCore import Qt, QTimer, QSize, pyqtSignal
import itertools
from PyQt6.QtGui import QAction, QFont, QIcon, QKeySequence

from ui.packet_inspector import PacketInspector
from ui.dashboard_page import DashboardPage
from ui.alerts_page import AlertsPage
from ui.cloud_page import CloudPage
from ui.explainer_page import ExplainerPage
from ui.settings_page import SettingsPage


class MainWindow(QMainWindow):
    """Main window with Wireshark-style layout."""

    capture_start_requested = pyqtSignal()
    capture_stop_requested = pyqtSignal()
    capture_restart_requested = pyqtSignal()
    capture_mode_changed = pyqtSignal(bool)

    def __init__(self, config=None, config_path=None, detection_engine=None, explainer=None, parent=None):
        super().__init__(parent)
        self.config = config or {}
        self.config_path = config_path
        self.detection_engine = detection_engine
        self.explainer = explainer
        self._capture_active = False

        self.setWindowTitle("AI-Powered NIDS/IPS Platform")
        self.setMinimumSize(1280, 800)
        self.resize(1500, 920)

        self._setup_menu_bar()
        self._setup_toolbar()
        self._setup_display_filter()
        self._setup_central_widget()
        self._setup_status_bar()

    # ═══════════════════════════════════════════════════════════
    # MENU BAR (Wireshark-style)
    # ═══════════════════════════════════════════════════════════

    def _setup_menu_bar(self):
        menubar = self.menuBar()

        # ── File ──
        file_menu = menubar.addMenu("&File")

        export_json = QAction("Export Alerts as JSON...", self)
        export_json.setShortcut(QKeySequence("Ctrl+Shift+J"))
        export_json.triggered.connect(self._export_json)
        file_menu.addAction(export_json)

        export_csv = QAction("Export Alerts as CSV...", self)
        export_csv.setShortcut(QKeySequence("Ctrl+Shift+E"))
        export_csv.triggered.connect(self._export_csv)
        file_menu.addAction(export_csv)

        file_menu.addSeparator()

        exit_action = QAction("Quit", self)
        exit_action.setShortcut(QKeySequence("Ctrl+Q"))
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)

        # ── Edit ──
        edit_menu = menubar.addMenu("&Edit")

        clear_packets = QAction("Clear Packet List", self)
        clear_packets.setShortcut(QKeySequence("Ctrl+Shift+C"))
        clear_packets.triggered.connect(self._clear_packets)
        edit_menu.addAction(clear_packets)

        edit_menu.addSeparator()

        prefs_action = QAction("Preferences...", self)
        prefs_action.triggered.connect(lambda: self.tabs.setCurrentIndex(5))
        edit_menu.addAction(prefs_action)

        # ── View ──
        view_menu = menubar.addMenu("&View")
        views = [
            ("Packet Inspector", 0, "Ctrl+1"),
            ("Dashboard", 1, "Ctrl+2"),
            ("Alerts", 2, "Ctrl+3"),
            ("Cloud Monitor", 3, "Ctrl+4"),
            ("Explainable AI", 4, "Ctrl+5"),
            ("Settings", 5, "Ctrl+6"),
        ]
        for name, idx, shortcut in views:
            action = QAction(name, self)
            action.setShortcut(QKeySequence(shortcut))
            action.triggered.connect(lambda checked, i=idx: self.tabs.setCurrentIndex(i))
            view_menu.addAction(action)

        # ── Capture ──
        capture_menu = menubar.addMenu("&Capture")

        self.start_capture_action = QAction("Start Capture", self)
        self.start_capture_action.setShortcut(QKeySequence("Ctrl+E"))
        self.start_capture_action.triggered.connect(self._toggle_capture)
        capture_menu.addAction(self.start_capture_action)

        restart_action = QAction("Restart Capture", self)
        restart_action.setShortcut(QKeySequence("Ctrl+R"))
        restart_action.triggered.connect(self._restart_capture)
        capture_menu.addAction(restart_action)

        capture_menu.addSeparator()

        demo_action = QAction("Switch to Demo Mode", self)
        demo_action.triggered.connect(lambda: self._set_capture_mode(True))
        capture_menu.addAction(demo_action)

        live_action = QAction("Switch to Live Mode", self)
        live_action.triggered.connect(lambda: self._set_capture_mode(False))
        capture_menu.addAction(live_action)

        # ── Analyze ──
        analyze_menu = menubar.addMenu("&Analyze")

        apply_filter_action = QAction("Apply Display Filter", self)
        apply_filter_action.setShortcut(QKeySequence("Ctrl+Shift+F"))
        apply_filter_action.triggered.connect(self._apply_display_filter)
        analyze_menu.addAction(apply_filter_action)

        clear_filter_action = QAction("Clear Display Filter", self)
        clear_filter_action.triggered.connect(self._clear_display_filter)
        analyze_menu.addAction(clear_filter_action)

        analyze_menu.addSeparator()

        retrain_action = QAction("Retrain ML Model...", self)
        retrain_action.triggered.connect(self._retrain_model)
        analyze_menu.addAction(retrain_action)

        # ── Statistics ──
        stats_menu = menubar.addMenu("&Statistics")

        summary_action = QAction("Capture Summary", self)
        summary_action.triggered.connect(self._show_summary)
        stats_menu.addAction(summary_action)

        # ── Help ──
        help_menu = menubar.addMenu("&Help")

        about_action = QAction("About AI NIDS/IPS...", self)
        about_action.triggered.connect(self._show_about)
        help_menu.addAction(about_action)

        filter_help = QAction("Display Filter Reference", self)
        filter_help.triggered.connect(self._show_filter_help)
        help_menu.addAction(filter_help)

    # ═══════════════════════════════════════════════════════════
    # TOOLBAR (Wireshark capture controls)
    # ═══════════════════════════════════════════════════════════

    def _setup_toolbar(self):
        toolbar = QToolBar("Capture Controls")
        toolbar.setMovable(False)
        toolbar.setIconSize(QSize(20, 20))
        self.addToolBar(toolbar)

        # ── Animated border cycle for active capture ──────────
        self._capture_border_colors = itertools.cycle(
            ["#4ec94e", "#2ea82e", "#1a7a1a", "#2ea82e"]
        )
        self._capture_anim_timer = QTimer(self)
        self._capture_anim_timer.setInterval(350)
        self._capture_anim_timer.timeout.connect(self._animate_capture_btn)

        # Start button — wider so text never clips
        self.start_btn = QPushButton("▶  Start")
        self.start_btn.setObjectName("CaptureStart")
        self.start_btn.setFixedSize(96, 28)
        self.start_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.start_btn.clicked.connect(self._toggle_capture)
        toolbar.addWidget(self.start_btn)

        self.stop_btn = QPushButton("◼  Stop")
        self.stop_btn.setObjectName("CaptureStop")
        self.stop_btn.setFixedSize(96, 28)
        self.stop_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._toggle_capture)
        toolbar.addWidget(self.stop_btn)

        restart_btn = QPushButton("↻  Restart")
        restart_btn.setFixedSize(90, 28)
        restart_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        restart_btn.clicked.connect(self._restart_capture)
        toolbar.addWidget(restart_btn)

        toolbar.addSeparator()

        # Interface selector
        iface_label = QLabel("  Interface: ")
        iface_label.setStyleSheet("color: #969696; font-size: 11px;")
        toolbar.addWidget(iface_label)

        self.iface_combo = QComboBox()
        self.iface_combo.addItems(["Demo Traffic", "auto", "Ethernet", "Wi-Fi"])
        self.iface_combo.setFixedWidth(140)
        self.iface_combo.setFixedHeight(26)
        toolbar.addWidget(self.iface_combo)

        toolbar.addSeparator()

        # Status indicators
        self.capture_status = QLabel("  ● Ready")
        self.capture_status.setStyleSheet("color: #969696; font-size: 11px; font-weight: 600;")
        toolbar.addWidget(self.capture_status)

        spacer = QWidget()
        spacer.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        toolbar.addWidget(spacer)

        # Model status
        self.model_status_label = QLabel("Model: Not loaded  ")
        self.model_status_label.setStyleSheet("color: #969696; font-size: 11px;")
        toolbar.addWidget(self.model_status_label)

    # ═══════════════════════════════════════════════════════════
    # DISPLAY FILTER BAR (Wireshark green/red filter)
    # ═══════════════════════════════════════════════════════════

    def _setup_display_filter(self):
        filter_bar = QWidget()
        filter_bar.setObjectName("DisplayFilterBar")
        filter_bar.setFixedHeight(38)

        layout = QHBoxLayout(filter_bar)
        layout.setContentsMargins(8, 4, 8, 4)
        layout.setSpacing(6)

        filter_icon = QLabel("🔎")
        filter_icon.setFixedWidth(24)
        layout.addWidget(filter_icon)

        self.display_filter = QLineEdit()
        self.display_filter.setObjectName("DisplayFilter")
        self.display_filter.setPlaceholderText(
            "Apply a display filter...  (e.g. tcp, ip.src == 192.168.1.1, threat, class:dos)"
        )
        # Ensure the full example placeholder is readable without truncation
        self.display_filter.setMinimumWidth(480)
        self.display_filter.returnPressed.connect(self._apply_display_filter)
        self.display_filter.textChanged.connect(self._validate_filter)
        layout.addWidget(self.display_filter)

        apply_btn = QPushButton("Apply")
        apply_btn.setFixedSize(60, 26)
        apply_btn.clicked.connect(self._apply_display_filter)
        layout.addWidget(apply_btn)

        clear_btn = QPushButton("✕")
        clear_btn.setFixedSize(26, 26)
        clear_btn.clicked.connect(self._clear_display_filter)
        layout.addWidget(clear_btn)

        # Insert filter bar as a toolbar (docked below menu)
        filter_toolbar = QToolBar("Display Filter")
        filter_toolbar.setMovable(False)
        filter_toolbar.addWidget(filter_bar)
        self.addToolBar(filter_toolbar)

    # ═══════════════════════════════════════════════════════════
    # CENTRAL WIDGET (Tabbed views)
    # ═══════════════════════════════════════════════════════════

    def _setup_central_widget(self):
        self.tabs = QTabWidget()

        # Tab 0: Packet Inspector (Wireshark 3-pane)
        self.packet_inspector = PacketInspector()
        self.tabs.addTab(self.packet_inspector, "📡 Packet Inspector")

        # Tab 1: Dashboard (overview stats)
        self.dashboard_page = DashboardPage()
        self.tabs.addTab(self.dashboard_page, "📊 Dashboard")

        # Tab 2: Alerts
        self.alerts_page = AlertsPage()
        self.tabs.addTab(self.alerts_page, "🔔 Alerts")

        # Create ExplainerPage early so CloudPage can reference it
        self.explainer_page = ExplainerPage()

        # Tab 3: Cloud (connected to ML engine + explainer)
        self.cloud_page = CloudPage(
            config=self.config,
            detection_engine=self.detection_engine,
            explainer=self.explainer,
            explainer_page=self.explainer_page,
        )
        self.tabs.addTab(self.cloud_page, "☁ Cloud")

        # Tab 4: Explainable AI
        self.tabs.addTab(self.explainer_page, "🧠 Explainer")

        # Tab 5: Settings
        self.settings_page = SettingsPage(
            config=self.config, config_path=self.config_path
        )
        self.tabs.addTab(self.settings_page, "⚙ Settings")

        # Backward-compatible: expose network_page as packet_inspector
        self.network_page = self.packet_inspector

        self.setCentralWidget(self.tabs)

    # ═══════════════════════════════════════════════════════════
    # STATUS BAR (Wireshark-style blue)
    # ═══════════════════════════════════════════════════════════

    def _setup_status_bar(self):
        status = self.statusBar()

        self.status_mode = QLabel("Demo Mode")
        status.addWidget(self.status_mode)

        sep1 = QLabel("│")
        sep1.setStyleSheet("color: rgba(255,255,255,0.3); padding: 0 4px;")
        status.addWidget(sep1)

        self.status_packets = QLabel("Packets: 0")
        status.addWidget(self.status_packets)

        sep2 = QLabel("│")
        sep2.setStyleSheet("color: rgba(255,255,255,0.3); padding: 0 4px;")
        status.addWidget(sep2)

        self.status_display = QLabel("Displayed: 0")
        status.addWidget(self.status_display)

        sep3 = QLabel("│")
        sep3.setStyleSheet("color: rgba(255,255,255,0.3); padding: 0 4px;")
        status.addWidget(sep3)

        self.status_threats = QLabel("Threats: 0")
        status.addWidget(self.status_threats)

        # Right side
        self.status_pps = QLabel("0 pkt/s")
        status.addPermanentWidget(self.status_pps)

    # ═══════════════════════════════════════════════════════════
    # PUBLIC API (called from main.py)
    # ═══════════════════════════════════════════════════════════

    def update_status(self, mode="Demo", packets=0, threats=0, pps=0):
        self.status_mode.setText(f"{mode} Mode")
        self.status_packets.setText(f"Packets: {packets:,}")
        self.status_display.setText(f"Displayed: {self.packet_inspector.get_display_count():,}")
        self.status_threats.setText(f"Threats: {threats:,}")
        self.status_pps.setText(f"{pps:.0f} pkt/s")

    def set_model_status(self, loaded, classes=None):
        if loaded:
            self.model_status_label.setText(f"Model: ✓ {len(classes or [])} classes  ")
            self.model_status_label.setStyleSheet("color: #4ec94e; font-size: 11px;")
        else:
            self.model_status_label.setText("Model: ✗ Not loaded  ")
            self.model_status_label.setStyleSheet("color: #f44747; font-size: 11px;")

    def set_mode(self, demo=True):
        if demo:
            self.capture_status.setText("  ● Demo Mode")
            self.capture_status.setStyleSheet("color: #4ec94e; font-size: 11px; font-weight: 600;")
            self.iface_combo.setCurrentIndex(0)
        else:
            self.capture_status.setText("  ● Live Capture")
            self.capture_status.setStyleSheet("color: #007acc; font-size: 11px; font-weight: 600;")

    def set_capturing(self, active):
        """Update UI to reflect capture state."""
        self._capture_active = active
        if active:
            self.start_btn.setEnabled(False)
            self.stop_btn.setEnabled(True)
            # Animated green-pulse border on the Stop button while live
            self._capture_anim_timer.start()
            self.stop_btn.setStyleSheet(
                "QPushButton { background-color: #1a3a1a; color: #4ec94e; "
                "border: 2px solid #4ec94e; border-radius: 3px; font-weight: 700; }"
            )
            self.capture_status.setText("  ● Capturing...")
            self.capture_status.setStyleSheet("color: #4ec94e; font-size: 11px; font-weight: 600;")
            self.start_capture_action.setText("Stop Capture")
        else:
            self._capture_anim_timer.stop()
            # Reset stop button to default theme style
            self.stop_btn.setStyleSheet("")
            self.start_btn.setEnabled(True)
            self.stop_btn.setEnabled(False)
            self.capture_status.setText("  ● Stopped")
            self.capture_status.setStyleSheet("color: #f44747; font-size: 11px; font-weight: 600;")
            self.start_capture_action.setText("Start Capture")

    # ═══════════════════════════════════════════════════════════
    # PRIVATE: Actions
    # ═══════════════════════════════════════════════════════════

    def _animate_capture_btn(self):
        """Cycle the Stop button border color to indicate active capture."""
        color = next(self._capture_border_colors)
        self.stop_btn.setStyleSheet(
            f"QPushButton {{ background-color: #1a3a1a; color: #4ec94e; "
            f"border: 2px solid {color}; border-radius: 3px; font-weight: 700; }}"
        )

    def _toggle_capture(self):
        """Toggle capture on/off and notify the controller."""
        if self._capture_active:
            self.capture_stop_requested.emit()
        else:
            self.capture_start_requested.emit()

    def _restart_capture(self):
        """Restart capture and notify the controller."""
        self.packet_inspector.clear()
        self.capture_restart_requested.emit()

    def _set_capture_mode(self, demo):
        self.set_mode(demo=demo)
        self.capture_mode_changed.emit(demo)

    def _apply_display_filter(self):
        text = self.display_filter.text()
        self.packet_inspector.apply_display_filter(text)

        # Update display count in status bar
        displayed = self.packet_inspector.get_display_count()
        self.status_display.setText(f"Displayed: {displayed:,}")

    def _clear_display_filter(self):
        self.display_filter.clear()
        self.display_filter.setObjectName("DisplayFilter")
        self.display_filter.setStyleSheet("")
        self.packet_inspector.apply_display_filter("")

    def _validate_filter(self, text):
        """Validate filter and change border color (green=valid, red=invalid)."""
        if not text.strip():
            self.display_filter.setObjectName("DisplayFilter")
            self.display_filter.style().unpolish(self.display_filter)
            self.display_filter.style().polish(self.display_filter)
            return

        valid_starts = [
            "tcp", "udp", "icmp", "dns", "http", "arp", "ssh", "ftp", "smtp",
            "ip.src", "ip.dst", "ip.addr",
            "class:", "threat",
        ]
        is_valid = any(text.strip().lower().startswith(s) for s in valid_starts) or len(text) >= 2
        new_name = "DisplayFilterValid" if is_valid else "DisplayFilterInvalid"
        self.display_filter.setObjectName(new_name)
        self.display_filter.style().unpolish(self.display_filter)
        self.display_filter.style().polish(self.display_filter)

    def _clear_packets(self):
        self.packet_inspector.clear()
        self.dashboard_page.system_log.clear()

    def _export_json(self):
        filepath, _ = QFileDialog.getSaveFileName(
            self, "Export Alerts", "alerts.json", "JSON (*.json)"
        )
        if filepath:
            self.alerts_page.export_json_requested.emit()

    def _export_csv(self):
        filepath, _ = QFileDialog.getSaveFileName(
            self, "Export Alerts", "alerts.csv", "CSV (*.csv)"
        )
        if filepath:
            self.alerts_page.export_csv_requested.emit()

    def _retrain_model(self):
        QMessageBox.information(
            self, "Retrain Model",
            "To retrain the ML model:\n\n"
            "  python models/train_model.py\n\n"
            "Then restart the application."
        )

    def _show_summary(self):
        total = self.packet_inspector.get_total_count()
        displayed = self.packet_inspector.get_display_count()
        QMessageBox.information(
            self, "Capture Summary",
            f"Total Packets Captured: {total:,}\n"
            f"Displayed: {displayed:,}\n"
            f"Alerts: {len(self.alerts_page._alerts_data)}\n"
        )

    def _show_about(self):
        QMessageBox.about(
            self, "About AI NIDS/IPS Platform",
            "<h2>AI-Powered NIDS/IPS Platform</h2>"
            "<p>Version 1.0.0</p>"
            "<p>Network Intrusion Detection and Prevention System with "
            "ML-powered threat classification, explainable AI, "
            "and cloud log analysis.</p>"
            "<p>Wireshark-style packet inspection interface.</p>"
            "<p>Built with Python, PyQt6, Scikit-learn, and Scapy.</p>"
        )

    def _show_filter_help(self):
        QMessageBox.information(
            self, "Display Filter Reference",
            "<h3>Display Filter Syntax</h3>"
            "<table>"
            "<tr><td><b>tcp</b></td><td>Show only TCP packets</td></tr>"
            "<tr><td><b>udp</b></td><td>Show only UDP packets</td></tr>"
            "<tr><td><b>icmp</b></td><td>Show only ICMP packets</td></tr>"
            "<tr><td><b>ip.src == 10.0.0.1</b></td><td>Filter by source IP</td></tr>"
            "<tr><td><b>ip.dst == 10.0.0.1</b></td><td>Filter by destination IP</td></tr>"
            "<tr><td><b>ip.addr == 10.0.0.1</b></td><td>Filter by any IP</td></tr>"
            "<tr><td><b>threat</b></td><td>Show only threat packets</td></tr>"
            "<tr><td><b>class:dos</b></td><td>Filter by attack class</td></tr>"
            "</table>"
        )
