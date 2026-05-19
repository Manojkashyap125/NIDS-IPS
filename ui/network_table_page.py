"""
Network Activity Table Page for NIDS/IPS Platform
Displays captured packets in a searchable, filterable table.
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QTableWidget, QTableWidgetItem,
    QLineEdit, QComboBox, QPushButton, QHeaderView, QMenu, QFrame
)
from PyQt6.QtCore import Qt, pyqtSignal, QThread, QTimer
from PyQt6.QtGui import QColor, QAction
import time


class FilterWorker(QThread):
    """Background thread for table filtering."""
    finished = pyqtSignal(list)  # Emits list of (row_index, should_hide)
    
    def __init__(self, table, search, proto, cls):
        super().__init__()
        self.table = table
        self.search = search.lower()
        self.proto = proto
        self.cls = cls
        self._abort = False
    
    def run(self):
        """Run filtering in background."""
        try:
            results = []
            visible_count = 0
            
            for row in range(self.table.rowCount()):
                if self._abort:
                    return
                    
                show = True

                # Search filter
                if self.search:
                    row_text = " ".join(
                        (self.table.item(row, c).text() if self.table.item(row, c) else "")
                        for c in range(self.table.columnCount())
                    ).lower()
                    if self.search not in row_text:
                        show = False

                # Protocol filter
                if show and self.proto != "All Protocols":
                    proto_item = self.table.item(row, 3)
                    if proto_item and proto_item.text() != self.proto:
                        show = False

                # Classification filter
                if show and self.cls != "All Classes":
                    cls_item = self.table.item(row, 5)
                    if cls_item and cls_item.text() != self.cls:
                        show = False

                results.append((row, not show))
                if show:
                    visible_count += 1
            
            if not self._abort:
                self.finished.emit(results)
        except Exception:
            pass
    
    def abort(self):
        """Abort filtering."""
        self._abort = True
        self.wait()


class NetworkTablePage(QWidget):
    """Network activity table with search, filter, and context menu."""

    block_ip_requested = pyqtSignal(str)
    export_requested = pyqtSignal()

    MAX_ROWS = 5000

    def __init__(self, parent=None):
        super().__init__(parent)
        self._setup_ui()
        self._filter_worker = None
        self._filter_timer = QTimer()
        self._filter_timer.setSingleShot(True)
        self._filter_timer.timeout.connect(self._start_filter)

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        # Title
        title = QLabel("Network Activity")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        subtitle = QLabel("Real-time packet inspection and classification")
        subtitle.setObjectName("SubText")
        layout.addWidget(subtitle)

        # Filter bar
        filter_frame = QFrame()
        filter_frame.setObjectName("Panel")
        filter_layout = QHBoxLayout(filter_frame)
        filter_layout.setContentsMargins(12, 8, 12, 8)
        filter_layout.setSpacing(10)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("🔍  Search by IP, protocol, or classification...")
        self.search_input.textChanged.connect(self._filter_table)
        filter_layout.addWidget(self.search_input)

        self.protocol_filter = QComboBox()
        self.protocol_filter.addItems(["All Protocols", "TCP", "UDP", "ICMP", "OTHER"])
        self.protocol_filter.currentTextChanged.connect(self._filter_table)
        self.protocol_filter.setFixedWidth(140)
        filter_layout.addWidget(self.protocol_filter)

        self.class_filter = QComboBox()
        self.class_filter.addItems([
            "All Classes", "BENIGN", "DoS", "DDoS", "PortScan", "Bot", "Infiltration"
        ])
        self.class_filter.currentTextChanged.connect(self._filter_table)
        self.class_filter.setFixedWidth(140)
        filter_layout.addWidget(self.class_filter)

        clear_btn = QPushButton("Clear Filters")
        clear_btn.setFixedWidth(100)
        clear_btn.clicked.connect(self._clear_filters)
        filter_layout.addWidget(clear_btn)

        layout.addWidget(filter_frame)

        # Stats row
        stats_layout = QHBoxLayout()
        self.total_label = QLabel("Total: 0")
        self.total_label.setObjectName("SubText")
        stats_layout.addWidget(self.total_label)

        self.visible_label = QLabel("Showing: 0")
        self.visible_label.setObjectName("SubText")
        stats_layout.addWidget(self.visible_label)

        stats_layout.addStretch()

        export_btn = QPushButton("📋 Export CSV")
        export_btn.clicked.connect(self.export_requested.emit)
        stats_layout.addWidget(export_btn)

        pause_btn = QPushButton("⏸ Pause")
        pause_btn.setCheckable(True)
        pause_btn.toggled.connect(self._toggle_pause)
        self.pause_btn = pause_btn
        stats_layout.addWidget(pause_btn)

        layout.addLayout(stats_layout)

        # Table
        self.table = QTableWidget()
        self.table.setColumnCount(8)
        self.table.setHorizontalHeaderLabels([
            "Time", "Source IP", "Destination IP", "Protocol",
            "Size", "Classification", "Confidence", "Action"
        ])
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._show_context_menu)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)

        # Column widths
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(0, 90)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(3, 80)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(4, 70)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(5, 120)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(6, 90)
        header.setSectionResizeMode(7, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(7, 80)

        layout.addWidget(self.table)

        self._paused = False
        self._total_count = 0

    def add_packet(self, pkt_info, classification=None, confidence=0.0):
        """Add a packet row to the table."""
        if self._paused:
            return

        row = self.table.rowCount()

        # Auto-remove old rows
        if row >= self.MAX_ROWS:
            self.table.removeRow(0)
            row = self.table.rowCount()

        self.table.insertRow(row)
        self._total_count += 1

        ts = time.strftime("%H:%M:%S", time.localtime(pkt_info.get("timestamp", time.time())))
        src_ip = pkt_info.get("src_ip", "")
        dst_ip = pkt_info.get("dst_ip", "")
        protocol = pkt_info.get("protocol", "")
        size = str(pkt_info.get("size", 0))
        label = classification or "Analyzing..."
        conf_str = f"{confidence:.0%}" if confidence > 0 else "-"

        items = [ts, src_ip, dst_ip, protocol, size, label, conf_str, ""]

        for col, text in enumerate(items):
            item = QTableWidgetItem(text)
            item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            # Color code by classification
            if col == 5 and label not in ("BENIGN", "Normal", "Analyzing..."):
                if label in ("DoS", "DDoS", "Infiltration"):
                    item.setForeground(QColor("#ff4444"))
                elif label in ("PortScan", "Bot"):
                    item.setForeground(QColor("#ffaa00"))
                else:
                    item.setForeground(QColor("#ff6d00"))
            elif col == 5 and label in ("BENIGN", "Normal"):
                item.setForeground(QColor("#00e676"))

            # Color code confidence
            if col == 6 and confidence > 0:
                if confidence >= 0.9:
                    item.setForeground(QColor("#ff4444"))
                elif confidence >= 0.7:
                    item.setForeground(QColor("#ffaa00"))
                else:
                    item.setForeground(QColor("#00e676"))

            self.table.setItem(row, col, item)

        # Auto-scroll
        self.table.scrollToBottom()

        # Update counts
        self.total_label.setText(f"Total: {self._total_count:,}")
        visible = sum(1 for r in range(self.table.rowCount()) if not self.table.isRowHidden(r))
        self.visible_label.setText(f"Showing: {visible:,}")

    def _filter_table(self):
        """Queue table filtering (throttle to avoid excessive threading)."""
        # Cancel pending filter if any
        self._filter_timer.stop()
        if self._filter_worker and self._filter_worker.isRunning():
            self._filter_worker.abort()
            self._filter_worker = None
        
        # Throttle filter to 300ms
        self._filter_timer.start(300)
    
    def _start_filter(self):
        """Start background filtering."""
        if self._filter_worker and self._filter_worker.isRunning():
            return
        
        search = self.search_input.text()
        proto = self.protocol_filter.currentText()
        cls = self.class_filter.currentText()
        
        self._filter_worker = FilterWorker(self.table, search, proto, cls)
        self._filter_worker.finished.connect(self._apply_filter_results)
        self._filter_worker.start()
    
    def _apply_filter_results(self, results):
        """Apply filter results on main thread."""
        try:
            visible_count = 0
            for row, hide in results:
                self.table.setRowHidden(row, hide)
                if not hide:
                    visible_count += 1
            
            self.visible_label.setText(f"Showing: {visible_count:,}")
        except Exception:
            pass

    def _clear_filters(self):
        """Reset all filters."""
        self.search_input.clear()
        self.protocol_filter.setCurrentIndex(0)
        self.class_filter.setCurrentIndex(0)

    def _toggle_pause(self, paused):
        """Toggle table update pausing."""
        self._paused = paused
        self.pause_btn.setText("▶ Resume" if paused else "⏸ Pause")

    def _show_context_menu(self, pos):
        """Show right-click context menu."""
        row = self.table.currentRow()
        if row < 0:
            return

        src_item = self.table.item(row, 1)
        if not src_item:
            return

        ip = src_item.text()

        menu = QMenu(self)
        block_action = QAction(f"🛡 Block IP: {ip}", self)
        block_action.triggered.connect(lambda: self.block_ip_requested.emit(ip))
        menu.addAction(block_action)

        copy_action = QAction("📋 Copy IP", self)
        copy_action.triggered.connect(lambda: self._copy_to_clipboard(ip))
        menu.addAction(copy_action)

        menu.exec(self.table.viewport().mapToGlobal(pos))

    def _copy_to_clipboard(self, text):
        """Copy text to clipboard."""
        from PyQt6.QtWidgets import QApplication
        QApplication.clipboard().setText(text)

    def clear_table(self):
        """Clear the table."""
        self.table.setRowCount(0)
        self._total_count = 0
        self.total_label.setText("Total: 0")
        self.visible_label.setText("Showing: 0")
    
    def closeEvent(self, event):
        """Cleanup when closing."""
        if self._filter_worker and self._filter_worker.isRunning():
            self._filter_worker.abort()
        super().closeEvent(event)
