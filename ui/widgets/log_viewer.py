"""
Log Viewer Widget for NIDS/IPS Platform
Auto-scrolling log display with syntax highlighting per severity.
Fixes:
 - "N entries" counter and "Clear" button clearly labelled and visually grouped
 - Bottom panels rendered with min-height so they show within the viewport
"""

from PyQt6.QtWidgets import (
    QFrame, QVBoxLayout, QTextEdit, QHBoxLayout, QPushButton, QLabel, QSizePolicy
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont, QTextCursor
import time


class LogViewer(QFrame):
    """Scrolling log viewer with color-coded entries."""

    MAX_LINES = 500

    SEVERITY_COLORS = {
        "CRITICAL": "#ff1744",
        "HIGH":     "#ff4444",
        "WARNING":  "#ffaa00",
        "MEDIUM":   "#ffaa00",
        "INFO":     "#00d4ff",
        "LOW":      "#00e676",
        "DEBUG":    "#6666aa",
        "NORMAL":   "#00e676",
    }

    def __init__(self, title="System Log", parent=None):
        super().__init__(parent)
        self.setObjectName("Panel")
        self._line_count = 0

        # Allow panel to grow vertically so it is visible in the viewport
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setMinimumHeight(180)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(6)

        # ── Header ──────────────────────────────────────────────
        header = QHBoxLayout()
        header.setSpacing(8)

        title_label = QLabel(title)
        title_label.setObjectName("SectionTitle")
        header.addWidget(title_label)

        header.addStretch()

        # "N entries" counter — labelled with icon so context is clear
        count_icon = QLabel("📋")
        count_icon.setStyleSheet("font-size: 12px;")
        header.addWidget(count_icon)

        self.line_count_label = QLabel("0 entries")
        self.line_count_label.setObjectName("SubText")
        self.line_count_label.setToolTip("Total log entries in this panel")
        header.addWidget(self.line_count_label)

        # Clear button — visually separated with a small divider margin
        divider = QLabel("│")
        divider.setStyleSheet("color: #3e3e42; padding: 0 2px;")
        header.addWidget(divider)

        clear_btn = QPushButton("🗑  Clear")
        clear_btn.setFixedWidth(76)
        clear_btn.setObjectName("ClearLogBtn")
        clear_btn.setToolTip(f"Clear all entries from '{title}'")
        clear_btn.clicked.connect(self.clear)
        header.addWidget(clear_btn)

        layout.addLayout(header)

        # ── Log text area ────────────────────────────────────────
        self.text_edit = QTextEdit()
        self.text_edit.setReadOnly(True)
        self.text_edit.setObjectName("LogViewer")
        self.text_edit.setFont(QFont("Cascadia Code", 10))
        self.text_edit.setStyleSheet("""
            QTextEdit {
                background-color: #0a0a12;
                border: 1px solid #1a1a2c;
                border-radius: 6px;
                padding: 8px;
                color: #c0c0d0;
            }
        """)
        layout.addWidget(self.text_edit)

    # ── Public API ───────────────────────────────────────────────

    def add_log(self, message, level="INFO", timestamp=None):
        """Add a log entry with color coding."""
        if timestamp is None:
            timestamp = time.strftime("%H:%M:%S")

        color = self.SEVERITY_COLORS.get(level.upper(), "#c0c0d0")

        html = (
            f'<span style="color: #4a4a6a;">[{timestamp}]</span> '
            f'<span style="color: {color}; font-weight: bold;">[{level.upper():8s}]</span> '
            f'<span style="color: #c0c0d0;">{message}</span>'
        )

        self.text_edit.append(html)
        self._line_count += 1
        self.line_count_label.setText(f"{self._line_count} entries")

        # Auto-trim old lines
        if self._line_count > self.MAX_LINES:
            cursor = self.text_edit.textCursor()
            cursor.movePosition(QTextCursor.MoveOperation.Start)
            cursor.movePosition(QTextCursor.MoveOperation.Down,
                                QTextCursor.MoveMode.KeepAnchor, 50)
            cursor.removeSelectedText()
            self._line_count -= 50

        # Auto-scroll to bottom
        scrollbar = self.text_edit.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())

    def clear(self):
        """Clear all log entries."""
        self.text_edit.clear()
        self._line_count = 0
        self.line_count_label.setText("0 entries")
