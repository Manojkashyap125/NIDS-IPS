"""
Stat Card Widget for NIDS/IPS Platform
Displays a single metric with icon, value, label, and trend.

All four cards are:
  - Equal height (fixed 114 px)
  - Equal width  (expand to fill their HBoxLayout column)
  - Accent-bordered for critical/warning types
  - Dimmed when value is zero
"""

from PyQt6.QtWidgets import QFrame, QVBoxLayout, QHBoxLayout, QLabel, QSizePolicy
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont


class StatCard(QFrame):
    """A metric card widget displaying a key statistic."""

    # ── Palette per card_type ─────────────────────────────────────
    _TYPE_PALETTE = {
        # (bg, left_border_color, border_color, value_color, label_color)
        "critical": ("#1a0d0d", "#ff4444", "#ff4444", "#ff5555", "#cc8888"),
        "warning":  ("#1a1600", "#ffaa00", "#886600", "#ffbb33", "#aaaa66"),
        "success":  ("#0d1a0d", "#00e676", "#006633", "#00e676", "#66aa66"),
        "normal":   ("#252526", "#3e3e42", "#3e3e42", "#ffffff", "#969696"),
    }
    _ZERO_PALETTE = ("#1a1a1e", "#2a2a2e", "#2a2a2e", "#444455", "#444455")

    def __init__(self, title="Metric", value="0", icon="●", color="#00d4ff",
                 card_type="normal", parent=None):
        """
        card_type: 'normal' | 'critical' | 'warning' | 'success'
        """
        super().__init__(parent)
        self.setObjectName("StatCard")
        self._color = color
        self._card_type = card_type
        self._current_value = str(value)

        self._setup_ui(title, value, icon)

        # Equal sizing — every card same fixed height, expand horizontally
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setFixedHeight(114)

        self._apply_card_style(self._current_value)

    # ─────────────────────────────────────────────────────────────

    def _setup_ui(self, title, value, icon):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 10)
        layout.setSpacing(2)

        # ── Top row: icon + trend indicator ──────────────────────
        top_row = QHBoxLayout()
        top_row.setSpacing(6)

        self.icon_label = QLabel(icon)
        self.icon_label.setObjectName("StatCardIcon")
        self.icon_label.setStyleSheet(f"color: {self._color}; font-size: 16px;")
        top_row.addWidget(self.icon_label)

        top_row.addStretch()

        self.trend_label = QLabel("")
        self.trend_label.setStyleSheet("font-size: 10px; color: #6666aa;")
        top_row.addWidget(self.trend_label)

        layout.addLayout(top_row)

        # ── Large numeric value ───────────────────────────────────
        self.value_label = QLabel(str(value))
        self.value_label.setObjectName("StatCardValue")
        font = QFont("Segoe UI", 20, QFont.Weight.Bold)
        self.value_label.setFont(font)
        self.value_label.setStyleSheet("color: #ffffff;")
        layout.addWidget(self.value_label)

        # ── Small title label ─────────────────────────────────────
        self.title_label = QLabel(title.upper())
        self.title_label.setObjectName("StatCardLabel")
        self.title_label.setStyleSheet("color: #969696; font-size: 10px; letter-spacing: 0.5px;")
        layout.addWidget(self.title_label)

    # ─────────────────────────────────────────────────────────────

    def _is_zero(self, value_str: str) -> bool:
        """Return True if the displayed value is 0 or empty."""
        return value_str.replace(",", "").strip() in ("0", "")

    def _apply_card_style(self, value_str: str):
        """Recompute and apply the card's stylesheet from current state."""
        zero = self._is_zero(value_str)

        if zero:
            bg, left, border, val_col, lbl_col = self._ZERO_PALETTE
            icon_col = "#333340"
        else:
            palette = self._TYPE_PALETTE.get(self._card_type, self._TYPE_PALETTE["normal"])
            bg, left, border, val_col, lbl_col = palette
            icon_col = self._color

        self.setStyleSheet(
            f"QFrame#StatCard {{"
            f"  background-color: {bg};"
            f"  border: 1px solid {border};"
            f"  border-left: 4px solid {left};"
            f"  border-radius: 6px;"
            f"}}"
        )
        self.value_label.setStyleSheet(
            f"color: {val_col}; font-size: 20px; font-weight: 700;"
        )
        self.title_label.setStyleSheet(
            f"color: {lbl_col}; font-size: 10px; letter-spacing: 0.5px;"
        )
        self.icon_label.setStyleSheet(
            f"color: {icon_col}; font-size: 16px;"
        )

    # ─────────────────────────────────────────────────────────────
    # Public API
    # ─────────────────────────────────────────────────────────────

    def set_value(self, value, trend=None):
        """Update the displayed value and refresh styling."""
        self._current_value = str(value)
        self.value_label.setText(self._current_value)
        self._apply_card_style(self._current_value)

        if trend is not None:
            if trend > 0:
                self.trend_label.setText(f"▲ +{trend}")
                self.trend_label.setStyleSheet("color: #ff4444; font-size: 10px;")
            elif trend < 0:
                self.trend_label.setText(f"▼ {trend}")
                self.trend_label.setStyleSheet("color: #00e676; font-size: 10px;")
            else:
                self.trend_label.setText("● Stable")
                self.trend_label.setStyleSheet("color: #6666aa; font-size: 10px;")

    def set_color(self, color):
        """Update the accent color."""
        self._color = color
        self._apply_card_style(self._current_value)

    def set_icon(self, icon):
        """Update the icon."""
        self.icon_label.setText(icon)
