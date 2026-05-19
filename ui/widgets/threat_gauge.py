"""
Threat Gauge Widget for NIDS/IPS Platform
Clean circular progress gauge with min/max scale markers.
Fixes:
 - Full 270° arc rendered correctly (no broken half-arc)
 - Min (0) and max (100) tick labels shown
 - Removed redundant 'THREAT LEVEL' sublabel (card title already states it)
 - Glow ring around active arc for premium feel
"""

import math
from PyQt6.QtWidgets import QFrame
from PyQt6.QtCore import Qt, QRectF, QTimer, QPointF
from PyQt6.QtGui import QPainter, QColor, QPen, QFont, QBrush, QLinearGradient


class ThreatGauge(QFrame):
    """Circular gauge widget displaying threat level 0–100."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("ThreatGauge")
        self._value = 0
        self._target_value = 0
        self._label = "SAFE"
        self.setMinimumSize(200, 200)

        # Smooth animation timer (~60 fps)
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._animate)
        self._timer.setInterval(16)

    # ── Public API ──────────────────────────────────────────────

    def set_value(self, value):
        """Set threat level (0–100) and start smooth animation."""
        self._target_value = max(0, min(100, value))
        if not self._timer.isActive():
            self._timer.start()

        if value < 20:
            self._label = "SAFE"
        elif value < 40:
            self._label = "LOW"
        elif value < 60:
            self._label = "MODERATE"
        elif value < 80:
            self._label = "HIGH"
        else:
            self._label = "CRITICAL"

    # ── Internal ─────────────────────────────────────────────────

    def _animate(self):
        diff = self._target_value - self._value
        if abs(diff) < 0.5:
            self._value = self._target_value
            self._timer.stop()
        else:
            self._value += diff * 0.12
        self.update()

    def _get_color(self, value):
        if value < 20:
            return QColor("#00e676")
        elif value < 40:
            return QColor("#66bb6a")
        elif value < 60:
            return QColor("#ffaa00")
        elif value < 80:
            return QColor("#ff6d00")
        else:
            return QColor("#ff1744")

    # ── Paint ────────────────────────────────────────────────────

    def paintEvent(self, event):
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        side = min(w, h) - 16          # leave a small margin
        cx, cy = w / 2, h / 2
        radius = side * 0.40

        arc_rect = QRectF(cx - radius, cy - radius, radius * 2, radius * 2)

        # ── Track (background arc) ──────────────────────────────
        track_pen = QPen(QColor("#1e1e32"), 12)
        track_pen.setCapStyle(Qt.PenCapStyle.FlatCap)
        painter.setPen(track_pen)
        # 225° start, sweeping -270° (clockwise 270°)
        painter.drawArc(arc_rect, int(225 * 16), int(-270 * 16))

        # ── Value arc ───────────────────────────────────────────
        color = self._get_color(self._value)
        span = -int((self._value / 100) * 270 * 16)

        if span != 0:
            # Outer glow
            glow_color = QColor(color)
            glow_color.setAlpha(55)
            glow_pen = QPen(glow_color, 22)
            glow_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            painter.setPen(glow_pen)
            painter.drawArc(arc_rect, int(225 * 16), span)

            # Main arc
            main_pen = QPen(color, 12)
            main_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            painter.setPen(main_pen)
            painter.drawArc(arc_rect, int(225 * 16), span)

        # ── Scale tick labels (0 and 100) ───────────────────────
        # The arc starts at 225° and ends at 225°-270° = -45° (i.e. 315°).
        # In Qt angles: 0° = 3 o'clock, going counter-clockwise.
        # Start of arc → 225° from 3 o'clock = 7 o'clock direction.
        # End of arc   → 315° from 3 o'clock = 5 o'clock direction.
        tick_offset = radius + 18
        font_tick = QFont("Segoe UI", int(side * 0.045))
        painter.setFont(font_tick)
        painter.setPen(QColor("#555570"))

        def angle_to_point(deg, r):
            rad = math.radians(-deg)   # Qt uses counter-clockwise degrees
            return QPointF(cx + r * math.cos(rad), cy + r * math.sin(rad))

        # "0" label at start of arc (225° CCW = bottom-left)
        p0 = angle_to_point(225, tick_offset)
        painter.drawText(QRectF(p0.x() - 16, p0.y() - 8, 32, 16),
                         Qt.AlignmentFlag.AlignCenter, "0")

        # "100" label at end of arc (315° CCW = bottom-right)
        p100 = angle_to_point(315, tick_offset)
        painter.drawText(QRectF(p100.x() - 20, p100.y() - 8, 40, 16),
                         Qt.AlignmentFlag.AlignCenter, "100")

        # ── Center numeric value ────────────────────────────────
        painter.setPen(QColor("#ffffff"))
        font_val = QFont("Segoe UI", int(side * 0.13), QFont.Weight.Bold)
        painter.setFont(font_val)
        val_rect = QRectF(cx - radius * 0.7, cy - radius * 0.35,
                          radius * 1.4, radius * 0.7)
        painter.drawText(val_rect, Qt.AlignmentFlag.AlignCenter, f"{int(self._value)}")

        # ── Status label (SAFE / LOW / …) ──────────────────────
        painter.setPen(color)
        font_lbl = QFont("Segoe UI", int(side * 0.055), QFont.Weight.DemiBold)
        painter.setFont(font_lbl)
        lbl_rect = QRectF(cx - radius * 0.7, cy + radius * 0.08,
                          radius * 1.4, radius * 0.38)
        painter.drawText(lbl_rect, Qt.AlignmentFlag.AlignCenter, self._label)

        painter.end()
