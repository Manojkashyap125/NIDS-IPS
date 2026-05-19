"""
Traffic Chart Widget for NIDS/IPS Platform
Real-time traffic visualization using matplotlib with dark theme.
Fixes:
 - Threats/s line is now thicker (3.0 px), brighter (#ff2244), dashed + markers
 - LIVE badge rendered as a canvas annotation that pulses via a QTimer
"""

import numpy as np
from collections import deque
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure
from matplotlib.patches import FancyBboxPatch
import matplotlib.patheffects as pe
from PyQt6.QtWidgets import QVBoxLayout, QFrame
from PyQt6.QtCore import QTimer


class TrafficChart(QFrame):
    """Real-time traffic chart using matplotlib."""

    def __init__(self, max_points=60, title="Network Traffic", parent=None):
        super().__init__(parent)
        self.setObjectName("Panel")
        self.max_points = max_points

        # Data buffers
        self.timestamps = deque(maxlen=max_points)
        self.packet_counts = deque(maxlen=max_points)
        self.threat_counts = deque(maxlen=max_points)

        for i in range(max_points):
            self.timestamps.append(i)
            self.packet_counts.append(0)
            self.threat_counts.append(0)

        self._tick = max_points
        self._pending_update = False
        self._live_alpha = 1.0          # pulsing LIVE badge opacity
        self._live_fade_dir = -1        # -1 = fading out, +1 = fading in

        self._setup_chart(title)

        # Throttle chart redraws to 500 ms
        self._update_timer = QTimer()
        self._update_timer.setSingleShot(True)
        self._update_timer.timeout.connect(self._perform_render)

        # Pulse the LIVE badge every 600 ms
        self._pulse_timer = QTimer()
        self._pulse_timer.setInterval(600)
        self._pulse_timer.timeout.connect(self._pulse_live_badge)
        self._pulse_timer.start()

    # ── Chart setup ──────────────────────────────────────────────

    def _setup_chart(self, title):
        self.figure = Figure(figsize=(8, 3), dpi=100)
        self.figure.patch.set_facecolor("#252526")
        self.figure.subplots_adjust(left=0.08, right=0.96, top=0.85, bottom=0.15)

        self.ax = self.figure.add_subplot(111)
        self._style_axis()

        self.ax.set_title(title, color="#cccccc", fontsize=12, fontweight="600", pad=10)

        # Packets/s — solid cyan
        self.line_packets, = self.ax.plot(
            list(self.timestamps), list(self.packet_counts),
            color="#00d4ff", linewidth=1.8, alpha=0.9, label="Packets/s",
            zorder=2
        )

        # Threats/s — bright red, dashed, with circular markers for visibility
        self.line_threats, = self.ax.plot(
            list(self.timestamps), list(self.threat_counts),
            color="#ff2244", linewidth=3.0, alpha=1.0, label="Threats/s",
            linestyle="--", marker="o", markersize=4,
            markerfacecolor="#ff2244", markeredgecolor="#ff2244",
            zorder=3,
            path_effects=[
                pe.Stroke(linewidth=5, foreground="#550011", alpha=0.5),
                pe.Normal()
            ]
        )

        # Fill under curves
        self.fill_packets = self.ax.fill_between(
            list(self.timestamps), list(self.packet_counts),
            alpha=0.08, color="#00d4ff"
        )
        self.fill_threats = self.ax.fill_between(
            list(self.timestamps), list(self.threat_counts),
            alpha=0.10, color="#ff2244"
        )

        self.ax.legend(
            loc="upper left", fontsize=9,
            facecolor="#252526", edgecolor="#3e3e42", labelcolor="#cccccc"
        )

        # ── LIVE badge annotation ────────────────────────────────
        self._live_text = self.ax.annotate(
            "● LIVE",
            xy=(1.0, 1.02), xycoords="axes fraction",
            ha="right", va="bottom",
            fontsize=9, fontweight="bold",
            color="#00ff88",
            bbox=dict(
                boxstyle="round,pad=0.3",
                facecolor="#0d2a1a",
                edgecolor="#00ff88",
                linewidth=1.2,
                alpha=0.9
            )
        )

        self.canvas = FigureCanvas(self.figure)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.addWidget(self.canvas)

    def _style_axis(self):
        self.ax.set_facecolor("#1e1e1e")
        self.ax.tick_params(colors="#969696", labelsize=9)
        self.ax.spines["top"].set_visible(False)
        self.ax.spines["right"].set_visible(False)
        self.ax.spines["bottom"].set_color("#3e3e42")
        self.ax.spines["left"].set_color("#3e3e42")
        self.ax.grid(True, alpha=0.15, color="#3e3e42")
        self.ax.set_ylabel("Count", color="#969696", fontsize=10)

    # ── LIVE badge pulse ─────────────────────────────────────────

    def _pulse_live_badge(self):
        """Toggle LIVE badge between full and dimmed opacity."""
        self._live_alpha = 0.3 if self._live_alpha > 0.6 else 1.0
        try:
            self._live_text.set_alpha(self._live_alpha)
            self.canvas.draw_idle()
        except Exception:
            pass

    # ── Data ingestion ───────────────────────────────────────────

    def add_data_point(self, packet_count, threat_count=0):
        self._tick += 1
        self.timestamps.append(self._tick)
        self.packet_counts.append(packet_count)
        self.threat_counts.append(threat_count)

        if not self._pending_update:
            self._pending_update = True
            self._update_timer.start(500)

    def _perform_render(self):
        self._pending_update = False
        try:
            ts = list(self.timestamps)

            self.line_packets.set_data(ts, list(self.packet_counts))
            self.line_threats.set_data(ts, list(self.threat_counts))

            self.fill_packets.remove()
            self.fill_threats.remove()
            self.fill_packets = self.ax.fill_between(
                ts, list(self.packet_counts), alpha=0.08, color="#00d4ff"
            )
            self.fill_threats = self.ax.fill_between(
                ts, list(self.threat_counts), alpha=0.10, color="#ff2244"
            )

            self.ax.set_xlim(ts[0], ts[-1])
            max_val = max(
                max(self.packet_counts) if self.packet_counts else 1,
                max(self.threat_counts) if self.threat_counts else 1
            )
            self.ax.set_ylim(0, max_val * 1.2)

            self.canvas.draw_idle()
        except Exception:
            pass

    def clear(self):
        self.timestamps.clear()
        self.packet_counts.clear()
        self.threat_counts.clear()
        for i in range(self.max_points):
            self.timestamps.append(i)
            self.packet_counts.append(0)
            self.threat_counts.append(0)
        self._tick = self.max_points
        self.canvas.draw_idle()
