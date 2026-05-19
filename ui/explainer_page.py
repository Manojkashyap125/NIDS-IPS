"""
Explainable AI Page for NIDS/IPS Platform
Shows feature contributions and reasoning for detection results.

Layout (scrollable):
  Header
  ├─ Left panel (fixed 280px): event list with timestamps + severity colours
  └─ Right panel (stretch):
       ├─ Summary bar  (fixed 130px): gauge + detection summary
       ├─ Feature chart (fixed 260px): horizontal bar chart
       └─ Bottom row   (fixed 220px): key indicators | recommendations
"""

import time as _time

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QTextEdit, QSplitter, QListWidget, QListWidgetItem,
    QScrollArea, QSizePolicy
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QFont

from ui.widgets.threat_gauge import ThreatGauge
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure


# ─────────────────────────────────────────────────────────────────────────────
# Helper: small separator line
# ─────────────────────────────────────────────────────────────────────────────

def _h_line():
    line = QFrame()
    line.setFrameShape(QFrame.Shape.HLine)
    line.setStyleSheet("color: #2a2a3e; background-color: #2a2a3e; max-height: 1px;")
    return line


class ExplainerPage(QWidget):
    """Explainable AI page showing detection reasoning."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._events = []
        self._setup_ui()

    # ─────────────────────────────────────────────────────────────
    # UI Construction
    # ─────────────────────────────────────────────────────────────

    def _setup_ui(self):
        # Outer layout fills the tab
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # ── Page header (not scrolled — always visible) ──────────
        header_widget = QWidget()
        header_widget.setObjectName("ExplainerHeader")
        header_widget.setStyleSheet(
            "QWidget#ExplainerHeader { background-color: #1e1e1e; }"
        )
        header_layout = QVBoxLayout(header_widget)
        header_layout.setContentsMargins(20, 14, 20, 10)
        header_layout.setSpacing(3)

        title = QLabel("Explainable AI")
        title.setObjectName("PageTitle")
        header_layout.addWidget(title)

        subtitle = QLabel(
            "Understand why threats were detected — feature analysis and reasoning"
        )
        subtitle.setObjectName("SubText")
        header_layout.addWidget(subtitle)

        outer.addWidget(header_widget)
        outer.addWidget(_h_line())

        # ── Main area: horizontal splitter ───────────────────────
        main_area = QWidget()
        main_area.setStyleSheet("background-color: #1e1e1e;")
        main_h = QHBoxLayout(main_area)
        main_h.setContentsMargins(0, 0, 0, 0)
        main_h.setSpacing(0)
        outer.addWidget(main_area, stretch=1)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setHandleWidth(3)
        splitter.setStyleSheet("QSplitter::handle { background-color: #2a2a3e; }")
        main_h.addWidget(splitter)

        # ── LEFT: event list (fixed 280px initially) ─────────────
        left_panel = QFrame()
        left_panel.setObjectName("Panel")
        left_panel.setMinimumWidth(220)
        left_panel.setMaximumWidth(320)
        left_layout = QVBoxLayout(left_panel)
        left_layout.setContentsMargins(10, 12, 10, 10)
        left_layout.setSpacing(8)

        left_hdr = QHBoxLayout()
        left_title = QLabel("Detection Events")
        left_title.setObjectName("SectionTitle")
        left_hdr.addWidget(left_title)
        left_hdr.addStretch()

        self._event_count_label = QLabel("0 events")
        self._event_count_label.setObjectName("SubText")
        left_hdr.addWidget(self._event_count_label)
        left_layout.addLayout(left_hdr)

        self.event_list = QListWidget()
        self.event_list.setStyleSheet("""
            QListWidget {
                background-color: #0e0e16;
                border: 1px solid #1e1e32;
                border-radius: 6px;
            }
            QListWidget::item {
                padding: 8px 10px;
                border-bottom: 1px solid #1a1a2c;
                color: #c0c0d0;
                font-size: 11px;
            }
            QListWidget::item:selected {
                background-color: #1a2a4a;
                color: #ffffff;
                border-left: 3px solid #007acc;
            }
            QListWidget::item:hover:!selected {
                background-color: #14142a;
            }
        """)
        self.event_list.currentRowChanged.connect(self._show_explanation)
        left_layout.addWidget(self.event_list)

        splitter.addWidget(left_panel)

        # ── RIGHT: scrollable explanation detail ──────────────────
        right_scroll = QScrollArea()
        right_scroll.setWidgetResizable(True)
        right_scroll.setFrameShape(QFrame.Shape.NoFrame)
        right_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        right_scroll.setStyleSheet(
            "QScrollArea { background: transparent; border: none; }"
        )

        right_panel = QWidget()
        right_panel.setObjectName("ExplainerRight")
        right_panel.setStyleSheet(
            "QWidget#ExplainerRight { background-color: #1e1e1e; }"
        )
        right_scroll.setWidget(right_panel)

        right_layout = QVBoxLayout(right_panel)
        right_layout.setContentsMargins(14, 14, 14, 14)
        right_layout.setSpacing(12)

        # ── 1. Summary bar ────────────────────────────────────────
        summary_frame = QFrame()
        summary_frame.setObjectName("Panel")
        summary_frame.setFixedHeight(140)
        summary_h = QHBoxLayout(summary_frame)
        summary_h.setContentsMargins(14, 10, 14, 10)
        summary_h.setSpacing(16)

        # Mini confidence gauge
        self.confidence_gauge = ThreatGauge()
        self.confidence_gauge.setFixedSize(120, 120)
        summary_h.addWidget(self.confidence_gauge)

        # Summary text block
        sum_text = QVBoxLayout()
        sum_text.setSpacing(4)

        self.summary_label = QLabel("Select a detection event to view explanation")
        self.summary_label.setStyleSheet(
            "color: #ffffff; font-size: 14px; font-weight: 600;"
        )
        self.summary_label.setWordWrap(True)
        sum_text.addWidget(self.summary_label)

        self.description_label = QLabel("")
        self.description_label.setStyleSheet("color: #8888aa; font-size: 12px;")
        self.description_label.setWordWrap(True)
        sum_text.addWidget(self.description_label)

        self.risk_label = QLabel("")
        self.risk_label.setStyleSheet("font-weight: 700; font-size: 13px;")
        sum_text.addWidget(self.risk_label)

        sum_text.addStretch()
        summary_h.addLayout(sum_text, stretch=1)

        right_layout.addWidget(summary_frame)

        # ── 2. Feature Contributions chart ────────────────────────
        chart_frame = QFrame()
        chart_frame.setObjectName("Panel")
        chart_frame.setMinimumHeight(280)
        chart_v = QVBoxLayout(chart_frame)
        chart_v.setContentsMargins(10, 8, 10, 8)
        chart_v.setSpacing(6)

        chart_hdr = QHBoxLayout()
        chart_title_lbl = QLabel("Feature Contributions")
        chart_title_lbl.setObjectName("SectionTitle")
        chart_hdr.addWidget(chart_title_lbl)
        chart_hdr.addStretch()

        self._chart_hint = QLabel("← higher value = stronger influence")
        self._chart_hint.setObjectName("SubText")
        chart_hdr.addWidget(self._chart_hint)
        chart_v.addLayout(chart_hdr)

        self.chart_figure = Figure(figsize=(9, 4), dpi=96)
        self.chart_figure.patch.set_facecolor("#1c1c28")
        self.chart_figure.subplots_adjust(
            left=0.38, right=0.90, top=0.92, bottom=0.10
        )
        self.chart_ax = self.chart_figure.add_subplot(111)
        self._style_chart_axis()

        self.chart_canvas = FigureCanvas(self.chart_figure)
        self.chart_canvas.setMinimumHeight(240)
        self.chart_canvas.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        chart_v.addWidget(self.chart_canvas)

        # Draw placeholder
        self._draw_empty_chart()

        right_layout.addWidget(chart_frame)

        # ── 3. Bottom row: Key Indicators | Recommendations ───────
        bottom_h = QHBoxLayout()
        bottom_h.setSpacing(12)

        # Key indicators
        ind_frame = QFrame()
        ind_frame.setObjectName("Panel")
        ind_frame.setMinimumHeight(200)
        ind_v = QVBoxLayout(ind_frame)
        ind_v.setContentsMargins(10, 8, 10, 8)
        ind_v.setSpacing(6)

        ind_title = QLabel("Key Indicators")
        ind_title.setObjectName("SectionTitle")
        ind_v.addWidget(ind_title)

        self.indicators_text = QTextEdit()
        self.indicators_text.setReadOnly(True)
        self.indicators_text.setFont(QFont("Cascadia Code", 10))
        self.indicators_text.setPlaceholderText("No event selected yet…")
        self.indicators_text.setStyleSheet("""
            QTextEdit {
                background-color: #0a0a12;
                border: 1px solid #1a1a2c;
                border-radius: 6px;
                padding: 8px;
                color: #c0c0d0;
                font-size: 11px;
            }
        """)
        ind_v.addWidget(self.indicators_text)
        bottom_h.addWidget(ind_frame, stretch=1)

        # Recommendations
        rec_frame = QFrame()
        rec_frame.setObjectName("Panel")
        rec_frame.setMinimumHeight(200)
        rec_v = QVBoxLayout(rec_frame)
        rec_v.setContentsMargins(10, 8, 10, 8)
        rec_v.setSpacing(6)

        rec_title = QLabel("Recommendations")
        rec_title.setObjectName("SectionTitle")
        rec_v.addWidget(rec_title)

        self.recs_text = QTextEdit()
        self.recs_text.setReadOnly(True)
        self.recs_text.setFont(QFont("Cascadia Code", 10))
        self.recs_text.setPlaceholderText("No event selected yet…")
        self.recs_text.setStyleSheet("""
            QTextEdit {
                background-color: #0a0a12;
                border: 1px solid #1a1a2c;
                border-radius: 6px;
                padding: 8px;
                color: #c0c0d0;
                font-size: 11px;
            }
        """)
        rec_v.addWidget(self.recs_text)
        bottom_h.addWidget(rec_frame, stretch=1)

        right_layout.addLayout(bottom_h)
        right_layout.addStretch(1)

        splitter.addWidget(right_scroll)
        splitter.setStretchFactor(0, 0)   # left: don't grow
        splitter.setStretchFactor(1, 1)   # right: take all extra space
        splitter.setSizes([260, 900])

    # ─────────────────────────────────────────────────────────────
    # Chart helpers
    # ─────────────────────────────────────────────────────────────

    def _style_chart_axis(self):
        ax = self.chart_ax
        ax.set_facecolor("#0e0e16")
        ax.tick_params(colors="#8888aa", labelsize=10)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.spines["bottom"].set_color("#1e1e32")
        ax.spines["left"].set_color("#1e1e32")
        ax.grid(True, axis="x", alpha=0.12, color="#3e3e56", linestyle="--")

    def _draw_empty_chart(self):
        self.chart_ax.clear()
        self.chart_ax.set_facecolor("#0e0e16")
        self.chart_ax.text(
            0.5, 0.5,
            "No detection event selected",
            ha="center", va="center",
            color="#444466", fontsize=13,
            fontstyle="italic",
            transform=self.chart_ax.transAxes,
        )
        self.chart_ax.set_xticks([])
        self.chart_ax.set_yticks([])
        for spine in self.chart_ax.spines.values():
            spine.set_color("#1e1e32")
        self.chart_canvas.draw_idle()

    # ─────────────────────────────────────────────────────────────
    # Public API
    # ─────────────────────────────────────────────────────────────

    def add_event(self, event_data, explanation):
        """Add a detection event with its explanation."""
        ts = _time.strftime("%H:%M:%S")
        self._events.append({"event": event_data, "explanation": explanation, "ts": ts})

        label = event_data.get("label", "Unknown")
        src_ip = event_data.get("src_ip", "?")
        confidence = event_data.get("confidence", 0)

        risk = explanation.get("risk_level", {})
        color = risk.get("color", "#6666aa")

        item = QListWidgetItem(
            f"⚡ {label}\n"
            f"   {src_ip}  ·  {confidence:.0%}  ·  {ts}"
        )
        item.setForeground(QColor(color))
        self.event_list.addItem(item)

        # Auto-select newest
        self.event_list.setCurrentRow(self.event_list.count() - 1)

        # Update event counter
        n = self.event_list.count()
        self._event_count_label.setText(f"{n} event{'s' if n != 1 else ''}")

        # Limit memory
        while self.event_list.count() > 200:
            self.event_list.takeItem(0)
            self._events.pop(0)

    # ─────────────────────────────────────────────────────────────
    # Selection handler
    # ─────────────────────────────────────────────────────────────

    def _show_explanation(self, row):
        """Display explanation for the selected event."""
        if row < 0 or row >= len(self._events):
            return

        data = self._events[row]
        event = data["event"]
        expl = data["explanation"]

        # ── Summary ───────────────────────────────────────────────
        self.summary_label.setText(expl.get("summary", ""))
        self.description_label.setText(expl.get("attack_description", ""))

        risk = expl.get("risk_level", {})
        risk_color = risk.get("color", "#6666aa")
        risk_level = risk.get("level", "UNKNOWN")
        self.risk_label.setText(f"Risk Level: {risk_level}")
        self.risk_label.setStyleSheet(
            f"color: {risk_color}; font-weight: 700; font-size: 13px;"
        )

        # ── Confidence gauge ──────────────────────────────────────
        confidence = event.get("confidence", 0)
        self.confidence_gauge.set_value(int(confidence * 100))

        # ── Feature chart ─────────────────────────────────────────
        self._update_chart(expl.get("feature_contributions", []))

        # ── Key indicators ────────────────────────────────────────
        indicators = expl.get("key_indicators", [])
        lines = []
        for ind in indicators:
            lines.append(
                f"▶ {ind['feature']}\n"
                f"   Value : {ind['value']:.4f}  "
                f"({ind['direction']} threshold {ind['threshold']})\n"
                f"   {ind['explanation']}\n"
            )
        self.indicators_text.setPlainText(
            "\n".join(lines) if lines else "No key indicators identified"
        )

        # ── Recommendations ───────────────────────────────────────
        recs = expl.get("recommendations", [])
        self.recs_text.setPlainText(
            "\n".join(f"• {r}" for r in recs) if recs else "No recommendations"
        )

    def _update_chart(self, contributions):
        """Update the horizontal feature importance bar chart."""
        self.chart_ax.clear()
        self._style_chart_axis()

        if not contributions:
            self._draw_empty_chart()
            return

        # Top 10 features, displayed bottom-to-top
        top = contributions[:10]
        features = [c["feature"][:32] for c in reversed(top)]
        importances = [c["importance"] for c in reversed(top)]

        # Two-tone: prominent vs low-importance
        bar_colors = [
            "#00d4ff" if imp > 0.05 else "#1e3a55"
            for imp in importances
        ]
        edge_colors = [
            "#33eeff" if imp > 0.05 else "#2a4a6a"
            for imp in importances
        ]

        bars = self.chart_ax.barh(
            features, importances,
            color=bar_colors, edgecolor=edge_colors,
            linewidth=0.6, height=0.6, alpha=0.92,
        )

        # Value labels to the right of each bar
        x_max = max(importances) if importances else 1
        for bar, imp in zip(bars, importances):
            self.chart_ax.text(
                bar.get_width() + x_max * 0.01,
                bar.get_y() + bar.get_height() / 2,
                f"{imp:.3f}",
                va="center", ha="left",
                color="#a0a0c0", fontsize=9, fontweight="500",
            )

        self.chart_ax.set_xlim(0, x_max * 1.20)
        self.chart_ax.set_xlabel("Importance Score", color="#8888aa", fontsize=11)
        self.chart_ax.set_title(
            "Top Feature Contributions",
            color="#c0c0e0", fontsize=12, pad=8, fontweight="600"
        )
        self.chart_ax.tick_params(colors="#8888aa", labelsize=10)

        self.chart_canvas.draw_idle()
