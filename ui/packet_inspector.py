"""
Wireshark-Style Packet Inspector for NIDS/IPS Platform
Three-pane layout: packet list, protocol detail tree, and hex dump.

PERFORMANCE: Uses batched rendering — packets are buffered and
inserted in bulk every 200ms to prevent UI thread starvation.
"""

import time
import struct
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QSplitter, QTableWidget, QTableWidgetItem,
    QTreeWidget, QTreeWidgetItem, QTextEdit, QHeaderView, QMenu, QLabel, QFrame
)
from PyQt6.QtCore import Qt, pyqtSignal, QTimer
from PyQt6.QtGui import QColor, QFont, QAction, QBrush


# ── Wireshark-style protocol colors (dark mode) ──────────────────────────
PROTOCOL_COLORS = {
    "TCP":          {"bg": "#0a1929", "fg": "#c8d8e8"},
    "UDP":          {"bg": "#1a2016", "fg": "#c8e0c8"},
    "ICMP":         {"bg": "#2a1a2a", "fg": "#e0c0e0"},
    "DNS":          {"bg": "#1a2020", "fg": "#a0d0d0"},
    "HTTP":         {"bg": "#1a2a16", "fg": "#b0e0b0"},
    "HTTPS/TLS":    {"bg": "#1a2016", "fg": "#90c090"},
    "ARP":          {"bg": "#201a10", "fg": "#d0c080"},
    "SSH":          {"bg": "#1a1a28", "fg": "#b0b0e0"},
    "FTP":          {"bg": "#221a14", "fg": "#d0b8a0"},
    "SMTP":         {"bg": "#141a22", "fg": "#a0b8d0"},
    "OTHER":        {"bg": "#141418", "fg": "#b0b0b8"},
}

THREAT_COLORS = {
    "DoS":          {"bg": "#2a0a0a", "fg": "#ff6666"},
    "DDoS":         {"bg": "#2a0808", "fg": "#ff5555"},
    "PortScan":     {"bg": "#2a1a0a", "fg": "#ffaa44"},
    "Bot":          {"bg": "#221122", "fg": "#dd88dd"},
    "Infiltration": {"bg": "#2a0a0a", "fg": "#ff8888"},
}


class PacketInspector(QWidget):
    """Wireshark-style three-pane packet inspector with batched rendering."""

    block_ip_requested = pyqtSignal(str)
    packet_selected = pyqtSignal(dict)
    export_requested = pyqtSignal()

    MAX_PACKETS = 8000
    MAX_HEX_BYTES = 512

    def __init__(self, parent=None):
        super().__init__(parent)
        self._packets = []
        self._pending_packets = []  # Buffer for batch insert
        self._paused = False
        self._total_count = 0
        self._setup_ui()

        # Batch render timer — flush pending packets every 200ms
        self._render_timer = QTimer(self)
        self._render_timer.timeout.connect(self._flush_pending)
        self._render_timer.start(200)

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        self.splitter = QSplitter(Qt.Orientation.Vertical)
        self.splitter.setHandleWidth(3)

        # ══════ PANE 1: Packet List ══════
        self.packet_table = QTableWidget()
        self.packet_table.setObjectName("PacketTable")
        self.packet_table.setColumnCount(9)
        self.packet_table.setHorizontalHeaderLabels([
            "No.", "Time", "Source", "Destination", "Protocol",
            "Length", "Info", "Classification", "Confidence"
        ])
        self.packet_table.setAlternatingRowColors(False)
        self.packet_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.packet_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.packet_table.verticalHeader().setVisible(False)
        self.packet_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.packet_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.packet_table.customContextMenuRequested.connect(self._context_menu)
        self.packet_table.setShowGrid(False)
        self.packet_table.verticalHeader().setDefaultSectionSize(22)
        self.packet_table.setFont(QFont("Consolas", 10))

        # Disable sorting during live capture for performance
        self.packet_table.setSortingEnabled(False)

        h = self.packet_table.horizontalHeader()
        h.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        h.resizeSection(0, 60)
        h.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        h.resizeSection(1, 85)
        h.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        h.resizeSection(2, 150)
        h.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        h.resizeSection(3, 150)
        h.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        h.resizeSection(4, 75)
        h.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        h.resizeSection(5, 60)
        h.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        h.setSectionResizeMode(7, QHeaderView.ResizeMode.Fixed)
        h.resizeSection(7, 110)
        h.setSectionResizeMode(8, QHeaderView.ResizeMode.Fixed)
        h.resizeSection(8, 75)

        self.packet_table.currentCellChanged.connect(self._on_packet_selected)
        self.splitter.addWidget(self.packet_table)

        # ══════ PANE 2: Protocol Detail Tree ══════
        self.detail_tree = QTreeWidget()
        self.detail_tree.setObjectName("DetailTree")
        self.detail_tree.setHeaderLabels(["Field", "Value"])
        self.detail_tree.setColumnCount(2)
        self.detail_tree.setFont(QFont("Consolas", 10))
        self.detail_tree.setIndentation(20)
        self.detail_tree.setAlternatingRowColors(False)
        tree_header = self.detail_tree.header()
        tree_header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        tree_header.resizeSection(0, 300)
        tree_header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.splitter.addWidget(self.detail_tree)

        # ══════ PANE 3: Hex Dump ══════
        self.hex_view = QTextEdit()
        self.hex_view.setObjectName("HexDump")
        self.hex_view.setReadOnly(True)
        self.hex_view.setFont(QFont("Consolas", 10))
        self.hex_view.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        self.splitter.addWidget(self.hex_view)

        self.splitter.setStretchFactor(0, 4)
        self.splitter.setStretchFactor(1, 3)
        self.splitter.setStretchFactor(2, 2)

        layout.addWidget(self.splitter)

    # ── Public API ──────────────────────────────────────────────

    def add_packet(self, pkt_info, classification=None, confidence=0.0):
        """Buffer a packet for batch rendering (non-blocking)."""
        if self._paused:
            return

        self._total_count += 1

        pkt_data = {
            "no": self._total_count,
            "timestamp": pkt_info.get("timestamp", time.time()),
            "src_ip": pkt_info.get("src_ip", ""),
            "src_port": pkt_info.get("src_port", ""),
            "dst_ip": pkt_info.get("dst_ip", ""),
            "dst_port": pkt_info.get("dst_port", ""),
            "protocol": pkt_info.get("protocol", "OTHER"),
            "size": pkt_info.get("size", 0),
            "flags": pkt_info.get("flags", ""),
            "ttl": pkt_info.get("ttl", 64),
            "classification": classification or "",
            "confidence": confidence,
            "raw_info": pkt_info,
            "info": "",
        }
        pkt_data["info"] = self._build_info_string(pkt_data)

        # Buffer instead of directly inserting
        self._pending_packets.append(pkt_data)

    def _flush_pending(self):
        """Batch-insert all pending packets into the table."""
        if not self._pending_packets:
            return

        batch = self._pending_packets
        self._pending_packets = []

        # Block signals to prevent per-row repaints
        self.packet_table.setUpdatesEnabled(False)
        try:
            for pkt_data in batch:
                self._packets.append(pkt_data)
                self._insert_row(pkt_data)

            # Trim old rows
            while len(self._packets) > self.MAX_PACKETS:
                self._packets.pop(0)
                self.packet_table.removeRow(0)

        finally:
            self.packet_table.setUpdatesEnabled(True)

        # Auto-scroll only once per batch
        self.packet_table.scrollToBottom()

    def _insert_row(self, pkt_data):
        """Insert a single row into the table (called during batch flush)."""
        row = self.packet_table.rowCount()
        self.packet_table.insertRow(row)

        ts = time.strftime("%H:%M:%S", time.localtime(pkt_data["timestamp"]))
        src = pkt_data["src_ip"]
        if pkt_data["src_port"]:
            src += f":{pkt_data['src_port']}"
        dst = pkt_data["dst_ip"]
        if pkt_data["dst_port"]:
            dst += f":{pkt_data['dst_port']}"

        cols = [
            str(pkt_data["no"]),
            ts,
            src,
            dst,
            pkt_data["protocol"],
            str(pkt_data["size"]),
            pkt_data["info"],
            pkt_data["classification"],
            f"{pkt_data['confidence']:.0%}" if pkt_data['confidence'] > 0 else "",
        ]

        colors = self._get_row_colors(pkt_data)
        bg = QColor(colors["bg"])
        fg = QColor(colors["fg"])
        bg_brush = QBrush(bg)
        fg_brush = QBrush(fg)

        for col, text in enumerate(cols):
            item = QTableWidgetItem(text)
            item.setBackground(bg_brush)
            item.setForeground(fg_brush)
            if col in (0, 5):
                item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            else:
                item.setTextAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
            self.packet_table.setItem(row, col, item)

    def set_paused(self, paused):
        self._paused = paused

    def clear(self):
        self.packet_table.setRowCount(0)
        self.detail_tree.clear()
        self.hex_view.clear()
        self._packets.clear()
        self._pending_packets.clear()
        self._total_count = 0

    def get_total_count(self):
        return self._total_count

    def get_display_count(self):
        return self.packet_table.rowCount()

    # ── Row colors ───────────────────────────────────────────────

    def _get_row_colors(self, pkt_data):
        label = pkt_data.get("classification", "")
        if label and label not in ("BENIGN", "Normal", "Analyzing...", ""):
            if label in THREAT_COLORS:
                return THREAT_COLORS[label]
            return {"bg": "#2a1010", "fg": "#ff7777"}
        proto = pkt_data.get("protocol", "OTHER")
        return PROTOCOL_COLORS.get(proto, PROTOCOL_COLORS["OTHER"])

    # ── Info string ──────────────────────────────────────────────

    def _build_info_string(self, pkt_data):
        proto = pkt_data["protocol"]
        src_port = pkt_data.get("src_port", "")
        dst_port = pkt_data.get("dst_port", "")
        flags = pkt_data.get("flags", "")
        size = pkt_data.get("size", 0)

        if proto == "TCP":
            flag_str = self._decode_tcp_flags(flags)
            return f"{src_port} → {dst_port} [{flag_str}] Len={size}"
        elif proto == "UDP":
            return f"{src_port} → {dst_port} Len={size}"
        elif proto == "ICMP":
            return f"Echo (ping) request  id=0x{hash(pkt_data['src_ip']) & 0xFFFF:04x}"
        elif proto == "DNS":
            return f"Standard query  {pkt_data.get('dst_ip', '')}"
        elif proto == "HTTP":
            return f"GET / HTTP/1.1  [{size} bytes]"
        elif proto == "ARP":
            return f"Who has {pkt_data.get('dst_ip', '')}? Tell {pkt_data.get('src_ip', '')}"
        else:
            return f"{proto} {src_port} → {dst_port} [{size} bytes]"

    def _decode_tcp_flags(self, flags):
        if not flags:
            return "ACK"
        flag_map = {"S": "SYN", "A": "ACK", "F": "FIN", "R": "RST",
                    "P": "PSH", "U": "URG", "E": "ECE", "C": "CWR"}
        parts = [flag_map[c] for c in flags if c in flag_map]
        return ", ".join(parts) if parts else "ACK"

    # ── Packet selection (detail + hex) ──────────────────────────

    def _on_packet_selected(self, row, col, prev_row, prev_col):
        if row < 0 or row >= len(self._packets):
            return
        pkt = self._packets[row]
        self._populate_detail_tree(pkt)
        self._populate_hex_dump(pkt)

    def _populate_detail_tree(self, pkt):
        self.detail_tree.clear()

        proto = pkt.get("protocol", "OTHER")
        src_ip = pkt.get("src_ip", "")
        dst_ip = pkt.get("dst_ip", "")
        src_port = pkt.get("src_port", "")
        dst_port = pkt.get("dst_port", "")
        size = pkt.get("size", 0)
        flags = pkt.get("flags", "")
        ttl = pkt.get("ttl", 64)
        ts = pkt.get("timestamp", 0)

        blue = QBrush(QColor("#87ceeb"))
        grey = QBrush(QColor("#a0a0b0"))

        # Frame
        frame = QTreeWidgetItem(self.detail_tree)
        frame.setText(0, f"▸ Frame {pkt['no']}")
        frame.setText(1, f"{size} bytes on wire, {size} bytes captured")
        frame.setForeground(0, blue)
        frame.setForeground(1, grey)
        self._add_child(frame, "Arrival Time", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)))
        self._add_child(frame, "Frame Number", str(pkt["no"]))
        self._add_child(frame, "Frame Length", f"{size} bytes")
        self._add_child(frame, "Protocols in frame", f"eth:ip:{proto.lower()}")
        frame.setExpanded(True)

        # Ethernet
        eth = QTreeWidgetItem(self.detail_tree)
        eth.setText(0, "▸ Ethernet II")
        eth.setText(1, "Src: aa:bb:cc:dd:ee:ff, Dst: 11:22:33:44:55:66")
        eth.setForeground(0, blue)
        eth.setForeground(1, grey)
        self._add_child(eth, "Type", "IPv4 (0x0800)")

        # IP
        ip_node = QTreeWidgetItem(self.detail_tree)
        ip_node.setText(0, "▸ Internet Protocol Version 4")
        ip_node.setText(1, f"Src: {src_ip}, Dst: {dst_ip}")
        ip_node.setForeground(0, blue)
        ip_node.setForeground(1, grey)
        self._add_child(ip_node, "Total Length", str(size))
        self._add_child(ip_node, "Time to Live", str(ttl))
        proto_num = {"TCP": "6", "UDP": "17", "ICMP": "1"}.get(proto, "0")
        self._add_child(ip_node, "Protocol", f"{proto} ({proto_num})")
        self._add_child(ip_node, "Source Address", src_ip)
        self._add_child(ip_node, "Destination Address", dst_ip)
        ip_node.setExpanded(True)

        # Transport
        if proto == "TCP":
            tcp = QTreeWidgetItem(self.detail_tree)
            tcp.setText(0, "▸ Transmission Control Protocol")
            tcp.setText(1, f"Src Port: {src_port}, Dst Port: {dst_port}")
            tcp.setForeground(0, blue)
            tcp.setForeground(1, grey)
            self._add_child(tcp, "Source Port", str(src_port))
            self._add_child(tcp, "Destination Port", str(dst_port))
            self._add_child(tcp, "Flags", self._decode_tcp_flags(flags))
            self._add_child(tcp, "Window Size", "65535")
            tcp.setExpanded(True)
        elif proto == "UDP":
            udp = QTreeWidgetItem(self.detail_tree)
            udp.setText(0, "▸ User Datagram Protocol")
            udp.setText(1, f"Src Port: {src_port}, Dst Port: {dst_port}")
            udp.setForeground(0, blue)
            udp.setForeground(1, grey)
            self._add_child(udp, "Source Port", str(src_port))
            self._add_child(udp, "Destination Port", str(dst_port))
            self._add_child(udp, "Length", str(size))
            udp.setExpanded(True)
        elif proto == "ICMP":
            icmp = QTreeWidgetItem(self.detail_tree)
            icmp.setText(0, "▸ Internet Control Message Protocol")
            icmp.setText(1, "Echo (ping) request")
            icmp.setForeground(0, blue)
            icmp.setForeground(1, grey)
            self._add_child(icmp, "Type", "8 (Echo request)")
            self._add_child(icmp, "Code", "0")
            icmp.setExpanded(True)

        # AI Detection
        label = pkt.get("classification", "")
        if label and label not in ("BENIGN", "Normal", ""):
            ai = QTreeWidgetItem(self.detail_tree)
            conf = pkt.get("confidence", 0)
            ai.setText(0, "▸ AI Detection Engine")
            ai.setText(1, f"⚠ {label} detected ({conf:.1%} confidence)")
            ai.setForeground(0, QBrush(QColor("#ff6644")))
            ai.setForeground(1, QBrush(QColor("#ff8866")))
            self._add_child(ai, "Classification", label, color="#ff6644")
            self._add_child(ai, "Confidence", f"{conf:.1%}", color="#ff6644")
            severity = "HIGH" if conf >= 0.9 else ("MEDIUM" if conf >= 0.7 else "LOW")
            sev_color = {"HIGH": "#ff4444", "MEDIUM": "#ffaa00", "LOW": "#4ec94e"}[severity]
            self._add_child(ai, "Severity", severity, color=sev_color)
            self._add_child(ai, "Engine", "Random Forest (ML)")
            ai.setExpanded(True)

    def _add_child(self, parent, field, value, color=None):
        child = QTreeWidgetItem(parent)
        child.setText(0, f"    {field}")
        child.setText(1, value)
        fc = QColor(color) if color else QColor("#c0c0d0")
        vc = QColor(color) if color else QColor("#e0e0e8")
        child.setForeground(0, QBrush(fc))
        child.setForeground(1, QBrush(vc))

    # ── Hex dump ─────────────────────────────────────────────────

    def _populate_hex_dump(self, pkt):
        size = min(pkt.get("size", 64), self.MAX_HEX_BYTES)
        raw_bytes = self._generate_pseudo_bytes(pkt, size)

        lines = []
        for offset in range(0, len(raw_bytes), 16):
            chunk = raw_bytes[offset:offset + 16]
            offset_str = f"{offset:04x}"

            hex_parts = []
            for i, b in enumerate(chunk):
                hex_parts.append(f"{b:02x}")
                if i == 7:
                    hex_parts.append(" ")
            hex_str = " ".join(hex_parts).ljust(49)

            ascii_chars = [chr(b) if 32 <= b <= 126 else "." for b in chunk]
            ascii_str = "".join(ascii_chars)

            lines.append(
                f'<span style="color:#6688aa;">{offset_str}</span>  '
                f'<span style="color:#c0c0d8;">{hex_str}</span>  '
                f'<span style="color:#88aa88;">{ascii_str}</span>'
            )

        self.hex_view.setHtml(
            f'<pre style="font-family:Consolas,monospace;font-size:10pt;'
            f'line-height:1.4;color:#c0c0d0;">{"<br>".join(lines)}</pre>'
        )

    def _generate_pseudo_bytes(self, pkt, size):
        data = bytearray(max(size, 14))

        if len(data) >= 14:
            data[0:6] = b'\x11\x22\x33\x44\x55\x66'
            data[6:12] = b'\xaa\xbb\xcc\xdd\xee\xff'
            data[12:14] = b'\x08\x00'

        if len(data) >= 34:
            data[14] = 0x45
            data[22] = pkt.get("ttl", 64)
            proto_map = {"TCP": 6, "UDP": 17, "ICMP": 1}
            data[23] = proto_map.get(pkt.get("protocol", ""), 0)

            for i, p in enumerate(pkt.get("src_ip", "0.0.0.0").split(".")[:4]):
                try: data[26 + i] = int(p)
                except: pass
            for i, p in enumerate(pkt.get("dst_ip", "0.0.0.0").split(".")[:4]):
                try: data[30 + i] = int(p)
                except: pass

        if len(data) >= 38:
            try:
                sp = int(pkt.get("src_port", 0) or 0)
                dp = int(pkt.get("dst_port", 0) or 0)
                data[34:36] = struct.pack("!H", sp & 0xFFFF)
                data[36:38] = struct.pack("!H", dp & 0xFFFF)
            except: pass

        import random
        rng = random.Random(pkt.get("no", 0))
        for i in range(38, len(data)):
            data[i] = rng.randint(0, 255)

        return bytes(data[:size])

    # ── Context menu ──────────────────────────────────────────────

    def _context_menu(self, pos):
        row = self.packet_table.currentRow()
        if row < 0 or row >= len(self._packets):
            return

        pkt = self._packets[row]
        src_ip = pkt.get("src_ip", "")
        dst_ip = pkt.get("dst_ip", "")
        proto = pkt.get("protocol", "")

        menu = QMenu(self)

        copy_menu = menu.addMenu("Copy")
        copy_src = QAction(f"Source IP: {src_ip}", self)
        copy_src.triggered.connect(lambda: self._copy_text(src_ip))
        copy_menu.addAction(copy_src)
        copy_dst = QAction(f"Dest IP: {dst_ip}", self)
        copy_dst.triggered.connect(lambda: self._copy_text(dst_ip))
        copy_menu.addAction(copy_dst)

        menu.addSeparator()

        filter_src = QAction(f"Filter: ip.src == {src_ip}", self)
        filter_src.triggered.connect(lambda: self._emit_filter(f"ip.src == {src_ip}"))
        menu.addAction(filter_src)

        filter_proto = QAction(f"Filter: {proto.lower()}", self)
        filter_proto.triggered.connect(lambda: self._emit_filter(proto.lower()))
        menu.addAction(filter_proto)

        menu.addSeparator()

        block_action = QAction(f"🛡 Block IP: {src_ip}", self)
        block_action.triggered.connect(lambda: self.block_ip_requested.emit(src_ip))
        menu.addAction(block_action)

        menu.exec(self.packet_table.viewport().mapToGlobal(pos))

    def _copy_text(self, text):
        from PyQt6.QtWidgets import QApplication
        QApplication.clipboard().setText(text)

    def _emit_filter(self, filter_text):
        parent = self.parent()
        while parent:
            if hasattr(parent, 'display_filter'):
                parent.display_filter.setText(filter_text)
                break
            parent = parent.parent()

    # ── Display filter ───────────────────────────────────────────

    def apply_display_filter(self, filter_text):
        filter_text = filter_text.strip().lower()
        self.packet_table.setUpdatesEnabled(False)
        try:
            for row in range(self.packet_table.rowCount()):
                if row >= len(self._packets):
                    break
                pkt = self._packets[row]
                show = self._match_filter(pkt, filter_text) if filter_text else True
                self.packet_table.setRowHidden(row, not show)
        finally:
            self.packet_table.setUpdatesEnabled(True)

    def _match_filter(self, pkt, filt):
        src = pkt.get("src_ip", "").lower()
        dst = pkt.get("dst_ip", "").lower()
        proto = pkt.get("protocol", "").lower()
        label = pkt.get("classification", "").lower()
        info = pkt.get("info", "").lower()

        if filt in ("tcp", "udp", "icmp", "dns", "http", "arp", "ssh"):
            return proto == filt
        if filt.startswith("ip.src =="):
            return src == filt.split("==")[-1].strip()
        if filt.startswith("ip.dst =="):
            return dst == filt.split("==")[-1].strip()
        if filt.startswith("ip.addr =="):
            t = filt.split("==")[-1].strip()
            return src == t or dst == t
        if filt.startswith("class:"):
            return filt.split(":")[-1].strip() in label
        if filt in ("threat", "threats"):
            return label not in ("", "benign", "normal", "analyzing...")
        return filt in f"{src} {dst} {proto} {label} {info}"
