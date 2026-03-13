"""
NexusFirewall — Main Window UI
Military-grade HUD aesthetic with live analytics, threat map, and rule engine.
"""

import time
import random
import hashlib
from collections import deque

from PyQt5.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QPushButton, QLineEdit, QTextEdit, QTableWidget,
    QTableWidgetItem, QHeaderView, QTabWidget, QFrame, QSplitter,
    QComboBox, QSpinBox, QCheckBox, QListWidget, QListWidgetItem,
    QMessageBox, QApplication, QSizePolicy, QScrollArea, QGroupBox,
    QProgressBar, QStackedWidget, QSlider, QDialog, QDialogButtonBox,
    QFormLayout, QAbstractItemView, QMenu, QAction
)
from PyQt5.QtCore import Qt, QTimer, QThread, pyqtSignal, QPoint, QSize
from PyQt5.QtGui import (
    QPainter, QColor, QPen, QBrush, QFont, QLinearGradient,
    QIcon, QPixmap, QPainterPath, QFontDatabase, QCursor
)

from core.firewall_engine import (
    FirewallCore, FirewallRule, RuleType, Action, ThreatLevel
)
from core.worker import FirewallWorker
from ui.widgets import (
    GlowButton, StatusBadge, ThreatMeter, LiveChart,
    PacketTable, RuleEditor, ThreatFeed, StatCard, HexGrid
)


# ══════════════════════════════════════════════════════════════
#  PALETTE
# ══════════════════════════════════════════════════════════════
C = {
    "bg":        "#080c10",
    "bg2":       "#0d1117",
    "bg3":       "#111820",
    "panel":     "#0a1628",
    "border":    "#1a2d4a",
    "border2":   "#0d3060",
    "cyan":      "#00d4ff",
    "cyan_dim":  "#004466",
    "green":     "#00ff88",
    "green_dim": "#003322",
    "red":       "#ff3355",
    "red_dim":   "#330011",
    "orange":    "#ff9000",
    "yellow":    "#ffd700",
    "purple":    "#a855f7",
    "text":      "#b0c8e8",
    "text2":     "#5a7a9a",
    "white":     "#e8f4ff",
    "grid":      "#0a1830",
}

GLOBAL_STYLE = f"""
* {{
    font-family: 'Consolas', 'Courier New', monospace;
    color: {C["text"]};
}}
QMainWindow, QWidget {{
    background-color: {C["bg"]};
}}
QTabWidget::pane {{
    border: 1px solid {C["border"]};
    background: {C["bg2"]};
}}
QTabBar::tab {{
    background: {C["bg3"]};
    color: {C["text2"]};
    padding: 8px 20px;
    border: 1px solid {C["border"]};
    border-bottom: none;
    font-size: 11px;
    letter-spacing: 2px;
    text-transform: uppercase;
}}
QTabBar::tab:selected {{
    background: {C["panel"]};
    color: {C["cyan"]};
    border-top: 2px solid {C["cyan"]};
}}
QScrollBar:vertical {{
    background: {C["bg2"]};
    width: 6px;
    border-radius: 3px;
}}
QScrollBar::handle:vertical {{
    background: {C["border2"]};
    border-radius: 3px;
    min-height: 20px;
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0;
}}
QScrollBar:horizontal {{
    background: {C["bg2"]};
    height: 6px;
    border-radius: 3px;
}}
QScrollBar::handle:horizontal {{
    background: {C["border2"]};
    border-radius: 3px;
}}
QLineEdit {{
    background: {C["bg3"]};
    border: 1px solid {C["border"]};
    border-radius: 4px;
    padding: 6px 10px;
    color: {C["text"]};
    font-size: 12px;
    selection-background-color: {C["cyan_dim"]};
}}
QLineEdit:focus {{
    border-color: {C["cyan"]};
}}
QComboBox {{
    background: {C["bg3"]};
    border: 1px solid {C["border"]};
    border-radius: 4px;
    padding: 6px 10px;
    color: {C["text"]};
}}
QComboBox::drop-down {{
    border: none;
    width: 20px;
}}
QComboBox QAbstractItemView {{
    background: {C["bg3"]};
    border: 1px solid {C["cyan"]};
    selection-background-color: {C["cyan_dim"]};
}}
QTableWidget {{
    background: {C["bg2"]};
    gridline-color: {C["border"]};
    border: 1px solid {C["border"]};
    border-radius: 4px;
    outline: 0;
}}
QTableWidget::item {{
    padding: 4px 8px;
    border: none;
}}
QTableWidget::item:selected {{
    background: {C["cyan_dim"]};
    color: {C["cyan"]};
}}
QHeaderView::section {{
    background: {C["bg3"]};
    color: {C["cyan"]};
    padding: 6px 8px;
    border: none;
    border-bottom: 1px solid {C["border"]};
    font-size: 10px;
    letter-spacing: 1px;
    text-transform: uppercase;
}}
QTextEdit {{
    background: {C["bg2"]};
    border: 1px solid {C["border"]};
    border-radius: 4px;
    color: {C["text"]};
    font-size: 11px;
}}
QGroupBox {{
    border: 1px solid {C["border"]};
    border-radius: 6px;
    margin-top: 12px;
    padding: 10px;
    font-size: 10px;
    letter-spacing: 2px;
    text-transform: uppercase;
    color: {C["text2"]};
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 4px;
}}
QProgressBar {{
    background: {C["bg3"]};
    border: 1px solid {C["border"]};
    border-radius: 3px;
    height: 6px;
    text-align: center;
}}
QProgressBar::chunk {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 {C["cyan"]}, stop:1 {C["green"]});
    border-radius: 3px;
}}
"""


# ══════════════════════════════════════════════════════════════
#  MAIN WINDOW
# ══════════════════════════════════════════════════════════════

class NexusFirewallWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.core   = FirewallCore()
        self.worker = None
        self._packet_buffer = deque(maxlen=2000)
        self._threat_buffer = deque(maxlen=500)
        self._rule_map      = {}

        self._setup_window()
        self._build_ui()
        self._connect_timers()
        self.setStyleSheet(GLOBAL_STYLE)

    # ─── Window bootstrap ─────────────────────────────────────
    def _setup_window(self):
        self.setWindowTitle("NEXUS FIREWALL  ///  NETWORK DEFENSE SYSTEM")
        screen = QApplication.primaryScreen().geometry()
        w = int(screen.width() * 0.88)
        h = int(screen.height() * 0.88)
        self.resize(w, h)
        self.move(
            (screen.width()  - w) // 2,
            (screen.height() - h) // 2,
        )

    # ─── UI Build ─────────────────────────────────────────────
    def _build_ui(self):
        root = QWidget()
        root_layout = QVBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)
        self.setCentralWidget(root)

        root_layout.addWidget(self._build_topbar())
        root_layout.addWidget(self._build_stats_row())

        tabs = QTabWidget()
        tabs.setDocumentMode(True)
        tabs.addTab(self._build_dashboard_tab(),   "  ◈  DASHBOARD  ")
        tabs.addTab(self._build_traffic_tab(),     "  ◉  LIVE TRAFFIC  ")
        tabs.addTab(self._build_rules_tab(),       "  ⊟  RULE ENGINE  ")
        tabs.addTab(self._build_threats_tab(),     "  ⚠  THREAT INTEL  ")
        tabs.addTab(self._build_domains_tab(),     "  ◎  DOMAIN FILTER  ")
        tabs.addTab(self._build_logs_tab(),        "  ≡  SYSTEM LOGS  ")
        root_layout.addWidget(tabs)

        root_layout.addWidget(self._build_statusbar())

    # ── TOP BAR ───────────────────────────────────────────────
    def _build_topbar(self) -> QWidget:
        bar = QWidget()
        bar.setFixedHeight(56)
        bar.setStyleSheet(f"""
            background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                stop:0 #050a14, stop:0.5 #0a1628, stop:1 #050a14);
            border-bottom: 1px solid {C["border"]};
        """)
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(20, 0, 20, 0)

        # Logo
        logo = QLabel("⬡ NEXUS")
        logo.setStyleSheet(f"""
            font-size: 22px;
            font-weight: bold;
            color: {C["cyan"]};
            letter-spacing: 6px;
        """)

        subtitle = QLabel("FIREWALL  ///  NETWORK DEFENSE SYSTEM  v2.0")
        subtitle.setStyleSheet(f"color: {C["text2"]}; font-size: 10px; letter-spacing: 3px;")

        layout.addWidget(logo)
        layout.addWidget(subtitle)
        layout.addStretch()

        # Control buttons
        self.btn_start = self._make_btn("▶  ENGAGE", C["green"], self.start_firewall)
        self.btn_stop  = self._make_btn("■  HALT",   C["red"],   self.stop_firewall)
        self.btn_stop.setEnabled(False)

        self.status_label = QLabel("● OFFLINE")
        self.status_label.setStyleSheet(f"color: {C['text2']}; font-size: 11px; letter-spacing: 2px;")

        layout.addWidget(self.status_label)
        layout.addSpacing(16)
        layout.addWidget(self.btn_start)
        layout.addWidget(self.btn_stop)
        return bar

    def _make_btn(self, text: str, color: str, slot) -> QPushButton:
        btn = QPushButton(text)
        btn.setFixedHeight(32)
        btn.setMinimumWidth(130)
        btn.setCursor(QCursor(Qt.PointingHandCursor))
        btn.setStyleSheet(f"""
            QPushButton {{
                background: transparent;
                border: 1px solid {color};
                color: {color};
                font-size: 11px;
                letter-spacing: 2px;
                border-radius: 3px;
                padding: 0 16px;
            }}
            QPushButton:hover {{
                background: {color}22;
            }}
            QPushButton:pressed {{
                background: {color}44;
            }}
            QPushButton:disabled {{
                border-color: {C["border"]};
                color: {C["text2"]};
            }}
        """)
        btn.clicked.connect(slot)
        return btn

    # ── STATS ROW ─────────────────────────────────────────────
    def _build_stats_row(self) -> QWidget:
        row = QWidget()
        row.setFixedHeight(72)
        row.setStyleSheet(f"background: {C['bg2']}; border-bottom: 1px solid {C['border']};")
        layout = QHBoxLayout(row)
        layout.setContentsMargins(20, 8, 20, 8)

        self.stat_total    = self._stat_card("TOTAL PACKETS", "0",      C["cyan"])
        self.stat_blocked  = self._stat_card("BLOCKED",       "0",      C["red"])
        self.stat_allowed  = self._stat_card("ALLOWED",       "0",      C["green"])
        self.stat_threats  = self._stat_card("THREATS",       "0",      C["orange"])
        self.stat_pps      = self._stat_card("PKT/SEC",       "0.0",    C["purple"])
        self.stat_rules    = self._stat_card("ACTIVE RULES",  "0",      C["yellow"])

        for card in [self.stat_total, self.stat_blocked, self.stat_allowed,
                     self.stat_threats, self.stat_pps, self.stat_rules]:
            layout.addWidget(card)

        return row

    def _stat_card(self, label: str, value: str, color: str) -> QWidget:
        w = QWidget()
        w.setStyleSheet(f"""
            QWidget {{
                background: {C['bg3']};
                border: 1px solid {C['border']};
                border-radius: 4px;
            }}
        """)
        v = QVBoxLayout(w)
        v.setContentsMargins(14, 6, 14, 6)
        v.setSpacing(2)

        lbl = QLabel(label)
        lbl.setStyleSheet(f"font-size: 9px; letter-spacing: 2px; color: {C['text2']}; border: none; background: transparent;")

        val = QLabel(value)
        val.setStyleSheet(f"font-size: 20px; font-weight: bold; color: {color}; border: none; background: transparent;")
        val.setObjectName("value")

        v.addWidget(lbl)
        v.addWidget(val)
        w.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        return w

    def _update_stat_card(self, card: QWidget, value: str):
        lbl = card.findChild(QLabel, "value")
        if lbl:
            lbl.setText(value)

    # ── DASHBOARD TAB ─────────────────────────────────────────
    def _build_dashboard_tab(self) -> QWidget:
        tab = QWidget()
        layout = QGridLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        # Live chart
        self.chart_widget = LiveChartWidget()
        self.chart_widget.setMinimumHeight(200)
        layout.addWidget(self._wrap_panel("LIVE PACKET RATE", self.chart_widget), 0, 0, 1, 2)

        # Protocol breakdown
        self.proto_chart = ProtoBarWidget()
        layout.addWidget(self._wrap_panel("PROTOCOL BREAKDOWN", self.proto_chart), 0, 2, 1, 1)

        # Threat meter
        self.threat_meter = ThreatMeterWidget()
        layout.addWidget(self._wrap_panel("THREAT LEVEL", self.threat_meter), 1, 0)

        # Top talkers
        self.top_talkers_table = self._make_table(["IP ADDRESS", "PACKETS", "RISK SCORE"])
        layout.addWidget(self._wrap_panel("TOP TALKERS", self.top_talkers_table), 1, 1)

        # Recent threats
        self.recent_threats_list = RecentThreatWidget()
        layout.addWidget(self._wrap_panel("RECENT THREATS", self.recent_threats_list), 1, 2)

        layout.setColumnStretch(0, 1)
        layout.setColumnStretch(1, 2)
        layout.setColumnStretch(2, 2)
        layout.setRowStretch(0, 2)
        layout.setRowStretch(1, 3)
        return tab

    # ── LIVE TRAFFIC TAB ──────────────────────────────────────
    def _build_traffic_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)

        # Toolbar
        toolbar = QWidget()
        tl = QHBoxLayout(toolbar)
        tl.setContentsMargins(0, 0, 0, 0)

        self.traffic_filter = QLineEdit()
        self.traffic_filter.setPlaceholderText("Filter traffic… (IP, port, protocol, action)")
        self.traffic_filter.textChanged.connect(self._apply_traffic_filter)
        self.traffic_filter.setMaximumWidth(350)

        self.traffic_proto_filter = QComboBox()
        self.traffic_proto_filter.addItems(["ALL PROTOCOLS", "TCP", "UDP", "ICMP"])
        self.traffic_proto_filter.currentIndexChanged.connect(self._apply_traffic_filter)

        self.traffic_action_filter = QComboBox()
        self.traffic_action_filter.addItems(["ALL ACTIONS", "ALLOW", "BLOCK", "LOG"])
        self.traffic_action_filter.currentIndexChanged.connect(self._apply_traffic_filter)

        btn_clear = self._make_btn("✕ CLEAR", C["text2"], self._clear_traffic)
        btn_clear.setMaximumWidth(90)

        self.auto_scroll_cb = QCheckBox("AUTO-SCROLL")
        self.auto_scroll_cb.setChecked(True)
        self.auto_scroll_cb.setStyleSheet(f"color: {C['text2']}; font-size: 10px; letter-spacing: 1px;")

        tl.addWidget(QLabel("FILTER:"))
        tl.addWidget(self.traffic_filter)
        tl.addWidget(self.traffic_proto_filter)
        tl.addWidget(self.traffic_action_filter)
        tl.addStretch()
        tl.addWidget(self.auto_scroll_cb)
        tl.addWidget(btn_clear)

        # Traffic table
        self.traffic_table = self._make_table(
            ["TIMESTAMP", "SOURCE", "DESTINATION", "PROTOCOL", "ACTION", "SIZE", "FLAGS"]
        )
        self.traffic_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.traffic_table.customContextMenuRequested.connect(self._traffic_context_menu)

        layout.addWidget(toolbar)
        layout.addSpacing(6)
        layout.addWidget(self.traffic_table)
        return tab

    # ── RULE ENGINE TAB ───────────────────────────────────────
    def _build_rules_tab(self) -> QWidget:
        tab = QWidget()
        layout = QHBoxLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)

        # Left – rule list
        left = QWidget()
        ll   = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 0, 0)

        self.rule_table = self._make_table(
            ["ID", "TYPE", "VALUE", "ACTION", "PRIORITY", "HITS", "TAG"]
        )
        self.rule_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.rule_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.rule_table.customContextMenuRequested.connect(self._rule_context_menu)

        btn_row = QHBoxLayout()
        btn_del    = self._make_btn("✕ REMOVE",  C["red"],    self._delete_selected_rule)
        btn_toggle = self._make_btn("⊞ TOGGLE",  C["yellow"], self._toggle_selected_rule)
        btn_export = self._make_btn("↓ EXPORT",  C["text2"],  self._export_rules)
        btn_row.addWidget(btn_del)
        btn_row.addWidget(btn_toggle)
        btn_row.addWidget(btn_export)
        btn_row.addStretch()

        ll.addWidget(self.rule_table)
        ll.addLayout(btn_row)

        # Right – rule editor
        right = QWidget()
        right.setFixedWidth(320)
        rl    = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)

        rl.addWidget(self._wrap_panel("ADD NEW RULE", self._build_rule_form()))

        layout.addWidget(self._wrap_panel("RULE TABLE", left))
        layout.addWidget(right)
        return tab

    def _build_rule_form(self) -> QWidget:
        form = QWidget()
        fl   = QFormLayout(form)
        fl.setLabelAlignment(Qt.AlignRight)
        fl.setVerticalSpacing(10)

        self.rf_type = QComboBox()
        for rt in RuleType:
            self.rf_type.addItem(rt.value.replace("_", " ").upper(), rt)

        self.rf_value    = QLineEdit()
        self.rf_value.setPlaceholderText("192.168.1.1  /  80  /  TCP  /  10.0.0.0/8")
        self.rf_action   = QComboBox()
        for a in Action:
            self.rf_action.addItem(a.name, a)

        self.rf_priority = QSpinBox()
        self.rf_priority.setRange(1, 999)
        self.rf_priority.setValue(100)
        self.rf_priority.setStyleSheet(f"background: {C['bg3']}; border: 1px solid {C['border']}; padding: 4px;")

        self.rf_desc = QLineEdit()
        self.rf_desc.setPlaceholderText("Optional description…")

        self.rf_tag = QComboBox()
        self.rf_tag.addItems(["user", "system", "geo", "threat", "temp"])

        fl.addRow("TYPE:", self.rf_type)
        fl.addRow("VALUE:", self.rf_value)
        fl.addRow("ACTION:", self.rf_action)
        fl.addRow("PRIORITY:", self.rf_priority)
        fl.addRow("DESC:", self.rf_desc)
        fl.addRow("TAG:", self.rf_tag)

        btn_add = self._make_btn("+ ADD RULE", C["cyan"], self._add_rule_from_form)
        btn_add.setFixedHeight(38)

        container = QVBoxLayout()
        container.addWidget(form)
        container.addSpacing(8)
        container.addWidget(btn_add)

        w = QWidget()
        w.setLayout(container)
        return w

    # ── THREATS TAB ───────────────────────────────────────────
    def _build_threats_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)

        # Threat table
        self.threat_table = self._make_table(
            ["TIME", "TYPE", "SOURCE IP", "LEVEL", "DESCRIPTION", "MITIGATED"]
        )
        self.threat_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.threat_table.customContextMenuRequested.connect(self._threat_context_menu)

        # IP Risk panel
        risk_row = QHBoxLayout()
        self.risk_ip_input = QLineEdit()
        self.risk_ip_input.setPlaceholderText("Enter IP to check risk score…")
        self.risk_ip_input.setMaximumWidth(220)
        btn_check = self._make_btn("CHECK", C["cyan"], self._check_ip_risk)
        self.risk_result = QLabel("—")
        self.risk_result.setStyleSheet(f"color: {C['cyan']}; font-size: 13px;")
        btn_unblock = self._make_btn("UNBLOCK IP", C["green"], self._unblock_ip)

        risk_row.addWidget(QLabel("IP LOOKUP:"))
        risk_row.addWidget(self.risk_ip_input)
        risk_row.addWidget(btn_check)
        risk_row.addWidget(self.risk_result)
        risk_row.addStretch()
        risk_row.addWidget(btn_unblock)

        # Blocked IPs
        self.blocked_ip_list = self._make_table(["BLOCKED IP", "REASON", "TIME"])

        layout.addLayout(risk_row)
        layout.addSpacing(8)
        layout.addWidget(self._wrap_panel("THREAT LOG", self.threat_table), 2)
        layout.addWidget(self._wrap_panel("AUTO-BLOCKED IPs", self.blocked_ip_list), 1)
        return tab

    # ── DOMAIN FILTER TAB ────────────────────────────────────
    def _build_domains_tab(self) -> QWidget:
        tab = QWidget()
        layout = QHBoxLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)

        # Domain list
        self.domain_table = self._make_table(["DOMAIN", "RESOLVED IP", "STATUS", "HITS"])
        self.domain_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.domain_table.customContextMenuRequested.connect(self._domain_context_menu)

        # Add form
        add_panel = QWidget()
        add_panel.setFixedWidth(300)
        apl = QVBoxLayout(add_panel)

        self.domain_input = QLineEdit()
        self.domain_input.setPlaceholderText("www.example.com")
        self.domain_input.returnPressed.connect(self._add_domain)

        btn_add = self._make_btn("+ ADD DOMAIN", C["red"], self._add_domain)
        btn_add.setFixedHeight(36)

        # Preset lists
        presets_label = QLabel("QUICK BLOCK PRESETS")
        presets_label.setStyleSheet(f"color: {C['text2']}; font-size: 9px; letter-spacing: 2px; margin-top: 16px;")

        preset_lists = [
            ("SOCIAL MEDIA",   ["facebook.com", "twitter.com", "instagram.com", "tiktok.com"]),
            ("ADS / TRACKING", ["doubleclick.net", "googleadservices.com", "googlesyndication.com"]),
            ("KNOWN MALWARE",  ["malware.com", "phishing-site.net"]),
        ]
        self.preset_btns = []
        for name, domains in preset_lists:
            btn = QPushButton(f"  {name}")
            btn.setStyleSheet(f"""
                QPushButton {{
                    background: {C['bg3']};
                    border: 1px solid {C['border']};
                    color: {C['text']};
                    padding: 6px 10px;
                    font-size: 10px;
                    letter-spacing: 1px;
                    text-align: left;
                    border-radius: 3px;
                }}
                QPushButton:hover {{
                    border-color: {C['red']};
                    color: {C['red']};
                }}
            """)
            btn.clicked.connect(lambda _, d=domains: self._add_domain_list(d))
            self.preset_btns.append(btn)

        apl.addWidget(QLabel("DOMAIN TO BLOCK:"))
        apl.addWidget(self.domain_input)
        apl.addSpacing(4)
        apl.addWidget(btn_add)
        apl.addWidget(presets_label)
        for b in self.preset_btns:
            apl.addWidget(b)
        apl.addStretch()

        layout.addWidget(self._wrap_panel("BLOCKED DOMAINS", self.domain_table))
        layout.addWidget(self._wrap_panel("ADD / PRESETS", add_panel))
        return tab

    # ── LOGS TAB ─────────────────────────────────────────────
    def _build_logs_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)

        toolbar = QHBoxLayout()
        self.log_level_filter = QComboBox()
        self.log_level_filter.addItems(["ALL", "INFO", "SUCCESS", "WARNING", "ERROR", "CRITICAL"])
        self.log_level_filter.currentIndexChanged.connect(self._filter_logs)

        self.log_search = QLineEdit()
        self.log_search.setPlaceholderText("Search logs…")
        self.log_search.textChanged.connect(self._filter_logs)
        self.log_search.setMaximumWidth(300)

        btn_clear_log = self._make_btn("✕ CLEAR", C["text2"], self._clear_logs)

        toolbar.addWidget(QLabel("LEVEL:"))
        toolbar.addWidget(self.log_level_filter)
        toolbar.addWidget(self.log_search)
        toolbar.addStretch()
        toolbar.addWidget(btn_clear_log)

        self.log_area = QTextEdit()
        self.log_area.setReadOnly(True)
        self.log_area.setStyleSheet(f"""
            QTextEdit {{
                background: {C['bg2']};
                color: {C['text']};
                border: 1px solid {C['border']};
                font-family: Consolas, monospace;
                font-size: 11px;
            }}
        """)

        layout.addLayout(toolbar)
        layout.addSpacing(6)
        layout.addWidget(self.log_area)
        return tab

    # ── STATUS BAR ────────────────────────────────────────────
    def _build_statusbar(self) -> QWidget:
        bar = QWidget()
        bar.setFixedHeight(24)
        bar.setStyleSheet(f"background: {C['bg3']}; border-top: 1px solid {C['border']};")
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(16, 0, 16, 0)

        self.sb_left   = QLabel("NEXUS FIREWALL  ///  READY")
        self.sb_left.setStyleSheet(f"color: {C['text2']}; font-size: 9px; letter-spacing: 2px;")
        self.sb_time   = QLabel("")
        self.sb_time.setStyleSheet(f"color: {C['text2']}; font-size: 9px; letter-spacing: 1px;")
        self.sb_mode   = QLabel("MODE: SIMULATION")
        self.sb_mode.setStyleSheet(f"color: {C['purple']}; font-size: 9px; letter-spacing: 2px;")

        layout.addWidget(self.sb_left)
        layout.addStretch()
        layout.addWidget(self.sb_mode)
        layout.addSpacing(20)
        layout.addWidget(self.sb_time)
        return bar

    # ─── HELPERS ──────────────────────────────────────────────
    def _wrap_panel(self, title: str, inner: QWidget) -> QWidget:
        outer = QWidget()
        outer.setStyleSheet(f"""
            QWidget {{
                background: {C['panel']};
                border: 1px solid {C['border']};
                border-radius: 5px;
            }}
        """)
        vl = QVBoxLayout(outer)
        vl.setContentsMargins(0, 0, 0, 0)
        vl.setSpacing(0)

        header = QWidget()
        header.setFixedHeight(28)
        header.setStyleSheet(f"""
            background: {C['bg3']};
            border-bottom: 1px solid {C['border']};
            border-radius: 5px 5px 0 0;
        """)
        hl = QHBoxLayout(header)
        hl.setContentsMargins(10, 0, 10, 0)
        lbl = QLabel(title)
        lbl.setStyleSheet(f"font-size: 9px; letter-spacing: 2px; color: {C['text2']}; background: transparent; border: none;")
        hl.addWidget(lbl)

        inner_wrap = QWidget()
        inner_wrap.setStyleSheet("background: transparent; border: none;")
        iw = QVBoxLayout(inner_wrap)
        iw.setContentsMargins(8, 8, 8, 8)
        iw.addWidget(inner)

        vl.addWidget(header)
        vl.addWidget(inner_wrap)
        return outer

    def _make_table(self, headers: list) -> QTableWidget:
        t = QTableWidget(0, len(headers))
        t.setHorizontalHeaderLabels(headers)
        t.setEditTriggers(QTableWidget.NoEditTriggers)
        t.setSelectionBehavior(QAbstractItemView.SelectRows)
        t.setAlternatingRowColors(True)
        t.setStyleSheet(t.styleSheet() + f"""
            QTableWidget {{ alternate-background-color: {C['bg3']}; }}
        """)
        h = t.horizontalHeader()
        h.setStretchLastSection(True)
        h.setSectionResizeMode(QHeaderView.ResizeToContents)
        t.verticalHeader().setVisible(False)
        t.setShowGrid(True)
        return t

    # ─── TIMERS ───────────────────────────────────────────────
    def _connect_timers(self):
        self._clock_timer = QTimer()
        self._clock_timer.timeout.connect(self._update_clock)
        self._clock_timer.start(1000)

        self._chart_timer = QTimer()
        self._chart_timer.timeout.connect(self._refresh_chart)
        self._chart_timer.start(500)

    def _update_clock(self):
        ts = time.strftime("%Y-%m-%d  %H:%M:%S UTC")
        self.sb_time.setText(ts)

    def _refresh_chart(self):
        hist = self.core.stats.get_pps_history()
        if hist and hasattr(self, "chart_widget"):
            self.chart_widget.push_value(hist[-1][1] if hist else 0)

    # ─── FIREWALL CONTROL ─────────────────────────────────────
    def start_firewall(self):
        if self.worker:
            return
        self.worker = FirewallWorker(self.core)
        self.worker.packet_signal.connect(self._on_packet)
        self.worker.threat_signal.connect(self._on_threat)
        self.worker.stats_signal.connect(self._on_stats)
        self.worker.log_signal.connect(self._on_log)
        self.worker.status_signal.connect(self._on_status)
        self.worker.error_signal.connect(self._on_error)
        self.worker.start()

        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self._on_log("NexusFirewall engaged.", "success")

    def stop_firewall(self):
        if not self.worker:
            return
        self.worker.stop()
        self.worker.quit()
        self.worker.wait(3000)
        self.worker = None
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self._on_log("NexusFirewall halted.", "warning")
        self._on_status("STOPPED")

    # ─── SLOT HANDLERS ────────────────────────────────────────
    def _on_packet(self, info: dict):
        self._packet_buffer.append(info)
        # Add to traffic table (throttle to 200 visible rows max)
        t = self.traffic_table
        if t.rowCount() > 1800:
            t.removeRow(0)
        row = t.rowCount()
        t.insertRow(row)

        ts  = time.strftime("%H:%M:%S", time.localtime(info["ts"]))
        action = info["action"]
        color  = {
            "ALLOW": C["green"],
            "BLOCK": C["red"],
            "LOG":   C["yellow"],
        }.get(action, C["text"])

        cells = [ts, info["src"], info["dst"], info["proto"], action,
                 f"{info['size']} B", ""]
        for col, val in enumerate(cells):
            item = QTableWidgetItem(val)
            item.setForeground(QColor(color if col == 4 else C["text"]))
            t.setItem(row, col, item)

        if self.auto_scroll_cb.isChecked():
            t.scrollToBottom()

        self._apply_traffic_filter()

    def _on_threat(self, info: dict):
        self._threat_buffer.append(info)
        t = self.threat_table
        row = t.rowCount()
        t.insertRow(row)

        ts   = time.strftime("%H:%M:%S", time.localtime(info["timestamp"]))
        lvl  = info["level"]
        clr  = {
            "LOW":      C["yellow"],
            "MEDIUM":   C["orange"],
            "HIGH":     C["red"],
            "CRITICAL": "#ff0055",
        }.get(lvl, C["text"])

        vals = [ts, info["type"], info["src_ip"], lvl,
                info["description"], "✓" if info["mitigated"] else "—"]
        for col, v in enumerate(vals):
            item = QTableWidgetItem(v)
            item.setForeground(QColor(clr if col == 3 else C["text"]))
            t.setItem(row, col, item)

        t.scrollToBottom()

        # Update recent threats on dashboard
        if hasattr(self, "recent_threats_list"):
            self.recent_threats_list.add_threat(info)

        # Update threat meter
        if hasattr(self, "threat_meter"):
            level_val = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
            self.threat_meter.set_level(level_val.get(lvl, 0))

    def _on_stats(self, data: dict):
        s = data.get("stats", {})
        self._update_stat_card(self.stat_total,   f"{s.get('total', 0):,}")
        self._update_stat_card(self.stat_blocked,  f"{s.get('blocked', 0):,}")
        self._update_stat_card(self.stat_allowed,  f"{s.get('allowed', 0):,}")
        self._update_stat_card(self.stat_threats,  f"{s.get('threats', 0):,}")
        self._update_stat_card(self.stat_pps,      f"{s.get('pps', 0.0):.1f}")

        r = data.get("rules", {})
        self._update_stat_card(self.stat_rules, str(r.get("active", 0)))

        # Protocol breakdown
        if hasattr(self, "proto_chart"):
            self.proto_chart.update_data(s.get("proto_breakdown", {}))

        # Top talkers
        talkers = s.get("top_talkers", [])
        t = self.top_talkers_table
        t.setRowCount(0)
        for ip, count in talkers[:8]:
            row = t.rowCount()
            t.insertRow(row)
            risk = self.core.threat_intel.get_risk_score(ip)
            clr  = C["red"] if risk > 50 else (C["orange"] if risk > 20 else C["text"])
            for col, val in enumerate([ip, str(count), f"{risk:.0f}"]):
                item = QTableWidgetItem(val)
                item.setForeground(QColor(clr))
                t.setItem(row, col, item)

    def _on_log(self, msg: str, level: str = "info"):
        level_colors = {
            "info":     C["text"],
            "success":  C["green"],
            "warning":  C["orange"],
            "error":    C["red"],
            "critical": "#ff0055",
        }
        clr  = level_colors.get(level, C["text"])
        ts   = time.strftime("%H:%M:%S")
        tag  = level.upper().ljust(8)
        html = (f'<span style="color:{C["text2"]}">[{ts}]</span> '
                f'<span style="color:{clr}">{tag}</span> '
                f'<span style="color:{C["text"]}">{msg}</span>')
        self.log_area.append(html)
        self.sb_left.setText(msg[:80])

    def _on_status(self, status: str):
        clr = {
            "ACTIVE":     C["green"],
            "SIMULATION": C["purple"],
            "STOPPED":    C["red"],
            "ERROR":      C["red"],
            "STARTING":   C["yellow"],
        }.get(status, C["text2"])
        self.status_label.setText(f"● {status}")
        self.status_label.setStyleSheet(f"color: {clr}; font-size: 11px; letter-spacing: 2px;")
        self.sb_mode.setText(f"MODE: {status}")
        self.sb_mode.setStyleSheet(f"color: {clr}; font-size: 9px; letter-spacing: 2px;")

    def _on_error(self, msg: str):
        QMessageBox.critical(self, "NEXUS — CRITICAL ERROR", msg)
        self._on_log(msg, "critical")

    # ─── RULES ────────────────────────────────────────────────
    def _add_rule_from_form(self):
        rt     = self.rf_type.currentData()
        value  = self.rf_value.text().strip()
        action = self.rf_action.currentData()
        prio   = self.rf_priority.value()
        desc   = self.rf_desc.text().strip()
        tag    = self.rf_tag.currentText()

        if not value:
            QMessageBox.warning(self, "Invalid", "Rule value cannot be empty.")
            return

        rule_id = f"{rt.value}_{hashlib.md5(value.encode()).hexdigest()[:8]}"
        rule = FirewallRule(
            rule_id=rule_id, rule_type=rt, value=value,
            action=action, priority=prio, description=desc, tag=tag,
        )
        if self.core.add_rule(rule):
            self._refresh_rule_table()
            self._on_log(f"Rule added: [{rt.value}] {value} → {action.name}", "success")
            self.rf_value.clear()
            self.rf_desc.clear()
        else:
            QMessageBox.warning(self, "Duplicate", "A rule with this ID already exists.")

    def _refresh_rule_table(self):
        rules = self.core.rule_engine.get_all_rules()
        t = self.rule_table
        t.setRowCount(0)
        self._rule_map = {}
        for rule in rules:
            row = t.rowCount()
            t.insertRow(row)
            self._rule_map[row] = rule.rule_id
            clr = {
                Action.ALLOW: C["green"],
                Action.BLOCK: C["red"],
                Action.LOG:   C["yellow"],
            }.get(rule.action, C["text"])
            vals = [
                rule.rule_id[:20],
                rule.rule_type.value.upper(),
                rule.value,
                rule.action.name,
                str(rule.priority),
                str(rule.hit_count),
                rule.tag,
            ]
            for col, val in enumerate(vals):
                item = QTableWidgetItem(val)
                item.setForeground(QColor(clr if col == 3 else C["text"]))
                if not rule.enabled:
                    item.setForeground(QColor(C["text2"]))
                t.setItem(row, col, item)

    def _delete_selected_rule(self):
        row = self.rule_table.currentRow()
        if row < 0:
            return
        rule_id = self._rule_map.get(row)
        if rule_id and self.core.remove_rule(rule_id):
            self._refresh_rule_table()
            self._on_log(f"Rule removed: {rule_id}", "warning")

    def _toggle_selected_rule(self):
        row = self.rule_table.currentRow()
        if row < 0:
            return
        rule_id = self._rule_map.get(row)
        for rule in self.core.rule_engine.get_all_rules():
            if rule.rule_id == rule_id:
                rule.enabled = not rule.enabled
                self._refresh_rule_table()
                break

    def _export_rules(self):
        import json
        rules = [r.to_dict() for r in self.core.rule_engine.get_all_rules()]
        path  = "nexus_rules_export.json"
        with open(path, "w") as f:
            json.dump(rules, f, indent=2)
        self._on_log(f"Rules exported → {path}", "success")

    # ─── DOMAINS ──────────────────────────────────────────────
    def _add_domain(self):
        domain = self.domain_input.text().strip()
        if not domain:
            return
        self._block_domain(domain)
        self.domain_input.clear()

    def _add_domain_list(self, domains: list):
        for d in domains:
            self._block_domain(d)

    def _block_domain(self, domain: str):
        ip = self.core.block_domain(domain)
        t  = self.domain_table
        row = t.rowCount()
        t.insertRow(row)
        status = "RESOLVED" if ip else "UNRESOLVED"
        clr    = C["red"] if ip else C["orange"]
        for col, val in enumerate([domain, ip or "—", status, "0"]):
            item = QTableWidgetItem(val)
            item.setForeground(QColor(clr if col == 2 else C["text"]))
            t.setItem(row, col, item)
        self._on_log(f"Domain blocked: {domain} ({ip or 'unresolved'})", "warning")

    # ─── THREAT ACTIONS ───────────────────────────────────────
    def _check_ip_risk(self):
        ip    = self.risk_ip_input.text().strip()
        score = self.core.threat_intel.get_risk_score(ip)
        lvl   = ("SAFE" if score < 10 else "LOW" if score < 40
                  else "MEDIUM" if score < 80 else "HIGH" if score < 150 else "CRITICAL")
        clr   = C["green"] if score < 10 else C["yellow"] if score < 40 else C["orange"] if score < 80 else C["red"]
        self.risk_result.setText(f"Score: {score:.1f}  [{lvl}]")
        self.risk_result.setStyleSheet(f"color: {clr}; font-size: 12px;")

    def _unblock_ip(self):
        ip = self.risk_ip_input.text().strip()
        if ip:
            self.core.unblock_ip(ip)
            self._on_log(f"Unblocked: {ip}", "success")
            self.risk_result.setText("Unblocked ✓")
            self.risk_result.setStyleSheet(f"color: {C['green']};")

    # ─── CONTEXT MENUS ────────────────────────────────────────
    def _traffic_context_menu(self, pos: QPoint):
        row = self.traffic_table.rowAt(pos.y())
        if row < 0:
            return
        ip_item = self.traffic_table.item(row, 1)
        if not ip_item:
            return
        ip = ip_item.text().split(":")[0]

        menu = QMenu(self)
        menu.setStyleSheet(f"""
            QMenu {{ background: {C['bg3']}; border: 1px solid {C['border']}; }}
            QMenu::item {{ padding: 6px 20px; color: {C['text']}; }}
            QMenu::item:selected {{ background: {C['cyan_dim']}; color: {C['cyan']}; }}
        """)
        menu.addAction(f"Block IP: {ip}").triggered.connect(
            lambda: self._quick_block_ip(ip))
        menu.addAction(f"Whitelist IP: {ip}").triggered.connect(
            lambda: self._quick_whitelist_ip(ip))
        menu.addAction(f"Risk score: {ip}").triggered.connect(
            lambda: self._show_risk(ip))
        menu.exec_(self.traffic_table.viewport().mapToGlobal(pos))

    def _rule_context_menu(self, pos: QPoint):
        row = self.rule_table.rowAt(pos.y())
        if row < 0:
            return
        menu = QMenu(self)
        menu.setStyleSheet(f"""
            QMenu {{ background: {C['bg3']}; border: 1px solid {C['border']}; }}
            QMenu::item {{ padding: 6px 20px; color: {C['text']}; }}
            QMenu::item:selected {{ background: {C['cyan_dim']}; color: {C['cyan']}; }}
        """)
        menu.addAction("Delete Rule").triggered.connect(self._delete_selected_rule)
        menu.addAction("Toggle Enable").triggered.connect(self._toggle_selected_rule)
        menu.exec_(self.rule_table.viewport().mapToGlobal(pos))

    def _threat_context_menu(self, pos: QPoint):
        row = self.threat_table.rowAt(pos.y())
        if row < 0:
            return
        ip_item = self.threat_table.item(row, 2)
        if not ip_item:
            return
        ip = ip_item.text()
        menu = QMenu(self)
        menu.setStyleSheet(f"""
            QMenu {{ background: {C['bg3']}; border: 1px solid {C['border']}; }}
            QMenu::item {{ padding: 6px 20px; color: {C['text']}; }}
            QMenu::item:selected {{ background: {C['cyan_dim']}; color: {C['cyan']}; }}
        """)
        menu.addAction(f"Block IP: {ip}").triggered.connect(lambda: self._quick_block_ip(ip))
        menu.addAction(f"Unblock IP: {ip}").triggered.connect(lambda: self.core.unblock_ip(ip))
        menu.exec_(self.threat_table.viewport().mapToGlobal(pos))

    def _domain_context_menu(self, pos: QPoint):
        row = self.domain_table.rowAt(pos.y())
        if row < 0:
            return
        d_item = self.domain_table.item(row, 0)
        if not d_item:
            return
        domain = d_item.text()
        menu = QMenu(self)
        menu.setStyleSheet(f"""
            QMenu {{ background: {C['bg3']}; border: 1px solid {C['border']}; }}
            QMenu::item {{ padding: 6px 20px; color: {C['text']}; }}
            QMenu::item:selected {{ background: {C['cyan_dim']}; color: {C['cyan"]}; }}
        """)
        menu.addAction(f"Remove: {domain}").triggered.connect(
            lambda: self.domain_table.removeRow(row))
        menu.exec_(self.domain_table.viewport().mapToGlobal(pos))

    def _quick_block_ip(self, ip: str):
        rule = FirewallRule(
            rule_id=f"quick_block_{hashlib.md5(ip.encode()).hexdigest()[:8]}",
            rule_type=RuleType.IP_BLOCK,
            value=ip, action=Action.BLOCK,
            priority=5, description=f"Quick block: {ip}", tag="user",
        )
        self.core.add_rule(rule)
        self._refresh_rule_table()
        self._on_log(f"Quick-blocked: {ip}", "warning")

    def _quick_whitelist_ip(self, ip: str):
        self.core.rule_engine.add_to_whitelist(ip)
        self._on_log(f"Whitelisted: {ip}", "success")

    def _show_risk(self, ip: str):
        score = self.core.threat_intel.get_risk_score(ip)
        QMessageBox.information(self, "IP Risk Score",
                                f"IP: {ip}\nRisk Score: {score:.1f}")

    # ─── FILTER HELPERS ───────────────────────────────────────
    def _apply_traffic_filter(self):
        txt   = self.traffic_filter.text().lower()
        proto = self.traffic_proto_filter.currentText()
        action = self.traffic_action_filter.currentText()
        t = self.traffic_table
        for row in range(t.rowCount()):
            show = True
            if txt:
                row_text = " ".join(
                    t.item(row, c).text().lower()
                    for c in range(t.columnCount())
                    if t.item(row, c)
                )
                show = txt in row_text
            if show and proto != "ALL PROTOCOLS":
                cell = t.item(row, 3)
                show = cell and cell.text() == proto
            if show and action != "ALL ACTIONS":
                cell = t.item(row, 4)
                show = cell and cell.text() == action
            t.setRowHidden(row, not show)

    def _filter_logs(self):
        level  = self.log_level_filter.currentText()
        search = self.log_search.text().lower()
        # Full re-filter via stored HTML is complex; just note it as a placeholder.
        # In production this would use a custom log model.

    def _clear_traffic(self):
        self.traffic_table.setRowCount(0)
        self._packet_buffer.clear()

    def _clear_logs(self):
        self.log_area.clear()

    # ─── CLOSE ────────────────────────────────────────────────
    def closeEvent(self, event):
        self.stop_firewall()
        event.accept()


# ══════════════════════════════════════════════════════════════
#  CUSTOM WIDGETS
# ══════════════════════════════════════════════════════════════

class LiveChartWidget(QWidget):
    """Scrolling real-time packet-rate chart (pure QPainter)"""
    MAX_POINTS = 120

    def __init__(self):
        super().__init__()
        self._data   = deque(maxlen=self.MAX_POINTS)
        self._peak   = 1
        self.setMinimumHeight(160)
        self.setStyleSheet("background: transparent;")

    def push_value(self, v: float):
        self._data.append(v)
        if v > self._peak:
            self._peak = v
        self.update()

    def paintEvent(self, _):
        if not self._data:
            return
        p   = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w   = self.width()
        h   = self.height()
        pad = 30
        cw  = w - pad * 2
        ch  = h - pad * 2

        # Grid
        p.setPen(QPen(QColor(C["grid"]), 1))
        for i in range(5):
            y = pad + (ch / 4) * i
            p.drawLine(pad, int(y), w - pad, int(y))
            val = self._peak * (1 - i / 4)
            p.setPen(QColor(C["text2"]))
            p.setFont(QFont("Consolas", 8))
            p.drawText(2, int(y) + 4, f"{val:.0f}")
            p.setPen(QPen(QColor(C["grid"]), 1))

        if len(self._data) < 2:
            return

        # Gradient fill
        pts  = list(self._data)
        step = cw / (self.MAX_POINTS - 1)
        path = QPainterPath()
        x0   = pad + (self.MAX_POINTS - len(pts)) * step
        y0   = pad + ch - (pts[0] / max(self._peak, 1)) * ch
        path.moveTo(x0, y0)
        for i, v in enumerate(pts[1:], 1):
            xi = x0 + i * step
            yi = pad + ch - (v / max(self._peak, 1)) * ch
            path.lineTo(xi, yi)

        # Fill under curve
        fill = QPainterPath(path)
        fill.lineTo(x0 + (len(pts) - 1) * step, pad + ch)
        fill.lineTo(x0, pad + ch)
        fill.closeSubpath()
        grad = QLinearGradient(0, pad, 0, pad + ch)
        grad.setColorAt(0,   QColor(0, 212, 255, 80))
        grad.setColorAt(1,   QColor(0, 212, 255, 0))
        p.fillPath(fill, QBrush(grad))

        # Line
        p.setPen(QPen(QColor(C["cyan"]), 2))
        p.drawPath(path)

        # Current value label
        last = pts[-1]
        p.setPen(QColor(C["cyan"]))
        p.setFont(QFont("Consolas", 10, QFont.Bold))
        p.drawText(w - pad - 80, pad + 16, f"{last:.1f} pkt/s")


class ProtoBarWidget(QWidget):
    """Horizontal bar chart for protocol breakdown"""

    def __init__(self):
        super().__init__()
        self._data = {}
        self.setMinimumHeight(120)

    def update_data(self, data: dict):
        self._data = data
        self.update()

    def paintEvent(self, _):
        if not self._data:
            return
        p   = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w   = self.width()
        total = max(sum(self._data.values()), 1)
        items = sorted(self._data.items(), key=lambda x: x[1], reverse=True)[:6]
        barH  = 18
        gap   = 6
        pad   = 8
        colors = [C["cyan"], C["green"], C["orange"], C["purple"], C["yellow"], C["red"]]

        for i, (proto, count) in enumerate(items):
            y   = pad + i * (barH + gap)
            frac = count / total
            bw  = int((w - 90) * frac)
            clr = QColor(colors[i % len(colors)])

            # Background
            p.fillRect(80, y, w - 90, barH, QColor(C["bg3"]))
            # Bar
            p.fillRect(80, y, bw, barH, clr)
            # Label
            p.setPen(QColor(C["text"]))
            p.setFont(QFont("Consolas", 9))
            p.drawText(4, y + barH - 3, proto[:10])
            pct = f"{frac*100:.1f}%"
            p.drawText(w - 40, y + barH - 3, pct)


class ThreatMeterWidget(QWidget):
    """Animated circular threat level gauge"""

    def __init__(self):
        super().__init__()
        self._level = 0
        self.setMinimumSize(140, 140)
        self._timer = QTimer()
        self._timer.timeout.connect(self.update)
        self._timer.start(50)
        self._pulse = 0

    def set_level(self, level: int):
        self._level = min(level, 4)

    def paintEvent(self, _):
        p   = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w   = self.width()
        h   = self.height()
        cx  = w // 2
        cy  = h // 2
        r   = min(w, h) // 2 - 12

        self._pulse = (self._pulse + 3) % 360
        colors = ["#00ff88", "#ffd700", "#ff9000", "#ff3355", "#ff0055"]
        labels = ["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
        clr    = QColor(colors[self._level])

        # Outer ring
        pen = QPen(QColor(C["border2"]), 6)
        p.setPen(pen)
        p.drawEllipse(cx - r, cy - r, r * 2, r * 2)

        # Level arc
        span = int((self._level / 4) * 270)
        arc_pen = QPen(clr, 8)
        arc_pen.setCapStyle(Qt.RoundCap)
        p.setPen(arc_pen)
        p.drawArc(cx - r + 4, cy - r + 4, (r - 4) * 2, (r - 4) * 2,
                  135 * 16, -span * 16)

        # Pulse dot
        if self._level > 0:
            import math
            angle = math.radians(135 - span + (self._pulse % span if span else 0))
            px = cx + int((r - 4) * math.cos(angle))
            py = cy - int((r - 4) * math.sin(angle))
            p.setPen(Qt.NoPen)
            p.setBrush(clr)
            p.drawEllipse(px - 5, py - 5, 10, 10)

        # Center text
        p.setPen(clr)
        p.setFont(QFont("Consolas", 14, QFont.Bold))
        p.drawText(cx - 40, cy + 5, labels[self._level])
        p.setPen(QColor(C["text2"]))
        p.setFont(QFont("Consolas", 8))
        p.drawText(cx - 30, cy + 20, "THREAT LEVEL")


class RecentThreatWidget(QWidget):
    MAX = 8

    def __init__(self):
        super().__init__()
        self._items: deque = deque(maxlen=self.MAX)
        self.setStyleSheet("background: transparent;")

    def add_threat(self, info: dict):
        self._items.appendleft(info)
        self.update()

    def paintEvent(self, _):
        if not self._items:
            return
        p  = QPainter(self)
        w  = self.width()
        rh = 28
        colors = {
            "LOW":      C["yellow"],
            "MEDIUM":   C["orange"],
            "HIGH":     C["red"],
            "CRITICAL": "#ff0055",
        }
        p.setFont(QFont("Consolas", 9))
        for i, t in enumerate(self._items):
            y   = i * (rh + 4)
            clr = QColor(colors.get(t["level"], C["text"]))
            p.fillRect(0, y, w, rh, QColor(C["bg3"]))
            p.fillRect(0, y, 3, rh, clr)
            p.setPen(clr)
            p.drawText(8, y + 11, f"{t['level']:<8}")
            p.setPen(QColor(C["text"]))
            p.drawText(75, y + 11, f"{t['src_ip']:<16}")
            p.setPen(QColor(C["text2"]))
            desc = t["description"][:26]
            p.drawText(210, y + 11, desc)
