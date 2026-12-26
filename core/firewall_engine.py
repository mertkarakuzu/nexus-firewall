"""
NexusFirewall - Advanced Firewall Engine
Core packet processing, threat detection and rule management
"""

import time
import socket
import logging
import hashlib
import ipaddress
import threading
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional, Set, List, Dict, Tuple
import re


# ─────────────────────────────────────────────
#  ENUMS & CONSTANTS
# ─────────────────────────────────────────────

class Action(Enum):
    ALLOW   = auto()
    BLOCK   = auto()
    LOG     = auto()
    RATE_LIMIT = auto()
    QUARANTINE = auto()

class ThreatLevel(Enum):
    NONE     = 0
    LOW      = 1
    MEDIUM   = 2
    HIGH     = 3
    CRITICAL = 4

class RuleType(Enum):
    IP_BLOCK       = "ip_block"
    IP_ALLOW       = "ip_allow"
    PORT_BLOCK     = "port_block"
    PORT_ALLOW     = "port_allow"
    PROTO_BLOCK    = "proto_block"
    CIDR_BLOCK     = "cidr_block"
    CIDR_ALLOW     = "cidr_allow"
    DOMAIN_BLOCK   = "domain_block"
    COUNTRY_BLOCK  = "country_block"
    PAYLOAD_FILTER = "payload_filter"
    RATE_LIMIT     = "rate_limit"
    TIME_BASED     = "time_based"
    CUSTOM         = "custom"

PROTOCOL_MAP = {
    1:   ("ICMP",   "Internet Control Message Protocol"),
    2:   ("IGMP",   "Internet Group Management Protocol"),
    6:   ("TCP",    "Transmission Control Protocol"),
    17:  ("UDP",    "User Datagram Protocol"),
    41:  ("IPv6",   "Internet Protocol v6"),
    47:  ("GRE",    "Generic Routing Encapsulation"),
    50:  ("ESP",    "Encapsulation Security Payload"),
    51:  ("AH",     "Authentication Header"),
    58:  ("ICMPv6", "Internet Control Message Protocol v6"),
    89:  ("OSPF",   "Open Shortest Path First"),
    112: ("VRRP",   "Virtual Router Redundancy Protocol"),
    132: ("SCTP",   "Stream Control Transmission Protocol"),
    255: ("EXP",    "Experimental / Reserved"),
}

KNOWN_MALICIOUS_PORTS = {
    1337, 31337, 4444, 9999, 6666, 6667, 6668, 6669,
    1080, 3128, 8080, 8888, 9090, 4899, 5900, 5901,
    23, 512, 513, 514,
    135, 137, 138, 139, 445,
    1433, 1521, 3306, 5432, 27017,
}

KNOWN_SAFE_PORTS = {80, 443, 53, 22, 25, 110, 143, 587, 465, 993, 995}

ATTACK_SIGNATURES = {
    "SQL_INJECTION":  [b"' OR '1'='1", b"SELECT * FROM", b"UNION SELECT", b"DROP TABLE", b"'; DROP"],
    "XSS":            [b"<script>", b"javascript:", b"onerror=", b"onload="],
    "SHELLCODE":      [b"\x90\x90\x90\x90", b"/bin/sh", b"/bin/bash", b"cmd.exe"],
    "PORT_SCAN":      [],
    "NULL_PAYLOAD":   [],
}

GEO_IP_RANGES = {
    "INTERNAL":     ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"],
    "HIGH_RISK_1":  ["185.220.0.0/16"],
    "HIGH_RISK_2":  ["194.165.0.0/16"],
}


# ─────────────────────────────────────────────
#  DATA CLASSES
# ─────────────────────────────────────────────

@dataclass
class PacketInfo:
    src_ip:    str
    dst_ip:    str
    src_port:  int
    dst_port:  int
    protocol:  str
    proto_num: int
    size:      int
    timestamp: float
    direction: str = "inbound"
    payload:   bytes = b""
    flags:     Dict = field(default_factory=dict)

    @property
    def connection_key(self) -> str:
        return f"{self.src_ip}:{self.src_port}->{self.dst_ip}:{self.dst_port}"

    @property
    def hash(self) -> str:
        raw = f"{self.src_ip}{self.dst_ip}{self.src_port}{self.dst_port}{self.protocol}"
        return hashlib.md5(raw.encode()).hexdigest()[:8]


@dataclass
class FirewallRule:
    rule_id:     str
    rule_type:   RuleType
    value:       str
    action:      Action
    priority:    int = 100
    description: str = ""
    enabled:     bool = True
    hit_count:   int = 0
    created_at:  float = field(default_factory=time.time)
    expires_at:  Optional[float] = None
    tag:         str = "user"

    def is_expired(self) -> bool:
        if self.expires_at:
            return time.time() > self.expires_at
        return False

    def to_dict(self) -> dict:
        return {
            "id": self.rule_id,
            "type": self.rule_type.value,
            "value": self.value,
            "action": self.action.name,
            "priority": self.priority,
            "description": self.description,
            "enabled": self.enabled,
            "hits": self.hit_count,
            "tag": self.tag,
        }


@dataclass
class ThreatEvent:
    event_type:   str
    src_ip:       str
    dst_ip:       str
    threat_level: ThreatLevel
    description:  str
    timestamp:    float = field(default_factory=time.time)
    mitigated:    bool = False
    details:      Dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "type":        self.event_type,
            "src_ip":      self.src_ip,
            "dst_ip":      self.dst_ip,
            "level":       self.threat_level.name,
            "description": self.description,
            "timestamp":   self.timestamp,
            "mitigated":   self.mitigated,
        }


@dataclass
class NetworkStats:
    total_packets:   int = 0
    allowed_packets: int = 0
    blocked_packets: int = 0
    bytes_total:     int = 0
    bytes_blocked:   int = 0
    threats_detected: int = 0
    active_connections: int = 0
    packets_per_second: float = 0.0
    top_talkers:     Dict[str, int] = field(default_factory=dict)
    proto_breakdown: Dict[str, int] = field(default_factory=dict)
    port_breakdown:  Dict[int, int] = field(default_factory=dict)


# ─────────────────────────────────────────────
#  THREAT INTELLIGENCE ENGINE
# ─────────────────────────────────────────────

class ThreatIntelligence:
    """Advanced threat detection and scoring engine"""

    def __init__(self):
        self._lock = threading.RLock()
        self.ip_scores:        Dict[str, float]       = defaultdict(float)
        self.port_scan_track:  Dict[str, Set[int]]    = defaultdict(set)
        self.syn_flood_track:  Dict[str, deque]       = defaultdict(lambda: deque(maxlen=10000))
        self.udp_flood_track:  Dict[str, deque]       = defaultdict(lambda: deque(maxlen=10000))
        self.icmp_track:       Dict[str, deque]       = defaultdict(lambda: deque(maxlen=1000))
        self.connection_track: Dict[str, Set[str]]    = defaultdict(set)
        self.blocked_ips:      Set[str]               = set()
        self.quarantine_ips:   Set[str]               = set()
        self.geo_cache:        Dict[str, str]         = {}
        self._cidr_networks:   List                   = self._build_cidr_list()

    def _build_cidr_list(self):
        nets = []
        for region, cidrs in GEO_IP_RANGES.items():
            for cidr in cidrs:
                try:
                    nets.append((region, ipaddress.ip_network(cidr, strict=False)))
                except ValueError:
                    pass
        return nets

    def classify_ip(self, ip: str) -> str:
        try:
            addr = ipaddress.ip_address(ip)
            for region, network in self._cidr_networks:
                if addr in network:
                    return region
        except ValueError:
            pass
        return "EXTERNAL"

    def analyze_packet(self, pkt: PacketInfo) -> Tuple[ThreatLevel, List[str]]:
        threats = []
        score   = 0.0
        now     = time.time()

        with self._lock:
            # ── Port scan detection ──
            self.port_scan_track[pkt.src_ip].add(pkt.dst_port)
            unique_ports = len(self.port_scan_track[pkt.src_ip])
            if unique_ports > 20:
                score += min(unique_ports / 5, 40)
                threats.append(f"PORT_SCAN ({unique_ports} ports)")

            # ── SYN flood detection ──
            if pkt.protocol == "TCP" and pkt.flags.get("SYN") and not pkt.flags.get("ACK"):
                self.syn_flood_track[pkt.src_ip].append(now)
                recent = [t for t in self.syn_flood_track[pkt.src_ip] if now - t <= 1]
                if len(recent) > 500:
                    score += 50
                    threats.append(f"SYN_FLOOD ({len(recent)}/s)")

            # ── UDP flood detection ──
            if pkt.protocol == "UDP":
                self.udp_flood_track[pkt.src_ip].append(now)
                recent = [t for t in self.udp_flood_track[pkt.src_ip] if now - t <= 1]
                if len(recent) > 1000:
                    score += 45
                    threats.append(f"UDP_FLOOD ({len(recent)}/s)")

            # ── ICMP flood detection ──
            if pkt.protocol in ("ICMP", "ICMPv6"):
                self.icmp_track[pkt.src_ip].append(now)
                recent = [t for t in self.icmp_track[pkt.src_ip] if now - t <= 1]
                if len(recent) > 100:
                    score += 30
                    threats.append(f"ICMP_FLOOD ({len(recent)}/s)")

            # ── Known malicious port ──
            if pkt.dst_port in KNOWN_MALICIOUS_PORTS:
                score += 20
                threats.append(f"MALICIOUS_PORT ({pkt.dst_port})")

            # ── Payload inspection ──
            if pkt.payload:
                for sig_name, patterns in ATTACK_SIGNATURES.items():
                    for pattern in patterns:
                        if pattern in pkt.payload:
                            score += 35
                            threats.append(f"PAYLOAD_{sig_name}")
                            break

            # ── Connection diversity ──
            self.connection_track[pkt.src_ip].add(pkt.dst_ip)
            if len(self.connection_track[pkt.src_ip]) > 50:
                score += 15
                threats.append(f"HIGH_SPREAD ({len(self.connection_track[pkt.src_ip])} hosts)")

            # ── Update IP score (decay-based) ──
            prev = self.ip_scores.get(pkt.src_ip, 0)
            self.ip_scores[pkt.src_ip] = min(prev * 0.95 + score, 200)
            final_score = self.ip_scores[pkt.src_ip]

        # ── Threat level from score ──
        if final_score >= 150:
            return ThreatLevel.CRITICAL, threats
        elif final_score >= 80:
            return ThreatLevel.HIGH, threats
        elif final_score >= 40:
            return ThreatLevel.MEDIUM, threats
        elif final_score >= 10:
            return ThreatLevel.LOW, threats
        else:
            return ThreatLevel.NONE, []

    def auto_block(self, ip: str, level: ThreatLevel):
        with self._lock:
            if level == ThreatLevel.CRITICAL:
                self.blocked_ips.add(ip)
            elif level == ThreatLevel.HIGH:
                self.quarantine_ips.add(ip)

    def is_blocked(self, ip: str) -> bool:
        return ip in self.blocked_ips

    def is_quarantined(self, ip: str) -> bool:
        return ip in self.quarantine_ips

    def unblock(self, ip: str):
        with self._lock:
            self.blocked_ips.discard(ip)
            self.quarantine_ips.discard(ip)
            self.ip_scores.pop(ip, None)

    def get_risk_score(self, ip: str) -> float:
        return self.ip_scores.get(ip, 0.0)

    def reset_tracker(self, ip: str):
        with self._lock:
            self.port_scan_track.pop(ip, None)
            self.connection_track.pop(ip, None)


# ─────────────────────────────────────────────
#  RULE ENGINE
# ─────────────────────────────────────────────

class RuleEngine:
    """Priority-based rule matching engine"""

    def __init__(self):
        self._lock = threading.RLock()
        self._rules:      List[FirewallRule] = []
        self._whitelist:  Set[str]           = {"127.0.0.1", "::1"}
        self._blacklist:  Set[str]           = set()
        self._cidr_blocks: List              = []
        self._domain_ips:  Dict[str, str]    = {}

        self._load_defaults()

    def _load_defaults(self):
        defaults = [
            FirewallRule("default_allow_loopback", RuleType.IP_ALLOW,
                         "127.0.0.1", Action.ALLOW, 1, "Loopback", tag="system"),
            FirewallRule("default_allow_private", RuleType.CIDR_ALLOW,
                         "192.168.0.0/16", Action.ALLOW, 2, "Private LAN", tag="system"),
            FirewallRule("default_allow_private10", RuleType.CIDR_ALLOW,
                         "10.0.0.0/8", Action.ALLOW, 3, "Private RFC1918", tag="system"),
        ]
        for r in defaults:
            self._add_rule_internal(r)

    def _add_rule_internal(self, rule: FirewallRule):
        self._rules.append(rule)
        self._rules.sort(key=lambda r: r.priority)
        if rule.rule_type == RuleType.CIDR_BLOCK:
            try:
                self._cidr_blocks.append(
                    (rule, ipaddress.ip_network(rule.value, strict=False))
                )
            except ValueError:
                pass

    def add_rule(self, rule: FirewallRule) -> bool:
        with self._lock:
            existing_ids = {r.rule_id for r in self._rules}
            if rule.rule_id in existing_ids:
                return False
            self._add_rule_internal(rule)
            return True

    def remove_rule(self, rule_id: str) -> bool:
        with self._lock:
            before = len(self._rules)
            self._rules = [r for r in self._rules if r.rule_id != rule_id]
            self._cidr_blocks = [(r, n) for r, n in self._cidr_blocks if r.rule_id != rule_id]
            return len(self._rules) < before

    def add_to_whitelist(self, ip: str):
        self._whitelist.add(ip)

    def add_to_blacklist(self, ip: str):
        self._blacklist.add(ip)

    def remove_from_blacklist(self, ip: str):
        self._blacklist.discard(ip)

    def register_domain_ip(self, domain: str, ip: str):
        self._domain_ips[ip] = domain

    def match(self, pkt: PacketInfo) -> Tuple[Action, Optional[FirewallRule]]:
        with self._lock:
            # ── Static whitelist/blacklist ──
            if pkt.src_ip in self._whitelist:
                return Action.ALLOW, None
            if pkt.src_ip in self._blacklist:
                return Action.BLOCK, None

            # ── CIDR checks ──
            try:
                src_addr = ipaddress.ip_address(pkt.src_ip)
                for rule, network in self._cidr_blocks:
                    if rule.enabled and not rule.is_expired() and src_addr in network:
                        rule.hit_count += 1
                        return rule.action, rule
            except ValueError:
                pass

            # ── Domain / IP rules ──
            if pkt.dst_ip in self._domain_ips:
                domain = self._domain_ips[pkt.dst_ip]
                for rule in self._rules:
                    if rule.enabled and not rule.is_expired():
                        if rule.rule_type == RuleType.DOMAIN_BLOCK and rule.value == domain:
                            rule.hit_count += 1
                            return Action.BLOCK, rule

            # ── Rule table match ──
            for rule in self._rules:
                if not rule.enabled or rule.is_expired():
                    continue

                matched = False
                rt = rule.rule_type

                if rt == RuleType.IP_BLOCK and rule.value == pkt.src_ip:
                    matched = True
                elif rt == RuleType.IP_ALLOW and rule.value == pkt.src_ip:
                    matched = True
                elif rt == RuleType.PORT_BLOCK and str(pkt.dst_port) == rule.value:
                    matched = True
                elif rt == RuleType.PORT_ALLOW and str(pkt.dst_port) == rule.value:
                    matched = True
                elif rt == RuleType.PROTO_BLOCK and rule.value.upper() == pkt.protocol.upper():
                    matched = True
                elif rt == RuleType.CUSTOM:
                    # Pattern: IP:PORT
                    if re.match(r"^\d+\.\d+\.\d+\.\d+:\d+$", rule.value):
                        ip_part, port_part = rule.value.rsplit(":", 1)
                        if (ip_part == pkt.src_ip or ip_part == pkt.dst_ip) and \
                           (port_part == str(pkt.src_port) or port_part == str(pkt.dst_port)):
                            matched = True
                    elif re.match(r"^\d+\.\d+\.\d+\.\d+$", rule.value):
                        if rule.value in (pkt.src_ip, pkt.dst_ip):
                            matched = True
                    elif rule.value.isdigit():
                        if int(rule.value) in (pkt.src_port, pkt.dst_port):
                            matched = True

                if matched:
                    rule.hit_count += 1
                    return rule.action, rule

            return Action.ALLOW, None

    def get_all_rules(self) -> List[FirewallRule]:
        with self._lock:
            return [r for r in self._rules if not r.is_expired()]

    def get_stats(self) -> dict:
        with self._lock:
            active = [r for r in self._rules if r.enabled and not r.is_expired()]
            return {
                "total": len(self._rules),
                "active": len(active),
                "whitelist_size": len(self._whitelist),
                "blacklist_size": len(self._blacklist),
            }


# ─────────────────────────────────────────────
#  DNS RESOLVER
# ─────────────────────────────────────────────

class DNSResolver:
    def __init__(self):
        self._cache:    Dict[str, Tuple[str, float]] = {}
        self._lock      = threading.Lock()
        self._ttl       = 300  # 5 minutes

    def resolve(self, domain: str) -> Optional[str]:
        with self._lock:
            if domain in self._cache:
                ip, ts = self._cache[domain]
                if time.time() - ts < self._ttl:
                    return ip
        try:
            ip = socket.gethostbyname(domain)
            with self._lock:
                self._cache[domain] = (ip, time.time())
            return ip
        except socket.gaierror:
            return None

    def batch_resolve(self, domains: List[str]) -> Dict[str, Optional[str]]:
        return {d: self.resolve(d) for d in domains}

    def cache_size(self) -> int:
        return len(self._cache)


# ─────────────────────────────────────────────
#  STATISTICS TRACKER
# ─────────────────────────────────────────────

class StatisticsTracker:
    def __init__(self, history_size: int = 120):
        self._lock       = threading.RLock()
        self.stats       = NetworkStats()
        self._pps_window = deque(maxlen=history_size)
        self._bps_window = deque(maxlen=history_size)
        self._history    = deque(maxlen=history_size)
        self._last_tick  = time.time()
        self._tick_count = 0
        self._tick_blocked = 0
        self._tick_bytes = 0

    def record_packet(self, pkt: PacketInfo, action: Action):
        with self._lock:
            self.stats.total_packets   += 1
            self.stats.bytes_total     += pkt.size
            self._tick_count           += 1
            self._tick_bytes           += pkt.size

            if action == Action.BLOCK:
                self.stats.blocked_packets += 1
                self.stats.bytes_blocked   += pkt.size
                self._tick_blocked         += 1
            else:
                self.stats.allowed_packets += 1

            # Top talkers
            self.stats.top_talkers[pkt.src_ip] = \
                self.stats.top_talkers.get(pkt.src_ip, 0) + 1

            # Protocol breakdown
            self.stats.proto_breakdown[pkt.protocol] = \
                self.stats.proto_breakdown.get(pkt.protocol, 0) + 1

            # Port breakdown
            self.stats.port_breakdown[pkt.dst_port] = \
                self.stats.port_breakdown.get(pkt.dst_port, 0) + 1

    def record_threat(self):
        with self._lock:
            self.stats.threats_detected += 1

    def tick(self):
        """Called every second to update per-second metrics"""
        with self._lock:
            now   = time.time()
            delta = now - self._last_tick
            if delta > 0:
                pps = self._tick_count / delta
                bps = self._tick_bytes / delta
                self.stats.packets_per_second = pps
                self._pps_window.append((now, pps))
                self._bps_window.append((now, bps))
                self._history.append({
                    "ts":      now,
                    "packets": self._tick_count,
                    "blocked": self._tick_blocked,
                    "bytes":   self._tick_bytes,
                })
            self._tick_count   = 0
            self._tick_blocked = 0
            self._tick_bytes   = 0
            self._last_tick    = now

    def get_pps_history(self) -> List[Tuple[float, float]]:
        with self._lock:
            return list(self._pps_window)

    def get_history(self) -> List[dict]:
        with self._lock:
            return list(self._history)

    def get_snapshot(self) -> dict:
        with self._lock:
            s = self.stats
            top = sorted(s.top_talkers.items(), key=lambda x: x[1], reverse=True)[:10]
            return {
                "total":       s.total_packets,
                "allowed":     s.allowed_packets,
                "blocked":     s.blocked_packets,
                "bytes_total": s.bytes_total,
                "bytes_blocked": s.bytes_blocked,
                "threats":     s.threats_detected,
                "pps":         round(s.packets_per_second, 1),
                "proto_breakdown": dict(s.proto_breakdown),
                "top_talkers": top,
            }


# ─────────────────────────────────────────────
#  LOGGING ENGINE
# ─────────────────────────────────────────────

class FirewallLogger:
    def __init__(self, log_file: str = "nexus_firewall.log"):
        self._lock       = threading.Lock()
        self._log_file   = log_file
        self._memory_log: deque = deque(maxlen=5000)
        self._threat_log: deque = deque(maxlen=1000)

        logging.basicConfig(
            filename=log_file,
            level=logging.DEBUG,
            format="%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        self._logger = logging.getLogger("NexusFirewall")

    def log_packet(self, pkt: PacketInfo, action: Action, rule: Optional[FirewallRule] = None):
        entry = {
            "ts":       pkt.timestamp,
            "src":      f"{pkt.src_ip}:{pkt.src_port}",
            "dst":      f"{pkt.dst_ip}:{pkt.dst_port}",
            "proto":    pkt.protocol,
            "action":   action.name,
            "rule":     rule.rule_id if rule else "default",
            "size":     pkt.size,
        }
        with self._lock:
            self._memory_log.append(entry)
        if action == Action.BLOCK:
            self._logger.warning(
                f"BLOCKED {pkt.src_ip}:{pkt.src_port} -> {pkt.dst_ip}:{pkt.dst_port} "
                f"[{pkt.protocol}] rule={entry['rule']}"
            )

    def log_threat(self, event: ThreatEvent):
        with self._lock:
            self._threat_log.append(event.to_dict())
        level_map = {
            ThreatLevel.LOW:      self._logger.info,
            ThreatLevel.MEDIUM:   self._logger.warning,
            ThreatLevel.HIGH:     self._logger.error,
            ThreatLevel.CRITICAL: self._logger.critical,
        }
        fn = level_map.get(event.threat_level, self._logger.info)
        fn(f"THREAT [{event.threat_level.name}] {event.event_type}: {event.src_ip} -> {event.description}")

    def log_system(self, msg: str, level: str = "info"):
        fn = getattr(self._logger, level, self._logger.info)
        fn(msg)

    def get_recent_packets(self, n: int = 100) -> List[dict]:
        with self._lock:
            return list(self._memory_log)[-n:]

    def get_recent_threats(self, n: int = 50) -> List[dict]:
        with self._lock:
            return list(self._threat_log)[-n:]


# ─────────────────────────────────────────────
#  FIREWALL CORE (non-UI, testable)
# ─────────────────────────────────────────────

class FirewallCore:
    """
    The pure logic layer. No Qt dependencies.
    Instantiated by the Worker thread.
    """

    def __init__(self):
        self.rule_engine   = RuleEngine()
        self.threat_intel  = ThreatIntelligence()
        self.dns_resolver  = DNSResolver()
        self.stats         = StatisticsTracker()
        self.logger        = FirewallLogger()
        self._running      = False
        self._lock         = threading.RLock()

    def process_packet(self, pkt: PacketInfo) -> Tuple[Action, Optional[FirewallRule], Optional[ThreatEvent]]:
        """
        Full packet processing pipeline.
        Returns (action, matched_rule, threat_event_or_None)
        """
        threat_event = None

        # 1. Auto-block check
        if self.threat_intel.is_blocked(pkt.src_ip):
            action = Action.BLOCK
            self.stats.record_packet(pkt, action)
            return action, None, None

        # 2. Quarantine → log only
        if self.threat_intel.is_quarantined(pkt.src_ip):
            action = Action.LOG
            self.stats.record_packet(pkt, action)
            return action, None, None

        # 3. Rule engine match
        action, rule = self.rule_engine.match(pkt)

        # 4. Threat intelligence analysis
        threat_level, threats = self.threat_intel.analyze_packet(pkt)

        if threat_level.value >= ThreatLevel.MEDIUM.value:
            self.stats.record_threat()
            threat_event = ThreatEvent(
                event_type=threats[0] if threats else "UNKNOWN",
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                threat_level=threat_level,
                description="; ".join(threats),
                details={"all_threats": threats, "packet_hash": pkt.hash},
            )
            self.logger.log_threat(threat_event)
            self.threat_intel.auto_block(pkt.src_ip, threat_level)

            if threat_level.value >= ThreatLevel.HIGH.value:
                action = Action.BLOCK
                threat_event.mitigated = True

        # 5. Record & log
        self.stats.record_packet(pkt, action)
        self.logger.log_packet(pkt, action, rule)

        return action, rule, threat_event

    def add_rule(self, rule: FirewallRule) -> bool:
        return self.rule_engine.add_rule(rule)

    def remove_rule(self, rule_id: str) -> bool:
        return self.rule_engine.remove_rule(rule_id)

    def block_domain(self, domain: str) -> Optional[str]:
        ip = self.dns_resolver.resolve(domain)
        if ip:
            self.rule_engine.register_domain_ip(domain, ip)
            rule = FirewallRule(
                rule_id=f"domain_{hashlib.md5(domain.encode()).hexdigest()[:6]}",
                rule_type=RuleType.DOMAIN_BLOCK,
                value=domain,
                action=Action.BLOCK,
                priority=10,
                description=f"Blocked domain: {domain}",
                tag="domain",
            )
            self.rule_engine.add_rule(rule)
        return ip

    def unblock_ip(self, ip: str):
        self.threat_intel.unblock(ip)
        self.rule_engine.remove_from_blacklist(ip)

    def get_dashboard_data(self) -> dict:
        return {
            "stats":        self.stats.get_snapshot(),
            "rules":        self.rule_engine.get_stats(),
            "recent":       self.logger.get_recent_packets(50),
            "threats":      self.logger.get_recent_threats(20),
            "pps_history":  self.stats.get_pps_history(),
        }
