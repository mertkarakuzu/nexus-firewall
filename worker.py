"""
NexusFirewall - Worker Thread
Bridges pydivert packet capture with the FirewallCore engine.
Runs on Windows with WinDivert driver.
"""

import time
import socket
import hashlib
from PyQt5.QtCore import QThread, pyqtSignal, QMutex

from core.firewall_engine import (
    FirewallCore, PacketInfo, FirewallRule, RuleType, Action,
    ThreatLevel, ThreatEvent, PROTOCOL_MAP
)


class FirewallWorker(QThread):
    # ── Signals ──────────────────────────────────────────────
    packet_signal    = pyqtSignal(dict)          # every packet → traffic table
    threat_signal    = pyqtSignal(dict)          # threat events
    stats_signal     = pyqtSignal(dict)          # periodic stats
    log_signal       = pyqtSignal(str, str)      # (message, level)
    status_signal    = pyqtSignal(str)           # firewall status text
    rule_hit_signal  = pyqtSignal(str, str)      # (rule_id, action)
    error_signal     = pyqtSignal(str)           # fatal errors

    TICK_INTERVAL = 1.0   # seconds between stat broadcasts

    def __init__(self, core: FirewallCore):
        super().__init__()
        self._core    = core
        self._running = False
        self._mutex   = QMutex()
        self._last_tick = time.time()

    # ─────────────────────────────────────────────────────────
    #  MAIN LOOP
    # ─────────────────────────────────────────────────────────
    def run(self):
        self._running = True
        self.status_signal.emit("STARTING")
        self.log_signal.emit("NexusFirewall engine starting…", "info")

        try:
            import pydivert

            self.status_signal.emit("ACTIVE")
            self.log_signal.emit("WinDivert driver loaded. Packet capture active.", "success")

            with pydivert.WinDivert("tcp or udp or icmp") as w:
                for raw_pkt in w:
                    if not self._running:
                        break

                    pkt = self._parse_packet(raw_pkt)
                    if pkt is None:
                        w.send(raw_pkt)
                        continue

                    action, rule, threat = self._core.process_packet(pkt)

                    # ── Forward or drop ──
                    if action in (Action.ALLOW, Action.LOG, Action.RATE_LIMIT):
                        w.send(raw_pkt)
                    # BLOCK / QUARANTINE → packet dropped (not re-injected)

                    # ── Emit packet info ──
                    self.packet_signal.emit({
                        "src":     f"{pkt.src_ip}:{pkt.src_port}",
                        "dst":     f"{pkt.dst_ip}:{pkt.dst_port}",
                        "proto":   pkt.protocol,
                        "action":  action.name,
                        "size":    pkt.size,
                        "ts":      pkt.timestamp,
                    })

                    # ── Emit threat ──
                    if threat:
                        self.threat_signal.emit(threat.to_dict())
                        self.log_signal.emit(
                            f"⚠ THREAT [{threat.threat_level.name}] {threat.event_type} "
                            f"from {threat.src_ip}: {threat.description}",
                            "warning" if threat.threat_level.value < 3 else "critical"
                        )

                    # ── Emit rule hit ──
                    if rule:
                        self.rule_hit_signal.emit(rule.rule_id, action.name)

                    # ── Periodic stats tick ──
                    now = time.time()
                    if now - self._last_tick >= self.TICK_INTERVAL:
                        self._core.stats.tick()
                        self.stats_signal.emit(self._core.get_dashboard_data())
                        self._last_tick = now

        except ImportError:
            self.log_signal.emit(
                "pydivert not found. Running in SIMULATION mode.", "warning"
            )
            self._run_simulation()
        except PermissionError:
            self.error_signal.emit(
                "Administrator privileges required to capture packets.\n"
                "Please run NexusFirewall as Administrator."
            )
            self.status_signal.emit("ERROR")
        except Exception as e:
            self.error_signal.emit(f"Firewall engine error: {str(e)}")
            self.status_signal.emit("ERROR")
            self.log_signal.emit(f"Fatal error: {str(e)}", "error")
        finally:
            self.status_signal.emit("STOPPED")
            self.log_signal.emit("Packet capture stopped.", "info")

    # ─────────────────────────────────────────────────────────
    #  SIMULATION MODE (when pydivert is not available)
    # ─────────────────────────────────────────────────────────
    def _run_simulation(self):
        import random

        FAKE_IPS = [
            "192.168.1.10", "10.0.0.5", "172.16.0.3",
            "8.8.8.8", "1.1.1.1", "185.220.101.1",
            "45.33.32.156", "203.0.113.5", "198.51.100.22",
        ]
        FAKE_DST = ["142.250.80.46", "151.101.1.140", "104.16.0.1", "93.184.216.34"]
        PROTOS   = ["TCP", "UDP", "ICMP"]
        PORTS    = [80, 443, 22, 3306, 8080, 445, 1337, 53, 25, 4444]

        self.status_signal.emit("SIMULATION")
        self.log_signal.emit("Simulation mode active — generating synthetic traffic.", "warning")

        packet_count = 0
        while self._running:
            burst = random.randint(1, 8)
            for _ in range(burst):
                if not self._running:
                    break

                src   = random.choice(FAKE_IPS)
                dst   = random.choice(FAKE_DST)
                proto = random.choice(PROTOS)
                sport = random.randint(1024, 65535)
                dport = random.choice(PORTS)
                size  = random.randint(40, 1500)

                # Occasionally inject attack pattern
                is_attack = random.random() < 0.05
                if is_attack:
                    src   = "185.220.101.1"
                    dport = 4444
                    burst = random.randint(50, 200)

                pkt = PacketInfo(
                    src_ip=src, dst_ip=dst,
                    src_port=sport, dst_port=dport,
                    protocol=proto, proto_num=6 if proto == "TCP" else 17,
                    size=size, timestamp=time.time(),
                    flags={"SYN": is_attack, "ACK": not is_attack},
                )

                action, rule, threat = self._core.process_packet(pkt)

                self.packet_signal.emit({
                    "src":    f"{pkt.src_ip}:{pkt.src_port}",
                    "dst":    f"{pkt.dst_ip}:{pkt.dst_port}",
                    "proto":  pkt.protocol,
                    "action": action.name,
                    "size":   pkt.size,
                    "ts":     pkt.timestamp,
                })

                if threat:
                    self.threat_signal.emit(threat.to_dict())
                    self.log_signal.emit(
                        f"⚠ [{threat.threat_level.name}] {threat.event_type} ← {threat.src_ip}",
                        "critical" if threat.threat_level.value >= 3 else "warning"
                    )

                packet_count += 1

            now = time.time()
            if now - self._last_tick >= self.TICK_INTERVAL:
                self._core.stats.tick()
                self.stats_signal.emit(self._core.get_dashboard_data())
                self._last_tick = now

            time.sleep(random.uniform(0.02, 0.12))

    # ─────────────────────────────────────────────────────────
    #  PACKET PARSER
    # ─────────────────────────────────────────────────────────
    def _parse_packet(self, raw) -> "PacketInfo | None":
        try:
            proto_num  = raw.protocol if isinstance(raw.protocol, int) else raw.protocol[0]
            proto_name = PROTOCOL_MAP.get(proto_num, (f"UNK({proto_num})",))[0]

            src_port = getattr(raw, "src_port", 0) or 0
            dst_port = getattr(raw, "dst_port", 0) or 0

            flags = {}
            if hasattr(raw, "tcp") and raw.tcp:
                flags = {
                    "SYN": bool(raw.tcp.syn),
                    "ACK": bool(raw.tcp.ack),
                    "FIN": bool(raw.tcp.fin),
                    "RST": bool(raw.tcp.rst),
                    "PSH": bool(raw.tcp.psh),
                    "URG": bool(raw.tcp.urg),
                }

            payload = b""
            if hasattr(raw, "payload") and raw.payload:
                payload = bytes(raw.payload)[:256]  # first 256 bytes for inspection

            return PacketInfo(
                src_ip=raw.src_addr,
                dst_ip=raw.dst_addr,
                src_port=src_port,
                dst_port=dst_port,
                protocol=proto_name,
                proto_num=proto_num,
                size=len(raw.raw) if hasattr(raw, "raw") else 0,
                timestamp=time.time(),
                payload=payload,
                flags=flags,
            )
        except Exception:
            return None

    # ─────────────────────────────────────────────────────────
    #  CONTROL
    # ─────────────────────────────────────────────────────────
    def stop(self):
        self._running = False
        self.log_signal.emit("Shutdown signal sent to engine.", "info")
