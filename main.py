"""
╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║   ███╗   ██╗███████╗██╗  ██╗██╗   ██╗███████╗                  ║
║   ████╗  ██║██╔════╝╚██╗██╔╝██║   ██║██╔════╝                  ║
║   ██╔██╗ ██║█████╗   ╚███╔╝ ██║   ██║███████╗                  ║
║   ██║╚██╗██║██╔══╝   ██╔██╗ ██║   ██║╚════██║                  ║
║   ██║ ╚████║███████╗██╔╝ ██╗╚██████╔╝███████║                  ║
║   ╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝                 ║
║                                                                  ║
║   NEXUS FIREWALL  ///  Network Defense System v2.0              ║
║   Advanced Threat Detection · Rule Engine · Live Analytics      ║
║                                                                  ║
║   ⚠  Run as Administrator for full packet capture               ║
║   ✓  Simulation mode available without WinDivert                ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝
"""

import sys
import os

# ── Path setup ────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# ── Ensure package dirs are recognized ───────────────────────────
for pkg in ("core", "ui", "utils"):
    init = os.path.join(os.path.dirname(__file__), pkg, "__init__.py")
    if not os.path.exists(init):
        open(init, "w").close()

# ── Qt high-DPI support ──────────────────────────────────────────
os.environ.setdefault("QT_AUTO_SCREEN_SCALE_FACTOR", "1")

from PyQt5.QtWidgets import QApplication
from PyQt5.QtCore    import Qt
from PyQt5.QtGui     import QIcon

from ui.main_window import NexusFirewallWindow


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("NexusFirewall")
    app.setApplicationVersion("2.0.0")
    app.setOrganizationName("NexusSec")

    # Dark fusion palette base
    app.setStyle("Fusion")

    window = NexusFirewallWindow()
    window.show()

    # Greet in logs
    window._on_log("NexusFirewall v2.0 initialized.", "success")
    window._on_log("Press ▶ ENGAGE to start packet capture / simulation.", "info")
    window._on_log("Run as Administrator for real WinDivert capture.", "warning")
    window._on_status("OFFLINE")

    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
