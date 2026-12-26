# Nexus Firewall

A Windows firewall in Python that inspects live packets, scores the risk of each source IP and blocks or quarantines suspicious ones. The interface is built with PyQt5, and packet capture uses WinDivert.

![Nexus Firewall dashboard running in simulation mode](docs/dashboard.png)

## What it detects

| Check | How it works |
|---|---|
| Port scan | More than 20 different destination ports from one source IP |
| SYN flood | More than 500 SYN packets per second from one source IP |
| UDP flood | More than 1,000 UDP packets per second |
| ICMP flood | More than 100 ICMP packets per second |
| Payload patterns | Known SQL injection, XSS and shellcode strings |
| Suspicious ports | Ports often used by backdoors |
| Host spread | One source IP contacting more than 50 hosts |

Every hit adds to a risk score that decays over time. A source IP is blocked at the critical level and quarantined (logged only) at the high level.

## Rules

Rules can match an IP address, port, protocol, CIDR range, domain or payload keyword, and run in priority order. Country, rate limit and time-based rules are planned.

## Run it

You need Windows 10 or 11, Python 3.10 or newer, and administrator rights for live capture.

```bash
git clone https://github.com/mertkarakuzu/nexus-firewall
cd nexus-firewall
pip install -r requirements.txt
python main.py
```

If the `pydivert` package isn't installed, the app starts in simulation mode with generated traffic, so you can try the interface on any system.

## Project layout

```
main.py                    entry point
core/firewall_engine.py    rules, threat scoring, statistics and logging
core/worker.py             packet capture thread and simulation mode
ui/main_window.py          interface and charts
```

## Known limits

- Payload checks compare plain text patterns, so they can't see inside encrypted traffic such as HTTPS.
- The port scan counter has no time window yet, so a busy but harmless host can be flagged.
- The level and search filters in the System Logs tab don't work yet.

Use it only on systems and networks you own or have permission to monitor.
