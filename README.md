# NetGuard Pro

> **Advanced Network Security Monitor | CLI + Web Dashboard**
> Built in Python | Kali Linux / WSL / Ubuntu / Android Compatible

![Python](https://img.shields.io/badge/Python-3.8+-blue?style=flat-square&logo=python)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20WSL%20%7C%20Android-green?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)
![Use](https://img.shields.io/badge/Use-Educational%20%26%20Defensive-red?style=flat-square)

---

## What is NetGuard Pro?

NetGuard Pro is a Python-based **defensive network security tool** designed for learning and monitoring your own network infrastructure. It combines multiple security utilities into a single CLI + Web Dashboard interface.

Built as a **learning project** to understand how network attacks work, how firewalls operate, and how to detect threats in real time.

---

## Features

### Network Monitoring
- Real-time packet capture with automatic threat detection
- Port scanner with service fingerprinting and risk assessment
- Active connection monitor with malware port detection

### Intrusion Detection System (IDS)
- Port scan detection (8+ ports in 10 seconds)
- DDoS / flood detection (100+ packets in 5 seconds)
- Brute force detection (SSH, RDP, FTP, MySQL, VNC)
- Malware C2 port detection (31337, 4444, 6667, etc.)
- TCP stealth scan detection (NULL, XMAS, FIN scans)
- Payload signature analysis (SQLi, XSS, shellcode, path traversal)
- Suspicious DNS query detection (C2 domains, phishing patterns)

### Firewall System
- Rule-based packet filtering (ALLOW / DENY / LOG)
- 13 default hardened rules loaded automatically
- Real iptables integration (apply rules to Linux firewall)
- Save/load rules as JSON
- **Practice Simulator** with 6 real attack scenarios

### Additional Tools
- WiFi network analyzer
- Suspicious process scanner
- File hash scanner (MD5/SHA1/SHA256 with malware signature check)
- IP block/unblock via iptables
- Alert log (JSON format, persistent)
- Web dashboard (auto-refresh, dark theme)

---

## Screenshots

```
+--------------------------------------------------------------+
|                    NETGUARD PRO v2.0                         |
|         Advanced Network Security + Firewall System         |
+--------------------------------------------------------------+
|  [1]  Port Scanner + Service Detection                       |
|  [2]  Live Traffic Monitor + Full IDS (needs sudo)          |
|  [3]  WiFi Network Analyzer                                  |
|  [5]  IDS / Alert Summary Report                             |
|  [6]  Web Dashboard                 (browser UI)             |
|  [7]  Dashboard + Traffic Monitor   (all-in-one)             |
|  [8]  Suspicious Process Scanner                             |
|  [9]  File Hash / Malware Scanner                            |
|  [A]  Active Connections + Threat Check                      |
|  [B]  Block / Unblock an IP                                  |
|  [C]  View Alert Log File                                    |
|  [F]  FIREWALL SYSTEM + Practice Simulator                   |
|  [0]  Exit                                                   |
+--------------------------------------------------------------+
```

---

## Quick Start

### Requirements

- Python 3.8+
- Linux (Kali, Ubuntu, Debian) or WSL
- sudo/root for traffic monitoring and iptables

### Install & Run

```bash
# Clone the repo
git clone https://github.com/abdullah-talib/netguard-pro.git
cd netguard-pro

# Install dependencies
sudo apt install -y python3 iptables network-manager

# Run (interactive menu)
sudo python3 netguard_pro.py
```

### Direct Commands

```bash
# Port scan
sudo python3 netguard_pro.py scan 192.168.1.1 1 1024

# Live traffic monitor + IDS
sudo python3 netguard_pro.py monitor -i eth0 -v

# Web dashboard (listens on 127.0.0.1 only)
python3 netguard_pro.py dashboard -p 8080
# Open: http://localhost:8080

# Firewall menu
sudo python3 netguard_pro.py firewall
```

---

## Platform Support

| Platform | Port Scan | Traffic Monitor | WiFi | Firewall | Dashboard |
|----------|-----------|----------------|------|---------|-----------|
| Kali Linux | Full | Full | Full | Full | Full |
| Ubuntu/Debian | Full | Full | Full | Full | Full |
| WSL (Windows) | Full | Fallback mode | Limited | Limited | Full |
| Android (Termux) | Full | Root needed | Limited | Root needed | Full |

---

## Firewall Practice Simulator

The built-in simulator lets you **learn how firewalls work** without any risk:

```
[F] Firewall System -> [S] Practice Simulator

Scenarios available:
  1. Port Scan Attack
  2. DDoS Simulation
  3. Malware C2 Beacon
  4. Brute Force SSH
  5. SMB EternalBlue (WannaCry-style)
  6. Mixed Normal + Attack Traffic
```

Each scenario shows packets passing through your firewall rules in real time, with color-coded ALLOW/DENY/LOG decisions and a lesson explaining the attack.

---

## Detected Threats

| Alert Type | Severity | Description | MITRE ATT&CK |
|------------|----------|-------------|--------------|
| PORT_SCAN_DETECTED | HIGH | 8+ ports probed in 10s | T1046 Network Service Discovery |
| DDOS_FLOOD | CRITICAL | 100+ packets in 5s | T1498 Network Denial of Service |
| BRUTE_FORCE | CRITICAL | Repeated auth attempts | T1110 Brute Force |
| MALWARE_PORT | HIGH | Connection to C2 port | T1571 Non-Standard Port |
| PAYLOAD_SIGNATURE | HIGH | SQLi, shellcode, XSS found | T1190 Exploit Public-Facing Application |
| SUSPICIOUS_DNS | MEDIUM | C2 or phishing domain | T1071.004 Application Layer Protocol: DNS |
| NULL_SCAN / XMAS_SCAN | HIGH | Stealth recon detected | T1046 Network Service Discovery |
| ICMP_FLOOD | HIGH | Ping flood / Smurf attack | T1498 Network Denial of Service |
| SUSPICIOUS_PROCESS | HIGH | Attack tool running locally | n/a (host check) |
| MALWARE_DETECTED | CRITICAL | File matches known hash | n/a (hash match) |

### Dashboard security
The web dashboard binds to `127.0.0.1` by default. Every API call needs a random per-session token that is only embedded in the dashboard page, and requests with an unexpected `Host` header are rejected. This blocks other machines on the network, cross-site request forgery from other websites, and DNS-rebinding attacks. To expose it on a trusted lab network, set `NETGUARD_HOST=0.0.0.0`.

---

## Project Structure

```
netguard-pro/
├── netguard_pro.py          # Main tool (single file)
├── README.md                # This file
├── LICENSE                  # MIT License
├── DOCS.md                  # Full documentation
├── .gitignore               # Git ignore rules
└── netguard_alerts.log      # Generated at runtime (not committed)
```

---

## Skills Demonstrated

This project demonstrates practical knowledge of:

- **Python networking:** raw sockets, packet parsing, struct
- **Multi-threading:** concurrent port scanning, background monitor
- **Network protocols:** TCP/IP, UDP, ICMP, DNS, HTTP
- **Linux networking:** iptables, ss, nmcli, iwlist
- **Web development:** HTTP server, REST API, real-time dashboard
- **Security concepts:** IDS, firewall rules, attack signatures
- **Threat detection:** behavioral analysis, signature matching

---

## Legal Disclaimer

> **This tool is built for educational purposes and defensive security only.**
>
> Use ONLY on networks and devices you own or have explicit written permission to test.
>
> Unauthorized use is illegal under:
> - Pakistan: PECA 2016
> - USA: Computer Fraud and Abuse Act (CFAA)
> - UK: Computer Misuse Act 1990
> - EU: Directive on Attacks Against Information Systems
>
> The author is not responsible for any misuse of this tool.

---

## Author

**Abdullah Bin Talib**
BS Digital Forensics & Cyber Security graduate

- GitHub: [@abdullah-talib](https://github.com/abdullah-talib)

---

## License

MIT License. See [LICENSE](LICENSE) for details.

Additional clause: This software must not be used for unauthorized access to computer systems.

---

*If this project helped you learn, give it a star!*
