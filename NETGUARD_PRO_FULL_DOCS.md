# NetGuard Pro v2.0 — Complete Documentation

> **Legal Notice:** Sirf apne khud ke network aur devices pe use karo.
> PECA 2016 — Pakistan mein unauthorized access = 3 saal qaid + fine.

---

## Table of Contents

1. [What is NetGuard Pro](#what-is-netguard-pro)
2. [System Requirements](#system-requirements)
3. [Installation Guide](#installation-guide)
   - [Kali Linux](#kali-linux)
   - [Ubuntu / Debian](#ubuntu--debian)
   - [WSL (Windows)](#wsl-windows)
   - [Android (Termux)](#android-termux)
4. [How to Run — CLI vs GUI](#how-to-run--cli-vs-gui)
5. [All Commands Reference](#all-commands-reference)
6. [Feature Guide](#feature-guide)
   - [Port Scanner](#1-port-scanner)
   - [Traffic Monitor + IDS](#2-traffic-monitor--ids)
   - [WiFi Analyzer](#3-wifi-analyzer)
   - [Audio Recorder](#4-audio-recorder)
   - [IDS Alert System](#5-ids-alert-system)
   - [Web Dashboard](#6-web-dashboard)
   - [Process Scanner](#7-process-scanner)
   - [File Hash Scanner](#8-file-hash--malware-scanner)
   - [Connections Check](#9-active-connections-check)
   - [IP Block/Unblock](#10-ip-blockunblock)
7. [Firewall System](#firewall-system)
   - [How Firewall Works](#how-firewall-works)
   - [Firewall Rules Guide](#firewall-rules-guide)
   - [Apply to Real System](#apply-to-real-system-iptables)
   - [Hardening Tips](#hardening-tips--crackable-na-ho)
8. [Firewall Practice Simulator](#firewall-practice-simulator)
   - [All Scenarios](#all-scenarios)
   - [Training Guide](#training-guide)
9. [Alert System Reference](#alert-system-reference)
10. [Troubleshooting](#troubleshooting)
11. [Quick Reference Card](#quick-reference-card)

---

## What is NetGuard Pro

NetGuard Pro ek all-in-one network security tool hai jo ye kaam karta hai:

- Real-time network traffic monitor karna
- Attacks automatically detect karna (port scan, DDoS, brute force, malware)
- Firewall rules banana aur apply karna
- Firewall practice karna simulator ke through
- WiFi networks analyze karna
- Suspicious processes aur files scan karna
- Sab kuch ek CLI menu ya browser dashboard se control karna

---

## System Requirements

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| OS | Linux (any) | Kali Linux 2023+ |
| Python | 3.8+ | 3.10+ |
| RAM | 256 MB | 512 MB+ |
| Root/sudo | Traffic monitor ke liye | Port scan bhi sudo se better |
| Network | Any | Ethernet for best capture |
| Audio | Optional | ALSA/PulseAudio for mic |

---

## Installation Guide

### Kali Linux

Kali Linux sabse best platform hai is tool ke liye — sab tools pehle se installed hote hain.

```bash
# Step 1: File download/copy karo
# (Ya Claude se download karke copy karo)
cp netguard_pro.py ~/netguard_pro.py
cd ~

# Step 2: Executable banao
chmod +x netguard_pro.py

# Step 3: Dependencies check + install
sudo apt update
sudo apt install -y python3 python3-pip alsa-utils ffmpeg network-manager iptables

# Step 4: Run karo
sudo python3 netguard_pro.py
```

**Kali mein extra tools (optional but recommended):**
```bash
sudo apt install -y nmap wireshark net-tools iproute2 tcpdump
```

---

### Ubuntu / Debian

```bash
# Step 1: System update
sudo apt update && sudo apt upgrade -y

# Step 2: Python aur tools
sudo apt install -y python3 python3-pip alsa-utils iptables network-manager

# Step 3: Audio recording ke liye
sudo apt install -y ffmpeg

# Step 4: Run
sudo python3 netguard_pro.py
```

**Ubuntu mein interface dhundhna:**
```bash
ip link show
# eth0 = Ethernet
# wlan0 = WiFi
# lo = loopback (127.0.0.1)
```

---

### WSL (Windows Subsystem for Linux)

WSL mein kuch limitations hain lekin majority features kaam karte hain.

```bash
# Step 1: WSL mein Kali ya Ubuntu install karo (Windows Store se)
# Phir WSL terminal kholo

# Step 2: File copy karo
# Windows se: cp /mnt/c/Users/YourName/Downloads/netguard_pro.py ~/

# Step 3: Dependencies
sudo apt update
sudo apt install -y python3 alsa-utils net-tools iproute2

# Step 4: Run (WSL mein sudo automatic nahi chahiye usually)
python3 netguard_pro.py
```

**WSL Limitations:**
| Feature | WSL Status | Fix |
|---------|-----------|-----|
| Port Scanner | Works | No issue |
| Traffic Monitor | Partial (fallback mode) | Use real Linux |
| WiFi Analyzer | Limited | nmcli may not work |
| Audio Recorder | May not work | WSL has no audio by default |
| Firewall (iptables) | Needs WSL2 + workaround | Use real Linux |
| Web Dashboard | Works | http://localhost:8080 |

**WSL mein sahi IP find karna:**
```bash
# WSL ka IP
ip addr show eth0

# Windows ka actual IP (Windows CMD mein)
ipconfig

# Router/gateway
ip route | grep default
```

---

### Android (Termux)

Android pe Termux app ke through chalao — root optional hai kuch features ke liye.

```bash
# Step 1: Termux install karo (F-Droid se, Play Store wala outdated hai)
# https://f-droid.org/packages/com.termux/

# Step 2: Termux mein packages install
pkg update && pkg upgrade -y
pkg install python python-pip termux-api openssh nmap

# Step 3: Python dependencies
pip install requests

# Step 4: File copy karo Termux mein
# (Claude se download karke Internal Storage mein rakho)
cp /sdcard/netguard_pro.py ~/

# Step 5: Run karo
python netguard_pro.py
```

**Android/Termux Features:**
| Feature | Works? | Note |
|---------|--------|------|
| Port Scanner | Yes | Full support |
| Traffic Monitor | Partial | Needs root for raw socket |
| WiFi | Limited | termux-wifi-scaninfo ke saath |
| Audio | Yes | termux-microphone-record |
| Dashboard | Yes | Browser mein http://localhost:8080 |
| Firewall (iptables) | Root only | Needs rooted Android |

**Termux WiFi scan:**
```bash
# Termux API install
pkg install termux-api
# Termux:API app bhi install karo (Play Store)
termux-wifi-scaninfo
```

**Termux Audio:**
```bash
# Mic se record
termux-microphone-record -l 10 -f rec.wav
```

---

## How to Run — CLI vs GUI

### CLI (Command Line) — Menu Mode

Koi argument na do — interactive menu khulega:

```bash
sudo python3 netguard_pro.py
```

Menu dikhega:
```
+--------------------------------------------------------------+
|                    NETGUARD PRO v2.0                         |
+--------------------------------------------------------------+
|  [1]  Port Scanner + Service Detection                       |
|  [2]  Live Traffic Monitor + Full IDS                        |
|  [3]  WiFi Network Analyzer                                  |
|  [4]  Audio Recorder + Analyzer                              |
|  [5]  IDS / Alert Summary Report                             |
|  [6]  Web Dashboard                                          |
|  [7]  Dashboard + Traffic Monitor                            |
|  [8]  Suspicious Process Scanner                             |
|  [9]  File Hash / Malware Scanner                            |
|  [A]  Active Connections + Threat Check                      |
|  [B]  Block / Unblock an IP                                  |
|  [C]  View Alert Log File                                    |
|  [F]  FIREWALL SYSTEM + Practice Simulator                   |
|  [0]  Exit                                                   |
+--------------------------------------------------------------+

  Select [0-9/A-F]:
```

Number ya letter press karo aur Enter — tool puchega baaki details.

---

### GUI (Web Dashboard Mode)

```bash
# Dashboard start karo
python3 netguard_pro.py dashboard

# Ya menu se option 6

# Phir browser mein kholo:
# http://localhost:8080
```

Dashboard features:
- Real-time traffic table (auto-refresh 3s)
- Alert panel with severity colors
- Port scan button (target IP enter karo)
- WiFi scan button
- Mic record button
- IP block button
- Stats cards (packets, alerts, malware signals)

---

### Direct CLI Commands (Bina Menu)

```bash
# Port scan
sudo python3 netguard_pro.py scan 192.168.1.1 1 1024

# Traffic monitor
sudo python3 netguard_pro.py monitor -i eth0 -v

# WiFi
python3 netguard_pro.py wifi

# Audio
python3 netguard_pro.py audio -d 10

# IDS report
python3 netguard_pro.py ids

# Process scan
python3 netguard_pro.py processes

# Active connections
python3 netguard_pro.py connections

# File scan
python3 netguard_pro.py filescan /path/to/file

# Dashboard
python3 netguard_pro.py dashboard -p 8080

# Dashboard + monitor saath
sudo python3 netguard_pro.py dashboard --with-monitor

# Firewall menu
sudo python3 netguard_pro.py firewall
```

---

## All Commands Reference

### Complete CLI Syntax

```
python3 netguard_pro.py [COMMAND] [OPTIONS]

COMMANDS:
  (none)          Interactive menu
  scan            Port scanner
  monitor         Traffic monitor + IDS
  wifi            WiFi analyzer
  audio           Mic recorder
  ids             Alert summary
  processes       Process scanner
  connections     Connection checker
  filescan        File hash scanner
  dashboard       Web dashboard
  firewall        Firewall menu
```

### Scan Options

```bash
python3 netguard_pro.py scan [HOST] [START_PORT] [END_PORT]

# Examples:
python3 netguard_pro.py scan 127.0.0.1              # localhost, ports 1-1024
python3 netguard_pro.py scan 192.168.1.1 1 65535    # full scan
python3 netguard_pro.py scan 10.0.0.5 80 8080       # web ports only
```

### Monitor Options

```bash
python3 netguard_pro.py monitor [-i INTERFACE] [-v]

  -i eth0    Specific interface
  -v         Verbose (show all packets)

# Examples:
sudo python3 netguard_pro.py monitor               # auto interface
sudo python3 netguard_pro.py monitor -i wlan0      # WiFi interface
sudo python3 netguard_pro.py monitor -i eth0 -v    # verbose ethernet
```

### Audio Options

```bash
python3 netguard_pro.py audio [-d SECONDS] [-o OUTPUT_FILE]

  -d 10      Duration in seconds
  -o rec.wav Output filename

# Examples:
python3 netguard_pro.py audio -d 5
python3 netguard_pro.py audio -d 30 -o interview.wav
```

### Dashboard Options

```bash
python3 netguard_pro.py dashboard [-p PORT] [--with-monitor]

  -p 8080          Port number
  --with-monitor   Also start traffic monitor

# Examples:
python3 netguard_pro.py dashboard
python3 netguard_pro.py dashboard -p 9090
sudo python3 netguard_pro.py dashboard --with-monitor
```

---

## Feature Guide

### 1. Port Scanner

Kisi bhi host ke open ports detect karta hai, service identify karta hai, aur risk level batata hai.

**Menu se:** Press `1` → Target IP enter karo → Start/End port enter karo

**CLI se:**
```bash
sudo python3 netguard_pro.py scan 192.168.1.1 1 1024
```

**Output samajhna:**
```
  PORT    SERVICE         RISK    BANNER
  22/tcp  SSH             MED     OpenSSH 8.9p1
  80/tcp  HTTP            OK      HTTP/1.1 200 OK
  445/tcp SMB             HIGH    (blank)
  4444/tcp Unknown        HIGH    (blank)  <- Metasploit!
```

**Risk Levels:**
- `HIGH` = Immediately check karo (Telnet, SMB, RDP, MongoDB, Docker API)
- `MED`  = Monitor karo (SSH, FTP, MySQL)
- `OK`   = Normal (HTTP, HTTPS)

**Dangerous ports to watch:**
```
23    = Telnet    - UNENCRYPTED, disable immediately
445   = SMB       - EternalBlue exploit target
3389  = RDP       - Brute force target
27017 = MongoDB   - Often exposed without auth
2375  = Docker    - CRITICAL, gives root access
9200  = Elastic   - Data leak risk
4444  = Meterpreter/Metasploit
1337  = Backdoor
```

---

### 2. Traffic Monitor + IDS

Real-time network packets capture karta hai aur automatically threats detect karta hai.

**Menu se:** Press `2` → Interface enter karo (Enter for auto) → Verbose? y/n

**CLI se:**
```bash
sudo python3 netguard_pro.py monitor -i eth0 -v
```

**IDS kya detect karta hai:**

| Threat | Trigger | Severity |
|--------|---------|---------|
| PORT_SCAN | 8+ unique ports in 10s | HIGH |
| PORT_PROBE | 8+ port probes | MEDIUM |
| DDOS_FLOOD | 100+ packets in 5s | CRITICAL |
| TRAFFIC_SPIKE | 50+ packets in 5s | HIGH |
| BRUTE_FORCE | 5+ attempts on SSH/RDP/FTP | CRITICAL |
| MALWARE_PORT | Connection to port 4444/1337/6667 etc | HIGH |
| PAYLOAD_SIGNATURE | SQL injection, shellcode, XSS etc | HIGH |
| SUSPICIOUS_DNS | C2 domains, fake update sites | MEDIUM |
| NULL_SCAN | TCP null scan (stealth recon) | HIGH |
| XMAS_SCAN | TCP XMAS scan | HIGH |
| FIN_SCAN | TCP FIN scan | MEDIUM |
| ICMP_FLOOD | 30+ pings in 3s | HIGH |

**Interface kaunsa use karna hai:**
```bash
# Available interfaces dekhna
ip link show

# Common:
# eth0  = Wired ethernet
# wlan0 = WiFi
# ens33 = VMware ethernet
# ens3  = Cloud/VPS ethernet
```

**Note:** Agar `AF_PACKET` error aaye (WSL mein) to fallback mode automatically start hota hai — `ss` command se connections monitor karta hai.

---

### 3. WiFi Analyzer

Nearby WiFi networks scan karta hai.

**Menu se:** Press `3`

**CLI se:**
```bash
python3 netguard_pro.py wifi
```

**Output:**
```
SSID                           BSSID               CH    SIGNAL  SECURITY
HomeNetwork                    AA:BB:CC:DD:EE:FF   6     87      WPA2
Office_WiFi                    11:22:33:44:55:66   11    62      WPA3
OpenNetwork                    AA:11:22:33:44:55   1     45      [OPEN NETWORK]
```

**Security samajhna:**
- `WPA3` = Most secure
- `WPA2` = Good, standard
- `WPA`  = Old, upgrade karo
- `OPEN` = No password — NEVER use for sensitive data

**Agar WiFi scan kaam na kare:**
```bash
# Interface UP karo
sudo ip link set wlan0 up

# nmcli check
sudo systemctl start NetworkManager
nmcli dev wifi list

# Direct iwlist
sudo iwlist wlan0 scan
```

---

### 4. Audio Recorder

Apne microphone se audio record karta hai aur analyze karta hai.

**Menu se:** Press `4` → Duration enter karo

**CLI se:**
```bash
python3 netguard_pro.py audio -d 10
python3 netguard_pro.py audio -d 30 -o test.wav
```

**Audio Analysis output:**
```
--- Audio Analysis ---
Duration   : 10.0s
Sample Rate: 44100 Hz
Channels   : 2 (Stereo)
Bit Depth  : 16 bit
RMS Level  : 1247 (61.9 dB)
Audio Level: Normal Speech
```

**Level guide:**
- `< 100 RMS` = Silent / No sound
- `100-500`   = Low / Background noise
- `500-2000`  = Normal speech
- `> 2000`    = Loud / Music / Noise

**Agar recording fail hoe:**
```bash
# ALSA install
sudo apt install alsa-utils

# Test
arecord -l                    # Mic devices list
arecord -d 3 test.wav         # 3 second test
aplay test.wav                # Playback

# FFmpeg alternative
sudo apt install ffmpeg
ffmpeg -f alsa -i default -t 5 test.wav
```

---

### 5. IDS Alert System

Sare collected threats ka summary dikhata hai.

**Menu se:** Press `5`

**CLI se:**
```bash
python3 netguard_pro.py ids
```

**Alert log file dekhna:**
```bash
# Log file automatically banta hai
cat netguard_alerts.log

# Last 10 alerts
tail -10 netguard_alerts.log

# Critical alerts filter
grep "CRITICAL" netguard_alerts.log
```

**Alert structure (JSON format log mein):**
```json
{
  "id": 1,
  "type": "PORT_SCAN_DETECTED",
  "severity": "HIGH",
  "src": "192.168.1.50",
  "detail": "15 unique ports in 10s",
  "time": "14:32:11",
  "date": "2025-01-15",
  "extra": {"Ports": 15, "Action": "Monitor source"}
}
```

---

### 6. Web Dashboard

Browser-based real-time interface.

**Menu se:** Press `6` → Port enter karo (default 8080)

**CLI se:**
```bash
python3 netguard_pro.py dashboard -p 8080
```

**Browser mein:** `http://localhost:8080`

**Dashboard panels:**
1. **Stats Cards** — Packets, Open Ports, Total Alerts, Critical, Malware
2. **Live Traffic** — Real-time packet table
3. **Threat Alerts** — Color-coded alert feed
4. **Port Scan** — IP enter karo, SCAN button
5. **WiFi Networks** — SCAN WIFI button
6. **Audio** — RECORD button (apna mic)

**Remote access (LAN se dashboard dekhna):**
```bash
# Dashboard apna IP pe bhi accessible hai
# LAN IP dhundhna
ip addr show | grep "inet "

# Phir kisi bhi device se:
http://192.168.1.X:8080
```

---

### 7. Process Scanner

Local machine ke suspicious processes dhundta hai.

**Menu se:** Press `8`

**CLI se:**
```bash
python3 netguard_pro.py processes
```

**Kya detect karta hai:**
- Hacking tools: nmap, masscan, nikto, sqlmap
- Password crackers: hydra, john, hashcat
- Exploit frameworks: metasploit, msfconsole
- WiFi attacks: aircrack, wifite, reaver
- MITM tools: ettercap, bettercap, arpspoof
- Credentials tools: mimikatz, lazagne
- Crypto miners: xmrig, minerd
- Anonymizers: tor, torsocks

---

### 8. File Hash / Malware Scanner

File ka MD5/SHA1/SHA256 hash nikalti hai aur known malware signatures se compare karti hai.

**Menu se:** Press `9` → File path enter karo

**CLI se:**
```bash
python3 netguard_pro.py filescan /path/to/suspicious_file
python3 netguard_pro.py filescan ~/Downloads/unknown.exe
```

**Output:**
```
[FILE SCAN] Scanning: /home/user/suspicious.exe
  MD5   : 44d88612fea8a8f36de82e1278abb02f
  SHA1  : 3395856ce81f2b7382dee72602f798b642f14d4
  SHA256: 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f

  [!!!] MALWARE DETECTED: EICAR test virus
```

**VirusTotal pe check karna:**
```bash
# Hash copy karo aur ye URL mein paste karo:
https://www.virustotal.com/gui/search/[SHA256_HASH]

# Example:
https://www.virustotal.com/gui/search/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
```

---

### 9. Active Connections Check

Current open network connections check karta hai aur malware ports identify karta hai.

**Menu se:** Press `A`

**CLI se:**
```bash
python3 netguard_pro.py connections
```

**Output:**
```
  PROTO  LOCAL                     REMOTE                    STATUS       RISK
  tcp    0.0.0.0:22                0.0.0.0:*                 LISTEN       OK
  tcp    192.168.1.5:49234         104.26.10.234:443         ESTABLISHED  OK
  tcp    192.168.1.5:51234         185.220.101.5:4444        ESTABLISHED  MALWARE PORT
```

---

### 10. IP Block/Unblock

**Menu se:** Press `B`

```
  (B)lock or (U)nblock?
  IP address: 192.168.1.50
```

**Ye iptables use karta hai — sudo required:**
```bash
# Manual block (same effect):
sudo iptables -I INPUT -s 192.168.1.50 -j DROP

# Manual unblock:
sudo iptables -D INPUT -s 192.168.1.50 -j DROP

# Blocked IPs dekhna:
sudo iptables -L INPUT -n | grep DROP
```

---

## Firewall System

### How Firewall Works

Firewall ek "gatekeeper" hai jo incoming aur outgoing traffic ko rules ke basis pe allow ya block karta hai.

```
Internet/Network
      |
      v
+--[FIREWALL]--+
|  Rule 1: DENY SSH from internet  |
|  Rule 2: ALLOW HTTP out          |
|  Rule 3: LOG all RDP             |
|  Rule 4: DENY all inbound        |
+------------------+
      |
      v
Your Computer/Network
```

**Packet ka safar:**

```
Packet arrives
      |
      v
Rule 1 match? --> No --> Rule 2 match? --> No --> Rule N match? --> No --> Default Policy
      |                       |                        |
     Yes                     Yes                      Yes
      |                       |                        |
   Action                  Action                   Action
(ALLOW/DENY/LOG)        (ALLOW/DENY/LOG)         (ALLOW/DENY/LOG)
```

---

### Firewall Rules Guide

**Menu se:** Press `F` → Firewall menu

**Rule Fields:**

| Field | Options | Meaning |
|-------|---------|---------|
| Action | ALLOW / DENY / LOG | Kya karna hai packet ke saath |
| Direction | IN / OUT / BOTH | Traffic ki direction |
| Protocol | TCP / UDP / ICMP / ANY | Network protocol |
| Source | IP, CIDR, or ANY | Kis IP se aaya |
| Dest | IP, CIDR, or ANY | Kahan ja raha |
| Port | Number or ANY | Kaun sa port |

**Default Hardened Ruleset (jo automatically load hoti hai):**

```
#1  DENY IN  TCP  ANY -> ANY :23      Block Telnet
#2  DENY IN  TCP  ANY -> ANY :1337    Block Backdoor
#3  DENY IN  TCP  ANY -> ANY :4444    Block Metasploit
#4  DENY IN  TCP  ANY -> ANY :31337   Block Elite backdoor
#5  DENY IN  TCP  ANY -> ANY :6667    Block IRC Botnet
#6  DENY IN  ANY  ANY -> ANY :135     Block RPC
#7  DENY IN  TCP  ANY -> ANY :445     Block SMB (EternalBlue)
#8  LOG  IN  TCP  ANY -> ANY :22      Log SSH attempts
#9  LOG  IN  TCP  ANY -> ANY :3389    Log RDP attempts
#10 ALLOW OUT TCP  ANY -> ANY :80     Allow HTTP out
#11 ALLOW OUT TCP  ANY -> ANY :443    Allow HTTPS out
#12 ALLOW OUT UDP  ANY -> ANY :53     Allow DNS out
#13 DENY IN  ANY  ANY -> ANY :ANY     Default deny all inbound
```

**Custom rule add karna:**

```
Firewall Menu -> [2] Add Rule

Action (ALLOW/DENY/LOG): DENY
Direction (IN/OUT/BOTH) : IN
Protocol (TCP/UDP/ANY)  : TCP
Source IP [ANY]         : 192.168.5.50
Dest   IP [ANY]         : ANY
Port [ANY]              : 3306
Description             : Block external MySQL access
```

**CIDR notation (IP ranges):**
```
192.168.1.0/24   = Sari 192.168.1.x IPs
10.0.0.0/8       = Sari 10.x.x.x IPs
172.16.0.0/12    = Private range
0.0.0.0/0        = ALL IPs (same as ANY)
```

---

### Apply to Real System (iptables)

Apne rules ko actual Linux firewall pe apply karna:

**Menu se:** `F` → `[5] Apply Rules to iptables`

```bash
# Ya manually:
sudo python3 netguard_pro.py firewall
# Phir option 5
```

**kya hota hai internally:**
```bash
# Ye commands run hoti hain automatically:
sudo iptables -F                                    # Flush old rules
sudo iptables -P INPUT DROP                        # Default: block all in
sudo iptables -P FORWARD DROP                      # Block forwarding
sudo iptables -P OUTPUT ACCEPT                     # Allow all out
sudo iptables -A INPUT -i lo -j ACCEPT             # Allow loopback
sudo iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT  # Allow established
# Phir tumhari rules...
```

**Rules permanent karna (reboot ke baad bhi):**
```bash
# Ubuntu/Debian:
sudo apt install iptables-persistent
sudo netfilter-persistent save

# Kali Linux:
sudo iptables-save > /etc/iptables/rules.v4

# Check
sudo iptables -L -n -v
```

**Rules save/load karna (JSON format):**
```
Firewall Menu -> [6] Save Rules    -> netguard_fw_rules.json
Firewall Menu -> [7] Load Rules    <- netguard_fw_rules.json
```

---

### Hardening Tips — Crackable Na Ho

Ye steps follow karo jo firewall practically uncrackable bane:

#### 1. Default Deny Policy
```
Sab block karo pehle, phir sirf zaruri cheezein allow karo.
NEVER "default allow" — ye backwards hai.
```

#### 2. Minimize Attack Surface
```bash
# Dekhna kya open hai
sudo netstat -tulpn
# Ya
sudo ss -tulpn

# Jo port zaruri nahi use band karo:
sudo systemctl stop apache2     # HTTP agar chahiye nahi
sudo systemctl disable apache2
```

#### 3. SSH Hardening (agar SSH use karte ho)
```bash
# /etc/ssh/sshd_config mein:
PermitRootLogin no              # Root se SSH block
PasswordAuthentication no       # Password se login band
PubkeyAuthentication yes        # Sirf keys se
MaxAuthTries 3                  # 3 attempts ke baad disconnect
Port 2222                       # Default port change karo

# Restart
sudo systemctl restart sshd
```

#### 4. Rate Limiting (Brute Force stop karo)
```bash
# SSH pe rate limit iptables se:
sudo iptables -A INPUT -p tcp --dport 22 -m state --state NEW -m recent --set
sudo iptables -A INPUT -p tcp --dport 22 -m state --state NEW -m recent --update --seconds 60 --hitcount 4 -j DROP
# (Max 4 connections per minute per IP)
```

#### 5. Log Everything Suspicious
```bash
# iptables mein logging:
sudo iptables -A INPUT -j LOG --log-prefix "NETGUARD-DROP: " --log-level 4
```

#### 6. Geo-blocking (agar international traffic nahi chahiye)
```bash
# ipset se country blocks (advanced):
sudo apt install ipset
# Phir country IP ranges download karke block karo
```

#### 7. Regular Audit
```bash
# Rules dekhna
sudo iptables -L -n -v --line-numbers

# Connections dekhna
sudo ss -tunp

# Logs dekhna
sudo dmesg | grep "NETGUARD"
sudo tail -f /var/log/syslog | grep iptables
```

#### 8. Fail2Ban (Automatic IP blocking after failed attempts)
```bash
sudo apt install fail2ban
sudo systemctl start fail2ban
sudo systemctl enable fail2ban

# SSH ke liye automatic banta hai
# Check:
sudo fail2ban-client status sshd
```

#### 9. AppArmor / SELinux (Process-level security)
```bash
# AppArmor (Ubuntu/Kali):
sudo apt install apparmor apparmor-utils
sudo aa-status

# Enable
sudo systemctl enable apparmor
```

#### Summary — Firewall jo crack nahi hoti:
```
1. Default DENY policy
2. Minimum open ports
3. Rate limiting on all auth services
4. SSH key-based auth only, non-standard port
5. Fail2Ban for automatic blocking
6. Log all denied traffic
7. Regular rule audit
8. AppArmor for process isolation
9. Keep system updated (sudo apt upgrade)
10. Use NetGuard Pro monitor to watch in real-time
```

---

## Firewall Practice Simulator

### What is the Simulator

Simulator ek training environment hai jahan tum real attacks ke packets apne firewall rules se guzarte dekh sakte ho — bina kisi real risk ke.

**Menu se:** `F` → `[S] Practice Simulator`

### All Scenarios

#### Scenario 1: Port Scan Attack
```
Attacker: 10.0.0.5
Target: 192.168.1.1
Packets: port 22, 80, 4444, 1337, 443

Training Goal:
  - Dekho kon se ports block hote hain
  - Malware ports (4444, 1337) should be DENIED
  - Normal ports (80, 443) ALLOWED
  - SSH (22) should be LOGGED
```

#### Scenario 2: DDoS Simulation
```
Attackers: 192.168.5.1 to 192.168.5.20 (20 IPs)
Target: 192.168.1.1
Packets: 20 UDP packets to port 80

Training Goal:
  - Rate limiting ka concept samajhna
  - Ek IP se bahut traffic = suspicious
  - Multiple IPs flooding = DDoS
  - Lesson: IP-based blocking + rate limits
```

#### Scenario 3: Malware C2 Beacon
```
Infected Machine: 192.168.1.50 (internal)
C2 Server: 185.220.101.5 (external)
Ports: 6667 (IRC), 4444 (Meterpreter), 53 (DNS)

Training Goal:
  - Outbound malware traffic dekhna
  - IRC aur Metasploit ports OUT mein bhi block karo
  - DNS normal traffic hai, lekin suspicious domains log karo
```

#### Scenario 4: Brute Force SSH
```
Attacker: 203.0.113.42
Target: 192.168.1.1
Packets: 10 TCP connections to port 22

Training Goal:
  - Repeated SSH connections = brute force
  - LOG rule se detect karo
  - Rate limiting se stop karo
  - Fail2Ban integration samajhna
```

#### Scenario 5: SMB EternalBlue
```
Attacker: 172.16.0.99
Target: 192.168.1.1
Ports: 445 (SMB), 135 (RPC)

Training Goal:
  - WannaCry/EternalBlue samajhna
  - Port 445 NEVER expose externally
  - Ye ports default rules mein block hain
```

#### Scenario 6: Mixed Traffic (Advanced)
```
Packets mix:
  8.8.8.8 -> 192.168.1.1 :53 UDP   (Normal DNS)
  1.1.1.1 -> 192.168.1.1 :443 TCP  (Normal HTTPS)
  10.10.10.9 -> 192.168.1.1 :4444  (ATTACK!)
  192.168.1.50 -> 192.168.1.1 :22  (SSH - Monitor)
  45.33.32.156 -> 192.168.1.1 :31337 (ATTACK!)
  192.168.1.1 -> 8.8.8.8 :53 UDP   (Normal DNS out)

Training Goal:
  - Normal vs malicious traffic identify karna
  - Real-world mein mixed traffic hoti hai
  - Context se samajhna kya normal hai
```

### Training Guide

**Beginner Path (Week 1):**
```
Day 1: Simulator run karo, Scenario 1 dekho
       Samjho kaunsa port block hua, kaunsa nahi
Day 2: Rules table dekho (option 3)
       Har rule ka matlab samjho
Day 3: Scenario 3 (Malware C2) run karo
       Outbound traffic ka concept samjho
Day 4: Custom rule add karo (option 4)
       Example: Block port 8888 from specific IP
Day 5: Scenario 6 (Mixed) run karo
       Koshish karo bina help ke identify karo kaunsa attack hai
```

**Intermediate Path (Week 2):**
```
Day 1: Default rules delete karo, khud se rules banao
Day 2: Scenario 4 (Brute Force) run karo, rate limit rule add karo
Day 3: Real iptables pe rules apply karo (Kali Linux pe)
Day 4: Custom scenario banao: apna network IP daalke test karo
Day 5: Log file analyze karo: netguard_alerts.log
```

**Advanced Path (Week 3):**
```
Day 1: Fail2Ban install aur configure karo
Day 2: SSH hardening karo, key-based auth setup karo
Day 3: AppArmor profiles explore karo
Day 4: Network diagram banao: kaunse ports kahan open hain
Day 5: Full security audit karo apne system ka
```

**Custom Packet Test — Apna scenario banao:**
```
Simulator -> [2] Test custom packet

Source IP: 10.5.5.5
Dest IP: 192.168.1.1
Protocol: TCP
Port: 3306
Direction: IN

Result: DENY (Rule #7: Block MySQL from external)
```

---

## Alert System Reference

### Severity Levels

| Level | Color | Meaning | Action |
|-------|-------|---------|--------|
| CRITICAL | Magenta/Purple | Immediate threat | Block IP, investigate now |
| HIGH | Red | Serious threat | Review and respond |
| MEDIUM | Yellow | Suspicious activity | Monitor and log |
| LOW | Green | Informational | Log only |
| INFO | Cyan | System events | No action needed |

### All Alert Types

| Alert Type | Severity | What it Means |
|------------|---------|---------------|
| PORT_SCAN_DETECTED | HIGH | Someone scanning your ports |
| PORT_PROBE | MEDIUM | Few port probes |
| DDOS_FLOOD | CRITICAL | Flood attack |
| TRAFFIC_SPIKE | HIGH | Unusual traffic surge |
| BRUTE_FORCE | CRITICAL | Password guessing attack |
| BRUTE_FORCE_ONGOING | CRITICAL | Attack still continuing |
| MALWARE_PORT | HIGH | Connection to known bad port |
| PAYLOAD_SIGNATURE | HIGH | Attack code in packet |
| SUSPICIOUS_DNS | MEDIUM | Possible C2/phishing domain |
| NULL_SCAN | HIGH | Stealth port recon |
| XMAS_SCAN | HIGH | XMAS stealth scan |
| FIN_SCAN | MEDIUM | FIN stealth scan |
| ICMP_FLOOD | HIGH | Ping flood/Smurf attack |
| SUSPICIOUS_PROCESS | HIGH | Hacking tool running locally |
| MALWARE_DETECTED | CRITICAL | Known malware file found |
| SUSPICIOUS_CONNECTION | CRITICAL | Active malware port connection |
| DANGEROUS_PORT_OPEN | HIGH | High-risk port found in scan |
| OPEN_WIFI | LOW | Open WiFi network detected |
| FIREWALL_BLOCK | MEDIUM | Packet blocked by firewall |
| FIREWALL_LOG | LOW | Packet logged by firewall |
| IP_BLOCKED | INFO | IP manually blocked |

---

## Troubleshooting

### Error: Permission Denied / Raw Socket

```bash
# Root se run karo
sudo python3 netguard_pro.py

# Permanently capability dena (advanced):
sudo setcap cap_net_raw+ep /usr/bin/python3
```

### Error: SyntaxError invalid character

```bash
# Ye WSL encoding issue hai
# LANG set karo
export LANG=en_US.UTF-8
export LC_ALL=en_US.UTF-8

# Ya directly run karo:
python3 -c "import sys; sys.stdout.reconfigure(encoding='utf-8')" 2>/dev/null
python3 netguard_pro.py
```

### Error: Module not found

```bash
# Sab requirements install karo
sudo apt install python3 python3-pip alsa-utils net-tools iproute2
pip3 install --break-system-packages requests  # optional
```

### WiFi Scan Nahi Kar Raha

```bash
# Interface check
iwconfig

# Interface up karo
sudo ip link set wlan0 up

# NetworkManager restart
sudo systemctl restart NetworkManager

# Direct scan
sudo iwlist wlan0 scan
```

### Audio Record Fail

```bash
# Devices check
arecord -l

# Test recording
arecord -d 3 -f cd test.wav
aplay test.wav

# Permissions
sudo usermod -a -G audio $USER
# Logout/login karo
```

### Dashboard Nahi Khul Raha

```bash
# Port busy hai? Dusra try karo
python3 netguard_pro.py dashboard -p 9090

# Firewall block kar raha hai?
sudo ufw allow 8080

# Process check
sudo lsof -i :8080
```

### iptables Command Fail

```bash
# iptables install
sudo apt install iptables

# Check version
sudo iptables --version

# WSL mein iptables usually kaam nahi karta
# Real Linux machine ya VM use karo
```

### Kali Linux mein nmcli WiFi

```bash
# NetworkManager service
sudo systemctl start NetworkManager

# WiFi list
nmcli dev wifi list

# Interface managed mode
nmcli dev set wlan0 managed yes
```

---

## Quick Reference Card

```
+==============================================================+
|              NETGUARD PRO v2.0 — CHEAT SHEET               |
+==============================================================+

INTERACTIVE MENU:
  sudo python3 netguard_pro.py

DIRECT COMMANDS:
  sudo python3 netguard_pro.py scan 192.168.1.1 1 1024
  sudo python3 netguard_pro.py monitor -i eth0 -v
  python3 netguard_pro.py wifi
  python3 netguard_pro.py audio -d 10
  python3 netguard_pro.py ids
  python3 netguard_pro.py processes
  python3 netguard_pro.py connections
  python3 netguard_pro.py filescan /path/to/file
  python3 netguard_pro.py dashboard -p 8080
  python3 netguard_pro.py firewall

MENU OPTIONS:
  [1] Port Scanner          [6] Web Dashboard
  [2] Traffic Monitor+IDS   [7] Dashboard+Monitor
  [3] WiFi Analyzer         [8] Process Scanner
  [4] Audio Recorder        [9] File Scanner
  [5] Alert Summary         [A] Connections Check
  [F] FIREWALL              [B] Block IP
  [0] Exit                  [C] Alert Log

FIREWALL MENU (F):
  [1] Show Rules    [5] Apply to iptables
  [2] Add Rule      [6] Save Rules
  [3] Delete Rule   [7] Load Rules
  [4] Load Defaults [S] SIMULATOR

SIMULATOR SCENARIOS:
  1. Port Scan Attack
  2. DDoS Simulation
  3. Malware C2 Beacon
  4. Brute Force SSH
  5. SMB EternalBlue
  6. Mixed Traffic (Advanced)

ALERT SEVERITIES:
  CRITICAL = Magenta  HIGH = Red
  MEDIUM   = Yellow   LOW  = Green
  INFO     = Cyan

LOG FILES:
  netguard_alerts.log    All alerts (JSON)
  netguard_fw_rules.json Saved firewall rules

DEPENDENCIES:
  sudo apt install alsa-utils iptables network-manager

LEGAL: Own network/devices ONLY.
       PECA 2016 violation = 3 years + fine.
+==============================================================+
```

---

*NetGuard Pro v2.0 — Built for learning, defense, and network awareness.*
*Use responsibly. Protect your own systems.*
