# -*- coding: utf-8 -*-
#!/usr/bin/env python3
"""
NetGuard Pro v2.0 — Advanced Network Security Monitor
CLI + Web Dashboard | Kali Linux / WSL / Ubuntu Compatible
LEGAL: Use ONLY on your own network and devices.
"""

import socket, threading, subprocess, json, os, sys, time
import struct, argparse, datetime, collections, wave, re, hashlib
import platform, signal
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from concurrent.futures import ThreadPoolExecutor

# ── Encoding fix for WSL ──────────────────────────────────────
sys.stdout.reconfigure(encoding='utf-8', errors='replace') if hasattr(sys.stdout, 'reconfigure') else None

# ── Colors ────────────────────────────────────────────────────
R   = "\033[91m"   # Red
G   = "\033[92m"   # Green
Y   = "\033[93m"   # Yellow
C   = "\033[96m"   # Cyan
B   = "\033[94m"   # Blue
M   = "\033[95m"   # Magenta
W   = "\033[97m"   # White
BLD = "\033[1m"
RST = "\033[0m"

# ── Global State ──────────────────────────────────────────────
LOCK              = threading.Lock()
alerts            = []          # All alerts (IDS + threats)
traffic_log       = []          # Live packet log
scan_results      = []          # Port scan results
audio_log         = []          # Audio recordings
blocked_ips       = set()       # Auto-blocked IPs
whitelist_ips     = {"127.0.0.1", "::1"}  # Never alert on these

conn_tracker      = collections.defaultdict(list)   # IP -> [{port,time}]
ssh_fail_tracker  = collections.defaultdict(int)     # IP -> fail count
http_req_tracker  = collections.defaultdict(list)    # IP -> [timestamps]
dns_tracker       = collections.defaultdict(list)    # IP -> [domains]

ids_stats = {
    "packets_analyzed" : 0,
    "port_scans"       : 0,
    "brute_force"      : 0,
    "ddos_attempts"    : 0,
    "malware_signals"  : 0,
    "suspicious_dns"   : 0,
    "arp_spoof"        : 0,
    "total_alerts"     : 0,
}

# ================================================================
#  THREAT INTELLIGENCE — Known bad signatures
# ================================================================

# Known malware C2 / botnet ports
MALWARE_PORTS = {
    1337 : "Leet/Backdoor",
    4444 : "Metasploit default",
    5555 : "Android ADB / RAT",
    6666 : "IRC Botnet",
    6667 : "IRC Botnet",
    6668 : "IRC Botnet",
    6669 : "IRC Botnet",
    7777 : "Backdoor",
    8888 : "Common RAT port",
    9999 : "Common RAT port",
    31337: "Elite/Backdoor",
    12345: "NetBus RAT",
    27374: "SubSeven RAT",
    1080 : "SOCKS proxy abuse",
    4899 : "Radmin backdoor",
    65000: "Stacheldraht DDoS",
    65535: "RC1757 exploit",
}

# Suspicious process names (cross-platform)
SUSPICIOUS_PROCESSES = [
    "nmap","masscan","nikto","sqlmap","metasploit","msfconsole",
    "hydra","john","hashcat","aircrack","reaver","wifite",
    "ettercap","arpspoof","bettercap","responder",
    "mimikatz","lazagne","bloodhound",
    "nc","ncat","netcat",           # reverse shells
    "cryptominer","xmrig","minerd", # crypto miners
    "torify","torsocks",            # tor usage
]

# Suspicious DNS keywords (C2, malware, phishing patterns)
SUSPICIOUS_DNS_KEYWORDS = [
    "dyndns","no-ip","afraid.org","chickenkiller","viewdns",
    ".tk",".ml",".ga",".cf",".gq",   # free TLDs abused by malware
    "bit.ly","tinyurl","goo.gl",      # URL shorteners in DNS = suspicious
    "update-windows","microsoft-update","adobe-update",  # fake updates
    "paypa1","g00gle","faceb00k",      # phishing typosquats
]

# Payload signatures (hex patterns) — common exploit payloads
PAYLOAD_SIGNATURES = [
    (b"\x90\x90\x90\x90\x90\x90\x90\x90", "NOP Sled (shellcode)"),
    (b"/bin/sh",                            "Shell Execution"),
    (b"/etc/passwd",                        "Passwd File Access"),
    (b"cmd.exe",                            "Windows CMD Execution"),
    (b"powershell",                         "PowerShell Execution"),
    (b"SELECT * FROM",                      "SQL Injection attempt"),
    (b"UNION SELECT",                       "SQL Injection attempt"),
    (b"<script>",                           "XSS Attempt"),
    (b"../../../",                          "Path Traversal"),
    (b"eval(base64",                        "Obfuscated Code"),
    (b"wget http",                          "Remote Download"),
    (b"curl http",                          "Remote Download"),
]

# Known malware file hashes (MD5) — small sample for demo
MALWARE_HASHES = {
    "44d88612fea8a8f36de82e1278abb02f": "EICAR test virus",
    "69630e4574ec6798239b091cda43dca0": "EICAR test virus variant",
}

# Common services map
SERVICES = {
    21:"FTP", 22:"SSH", 23:"Telnet", 25:"SMTP", 53:"DNS",
    80:"HTTP", 110:"POP3", 143:"IMAP", 443:"HTTPS", 445:"SMB",
    3306:"MySQL", 3389:"RDP", 5432:"PostgreSQL", 6379:"Redis",
    8080:"HTTP-Alt", 8443:"HTTPS-Alt", 27017:"MongoDB", 1433:"MSSQL",
    11211:"Memcached", 9200:"Elasticsearch", 2375:"Docker API",
}

PROTO_MAP = {1:"ICMP", 6:"TCP", 17:"UDP", 2:"IGMP"}

# ================================================================
#  ALERT SYSTEM
# ================================================================

SEVERITY_COLOR = {
    "INFO"    : C,
    "LOW"     : G,
    "MEDIUM"  : Y,
    "HIGH"    : R,
    "CRITICAL": M,
}

def make_alert(alert_type, severity, src, detail, extra=None):
    """Create and store a standardized alert."""
    now = datetime.datetime.now()
    alert = {
        "id"      : len(alerts) + 1,
        "type"    : alert_type,
        "severity": severity,
        "src"     : src,
        "detail"  : detail,
        "time"    : now.strftime("%H:%M:%S"),
        "date"    : now.strftime("%Y-%m-%d"),
        "extra"   : extra or {},
    }
    with LOCK:
        # Deduplicate: same type+src within 10 seconds
        recent_dupe = any(
            a["type"] == alert_type and a["src"] == src and
            (now - datetime.datetime.strptime(
                a["date"]+" "+a["time"], "%Y-%m-%d %H:%M:%S")
            ).seconds < 10
            for a in alerts[-20:]
        )
        if not recent_dupe:
            alerts.append(alert)
            ids_stats["total_alerts"] += 1
            _print_alert(alert)
            _log_alert_to_file(alert)
    return alert

def _print_alert(alert):
    """Print colored alert to terminal."""
    sc = SEVERITY_COLOR.get(alert["severity"], R)
    border = "=" * 60
    print(f"\n{sc}{border}{RST}")
    print(f"{sc}  [ALERT #{alert['id']}] {alert['type']} — {alert['severity']}{RST}")
    print(f"{sc}  Time   : {alert['date']} {alert['time']}{RST}")
    print(f"{sc}  Source : {alert['src']}{RST}")
    print(f"{sc}  Detail : {alert['detail']}{RST}")
    if alert["extra"]:
        for k, v in alert["extra"].items():
            print(f"{sc}  {k:7}: {v}{RST}")
    print(f"{sc}{border}{RST}")

def _log_alert_to_file(alert):
    """Save alert to alerts.log file."""
    try:
        with open("netguard_alerts.log", "a", encoding="utf-8") as f:
            f.write(json.dumps(alert) + "\n")
    except:
        pass

def show_alert_summary():
    """Print full alert summary table."""
    print(f"\n{C}{'='*65}{RST}")
    print(f"{C}  NETGUARD PRO — ALERT SUMMARY{RST}")
    print(f"{C}{'='*65}{RST}")
    print(f"  Total Alerts      : {W}{ids_stats['total_alerts']}{RST}")
    print(f"  Packets Analyzed  : {W}{ids_stats['packets_analyzed']}{RST}")
    print(f"  Port Scans        : {R}{ids_stats['port_scans']}{RST}")
    print(f"  Brute Force       : {R}{ids_stats['brute_force']}{RST}")
    print(f"  DDoS Attempts     : {R}{ids_stats['ddos_attempts']}{RST}")
    print(f"  Malware Signals   : {M}{ids_stats['malware_signals']}{RST}")
    print(f"  Suspicious DNS    : {Y}{ids_stats['suspicious_dns']}{RST}")
    print(f"  Blocked IPs       : {R}{len(blocked_ips)}{RST}")
    print(f"{C}{'='*65}{RST}")

    if not alerts:
        print(f"\n  {G}No threats detected. System clean.{RST}\n")
        return

    sev_order = ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]
    for sev in sev_order:
        sev_alerts = [a for a in alerts if a["severity"] == sev]
        if not sev_alerts:
            continue
        sc = SEVERITY_COLOR[sev]
        print(f"\n  {sc}[{sev}] — {len(sev_alerts)} alert(s){RST}")
        print(f"  {'-'*60}")
        for a in sev_alerts[-10:]:
            print(f"  [{a['time']}] {sc}{a['type']:25}{RST}  {a['src']:18}  {a['detail'][:35]}")
    print()

# ================================================================
#  THREAT DETECTION ENGINE
# ================================================================

def analyze_packet_payload(payload_bytes, src_ip, dst_ip, dst_port):
    """Scan packet payload for known attack signatures."""
    if not payload_bytes or len(payload_bytes) < 4:
        return

    for sig_bytes, sig_name in PAYLOAD_SIGNATURES:
        if sig_bytes.lower() in payload_bytes.lower():
            ids_stats["malware_signals"] += 1
            make_alert(
                "PAYLOAD_SIGNATURE",
                "HIGH",
                src_ip,
                f"Detected: {sig_name}",
                {"Dst": f"{dst_ip}:{dst_port}", "Pattern": sig_name}
            )
            return  # one alert per packet is enough

def check_malware_port(src_ip, dst_ip, dst_port):
    """Check if connection is to a known malware port."""
    if dst_port in MALWARE_PORTS:
        ids_stats["malware_signals"] += 1
        make_alert(
            "MALWARE_PORT",
            "HIGH",
            src_ip,
            f"Port {dst_port} = {MALWARE_PORTS[dst_port]}",
            {"Dst": f"{dst_ip}:{dst_port}", "Signature": MALWARE_PORTS[dst_port]}
        )

def check_port_scan(src_ip, dst_port, timestamp):
    """Detect port scanning behavior."""
    if src_ip in whitelist_ips:
        return
    conn_tracker[src_ip].append({"port": dst_port, "time": timestamp})
    # Keep only last 10 seconds
    conn_tracker[src_ip] = [
        c for c in conn_tracker[src_ip] if timestamp - c["time"] < 10
    ]
    unique_ports = len(set(c["port"] for c in conn_tracker[src_ip]))

    if unique_ports >= 15:
        ids_stats["port_scans"] += 1
        make_alert(
            "PORT_SCAN_DETECTED",
            "HIGH",
            src_ip,
            f"{unique_ports} unique ports scanned in 10 seconds",
            {"Ports": unique_ports, "Action": "Monitor source"}
        )
    elif unique_ports >= 8:
        make_alert(
            "PORT_PROBE",
            "MEDIUM",
            src_ip,
            f"{unique_ports} port probes detected",
            {}
        )

def check_ddos(src_ip, timestamp):
    """Detect DDoS / flood patterns."""
    if src_ip in whitelist_ips:
        return
    http_req_tracker[src_ip].append(timestamp)
    http_req_tracker[src_ip] = [
        t for t in http_req_tracker[src_ip] if timestamp - t < 5
    ]
    count = len(http_req_tracker[src_ip])

    if count >= 100:
        ids_stats["ddos_attempts"] += 1
        make_alert(
            "DDOS_FLOOD",
            "CRITICAL",
            src_ip,
            f"{count} packets in 5 seconds — possible DDoS",
            {"Rate": f"{count}/5s", "Action": "Consider blocking"}
        )
    elif count >= 50:
        make_alert(
            "TRAFFIC_SPIKE",
            "HIGH",
            src_ip,
            f"{count} packets in 5 seconds",
            {"Rate": f"{count}/5s"}
        )

def check_ssh_brute(src_ip, dst_port, timestamp):
    """Detect SSH/RDP/FTP brute force."""
    brute_ports = {22:"SSH", 3389:"RDP", 21:"FTP", 23:"Telnet",
                   5900:"VNC", 1433:"MSSQL", 3306:"MySQL"}
    if dst_port not in brute_ports:
        return

    key = f"{src_ip}_{dst_port}"
    ssh_fail_tracker[key] += 1
    count = ssh_fail_tracker[key]

    if count == 5:
        ids_stats["brute_force"] += 1
        make_alert(
            "BRUTE_FORCE",
            "CRITICAL",
            src_ip,
            f"{brute_ports[dst_port]} brute force: {count}+ attempts on port {dst_port}",
            {"Service": brute_ports[dst_port], "Port": dst_port, "Attempts": count}
        )
    elif count == 20:
        make_alert(
            "BRUTE_FORCE_ONGOING",
            "CRITICAL",
            src_ip,
            f"{brute_ports[dst_port]} brute force continuing: {count} attempts",
            {"Service": brute_ports[dst_port], "Attempts": count}
        )

def check_dns_suspicious(src_ip, payload_bytes):
    """Detect suspicious DNS queries (C2, malware domains)."""
    try:
        text = payload_bytes.decode("utf-8", errors="ignore").lower()
        for kw in SUSPICIOUS_DNS_KEYWORDS:
            if kw in text:
                ids_stats["suspicious_dns"] += 1
                make_alert(
                    "SUSPICIOUS_DNS",
                    "MEDIUM",
                    src_ip,
                    f"DNS query contains suspicious keyword: {kw}",
                    {"Keyword": kw, "Hint": "Possible C2 or phishing domain"}
                )
                return
    except:
        pass

def check_icmp_flood(src_ip, timestamp):
    """Detect ICMP ping flood / smurf attack."""
    key = f"icmp_{src_ip}"
    http_req_tracker[key].append(timestamp)
    http_req_tracker[key] = [t for t in http_req_tracker[key] if timestamp - t < 3]
    if len(http_req_tracker[key]) >= 30:
        make_alert(
            "ICMP_FLOOD",
            "HIGH",
            src_ip,
            f"ICMP flood: {len(http_req_tracker[key])} pings in 3 seconds",
            {"Type": "Ping flood / Smurf attack"}
        )

def check_null_scan(src_ip, tcp_flags, dst_port):
    """Detect Null, FIN, XMAS scan (stealth scans)."""
    if tcp_flags == 0x00:
        make_alert(
            "NULL_SCAN",
            "HIGH",
            src_ip,
            f"TCP Null scan on port {dst_port} (stealth recon)",
            {"Port": dst_port, "Flags": "None"}
        )
    elif tcp_flags == 0x29:  # FIN+URG+PUSH = XMAS
        make_alert(
            "XMAS_SCAN",
            "HIGH",
            src_ip,
            f"TCP XMAS scan on port {dst_port}",
            {"Port": dst_port, "Flags": "FIN+URG+PSH"}
        )
    elif tcp_flags == 0x01:  # Only FIN
        make_alert(
            "FIN_SCAN",
            "MEDIUM",
            src_ip,
            f"TCP FIN scan on port {dst_port}",
            {"Port": dst_port}
        )

# ================================================================
#  PROCESS MONITOR — Detect suspicious local processes
# ================================================================

def check_suspicious_processes():
    """Scan running processes for known attack tools."""
    print(f"\n{C}[PROCESS SCAN]{RST} Checking running processes...\n")
    found = []
    try:
        result = subprocess.run(
            ["ps", "aux"], capture_output=True, text=True
        )
        lines = result.stdout.split("\n")
        for line in lines:
            lower = line.lower()
            for sus in SUSPICIOUS_PROCESSES:
                if sus in lower and sus not in ["nc"]:  # nc is too common
                    found.append({"process": sus, "line": line.strip()[:100]})
                    make_alert(
                        "SUSPICIOUS_PROCESS",
                        "HIGH",
                        "localhost",
                        f"Suspicious process detected: {sus}",
                        {"Process": sus, "Detail": line.strip()[:80]}
                    )
    except Exception as e:
        print(f"  {Y}[!] Process scan unavailable: {e}{RST}")
        return

    if found:
        print(f"  {R}[!] {len(found)} suspicious process(es) found:{RST}")
        for f in found:
            print(f"  {R}  -> {f['process']:20}{RST}  {f['line'][:80]}")
    else:
        print(f"  {G}[+] No suspicious processes found. System clean.{RST}")

# ================================================================
#  FILE HASH SCANNER — Check files against malware hashes
# ================================================================

def scan_file_hash(filepath):
    """Check a file's MD5 hash against known malware signatures."""
    print(f"\n{C}[FILE SCAN]{RST} Scanning: {filepath}")
    try:
        with open(filepath, "rb") as f:
            data = f.read()
        md5  = hashlib.md5(data).hexdigest()
        sha1 = hashlib.sha1(data).hexdigest()
        sha256 = hashlib.sha256(data).hexdigest()

        print(f"  MD5   : {md5}")
        print(f"  SHA1  : {sha1}")
        print(f"  SHA256: {sha256}")

        if md5 in MALWARE_HASHES:
            print(f"\n  {R}[!!!] MALWARE DETECTED: {MALWARE_HASHES[md5]}{RST}")
            make_alert(
                "MALWARE_DETECTED",
                "CRITICAL",
                "localhost",
                f"File matches malware signature: {MALWARE_HASHES[md5]}",
                {"File": filepath, "MD5": md5}
            )
        else:
            print(f"\n  {G}[+] No known malware signature matched.{RST}")
            print(f"  {Y}    Tip: Upload hash to VirusTotal for full scan:{RST}")
            print(f"       https://www.virustotal.com/gui/search/{sha256}")
    except FileNotFoundError:
        print(f"  {R}[!] File not found: {filepath}{RST}")
    except Exception as e:
        print(f"  {R}[!] Error: {e}{RST}")

# ================================================================
#  NETWORK CONNECTIONS MONITOR — /proc/net
# ================================================================

def check_open_connections():
    """Show all current open network connections with threat analysis."""
    print(f"\n{C}[CONNECTIONS]{RST} Active network connections:\n")
    print(f"  {'PROTO':6} {'LOCAL':25} {'REMOTE':25} {'STATUS':12} {'RISK'}")
    print(f"  {'-'*85}")
    try:
        result = subprocess.run(
            ["ss", "-tunp", "--no-header"],
            capture_output=True, text=True
        )
        lines = result.stdout.strip().split("\n")
        suspicious_conns = 0
        for line in lines:
            if not line.strip():
                continue
            parts = line.split()
            if len(parts) < 5:
                continue
            proto  = parts[0]
            local  = parts[4] if len(parts) > 4 else "?"
            remote = parts[5] if len(parts) > 5 else "?"
            state  = parts[1] if len(parts) > 1 else "?"

            # Extract remote port
            risk = G + "OK" + RST
            try:
                rport = int(remote.split(":")[-1])
                if rport in MALWARE_PORTS:
                    risk = R + "MALWARE PORT" + RST
                    suspicious_conns += 1
                    make_alert(
                        "SUSPICIOUS_CONNECTION",
                        "CRITICAL",
                        remote,
                        f"Active connection to malware port {rport} ({MALWARE_PORTS[rport]})",
                        {"Local": local, "Remote": remote}
                    )
                elif rport in (4444, 1337, 31337):
                    risk = R + "BACKDOOR?" + RST
                    suspicious_conns += 1
            except:
                pass

            print(f"  {proto:6} {local:25} {remote:25} {state:12} {risk}")

        if suspicious_conns == 0:
            print(f"\n  {G}[+] No suspicious connections found.{RST}")
        else:
            print(f"\n  {R}[!] {suspicious_conns} suspicious connection(s) detected!{RST}")
    except Exception as e:
        print(f"  {Y}[!] Could not list connections: {e}{RST}")

# ================================================================
#  BANNER
# ================================================================

def banner():
    art = f"""
{C}{BLD}
 _   _      _    ____                     _   ____
| \\ | | ___| |_ / ___|_   _  __ _ _ __ __| | |  _ \\ _ __ ___
|  \\| |/ _ \\ __| |  _| | | |/ _` | '__/ _` | | |_) | '__/ _ \\
| |\\  |  __/ |_| |_| | |_| | (_| | | | (_| | |  __/| | | (_) |
|_| \\_|\\___|\\__|\\____|\\__,_|\\__,_|_|  \\__,_| |_|   |_|  \\___/

             v2.0  --  Advanced Network Security Monitor
{RST}
{Y}  [!] LEGAL: Use ONLY on networks/devices YOU OWN or have permission.{RST}
{G}  [*] Kali Linux / WSL / Ubuntu Compatible | CLI + Web Dashboard{RST}
{C}  [*] Alert log saved to: netguard_alerts.log{RST}
"""
    print(art)

# ================================================================
#  BANNER / MENU
# ================================================================

def print_menu():
    print(f"""
{C}+--------------------------------------------------------------+
|                    NETGUARD PRO v2.0                         |
|         Advanced Network Security + Firewall System         |
+--------------------------------------------------------------+
|                                                              |
|  {G}[1]{C}  Port Scanner + Service Detection                       |
|  {G}[2]{C}  Live Traffic Monitor + Full IDS (needs sudo)          |
|  {G}[3]{C}  WiFi Network Analyzer                                 |
|  {G}[4]{C}  Audio Recorder + Analyzer     (your mic)              |
|  {G}[5]{C}  IDS / Alert Summary Report                            |
|  {G}[6]{C}  Web Dashboard                 (browser UI)            |
|  {G}[7]{C}  Dashboard + Traffic Monitor   (all-in-one)            |
|                                                              |
|  {Y}[8]{C}  Suspicious Process Scanner                           |
|  {Y}[9]{C}  File Hash / Malware Scanner                          |
|  {Y}[A]{C}  Active Connections + Threat Check                    |
|  {Y}[B]{C}  Block / Unblock an IP                                |
|  {Y}[C]{C}  View Alert Log File                                  |
|                                                              |
|  {M}[F]{C}  FIREWALL SYSTEM + Practice Simulator                 |
|                                                              |
|  {R}[0]{C}  Exit                                                 |
|                                                              |
+--------------------------------------------------------------+{RST}
""")


# ================================================================
#  1. PORT SCANNER
# ================================================================

def grab_banner_svc(host, port, timeout=2):
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect((host, port))
        s.send(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
        data = s.recv(256).decode(errors="ignore").strip()
        s.close()
        return data.split("\n")[0][:70] if data else ""
    except:
        return ""

def scan_single_port(host, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.8)
        r = s.connect_ex((host, port))
        s.close()
        return r == 0
    except:
        return False

def port_scanner(host, port_start=1, port_end=1024, threads=150):
    print(f"\n{C}[SCANNER]{RST} Scanning {BLD}{host}{RST} ports {port_start}-{port_end} ...")
    print(f"  {'PORT':7} {'SERVICE':15} {'RISK':10} {'BANNER'}")
    print(f"  {'-'*70}")

    open_ports = []
    lock = threading.Lock()

    def worker(port):
        if scan_single_port(host, port):
            svc   = SERVICES.get(port, "Unknown")
            bnr   = grab_banner_svc(host, port)
            risk  = "HIGH" if port in (23,445,3389,1433,27017,9200,2375) else \
                    "MED"  if port in (21,22,3306,6379,5432,11211) else "OK"
            rc    = R if risk=="HIGH" else Y if risk=="MED" else G
            with lock:
                open_ports.append({"port":port,"service":svc,"banner":bnr,"risk":risk})
                print(f"  {G}OPEN{RST}  {port:5}/tcp  {svc:15} {rc}{risk:6}{RST}  {bnr}")
                if risk == "HIGH":
                    make_alert(
                        "DANGEROUS_PORT_OPEN",
                        "HIGH",
                        host,
                        f"High-risk port {port} ({svc}) is OPEN",
                        {"Port": port, "Service": svc}
                    )

    with ThreadPoolExecutor(max_workers=threads) as ex:
        ex.map(worker, range(port_start, port_end + 1))

    open_ports.sort(key=lambda x: x["port"])
    print(f"\n  {G}[+] Scan complete: {len(open_ports)} open ports on {host}{RST}\n")

    with LOCK:
        scan_results.clear()
        scan_results.extend(open_ports)

    return open_ports

# ================================================================
#  2. TRAFFIC MONITOR + IDS ENGINE
# ================================================================

def parse_ip_header(data):
    try:
        iph  = struct.unpack("!BBHHHBBH4s4s", data[:20])
        ihl  = (iph[0] & 0xF) * 4
        return socket.inet_ntoa(iph[8]), socket.inet_ntoa(iph[9]), iph[6], ihl
    except:
        return None, None, 0, 20

def parse_tcp_header(data, ihl):
    try:
        tcp   = struct.unpack("!HHLLBBHHH", data[ihl:ihl+20])
        flags = tcp[5]
        return tcp[0], tcp[1], flags   # sport, dport, flags
    except:
        return 0, 0, 0

def parse_udp_header(data, ihl):
    try:
        udp = struct.unpack("!HHHH", data[ihl:ihl+8])
        return udp[0], udp[1]
    except:
        return 0, 0

def traffic_monitor(interface=None, verbose=False):
    print(f"\n{C}[MONITOR]{RST} Starting live traffic capture + IDS ...")
    print(f"{Y}  All threats will generate alerts automatically.{RST}")
    print(f"{Y}  Press Ctrl+C to stop.{RST}\n")
    print(f"  {'TIME':8} {'PROTO':6} {'SRC':20} {'DST':20} {'PORTS':12} {'SIZE':6} {'FLAG'}")
    print(f"  {'-'*80}")

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        if interface:
            sock.bind((interface, 0))
    except PermissionError:
        print(f"{R}[!] Root required: sudo python3 netguard_pro.py{RST}")
        return
    except OSError:
        print(f"{Y}[!] Raw socket unavailable, switching to connection monitor...{RST}")
        _fallback_monitor(verbose)
        return

    try:
        while True:
            raw, _ = sock.recvfrom(65535)
            ts     = time.time()
            src_ip, dst_ip, proto, ihl = parse_ip_header(raw)
            if not src_ip:
                continue

            proto_name = PROTO_MAP.get(proto, f"P{proto}")
            sp = dp = flags = 0
            payload = b""

            if proto == 6:   # TCP
                sp, dp, flags = parse_tcp_header(raw, ihl)
                payload = raw[ihl+20:]
                check_null_scan(src_ip, flags, dp)
                check_ssh_brute(src_ip, dp, ts)
                check_malware_port(src_ip, dst_ip, dp)
                analyze_packet_payload(payload, src_ip, dst_ip, dp)
            elif proto == 17:  # UDP
                sp, dp = parse_udp_header(raw, ihl)
                payload = raw[ihl+8:]
                if dp == 53:  # DNS
                    check_dns_suspicious(src_ip, payload)
            elif proto == 1:   # ICMP
                check_icmp_flood(src_ip, ts)

            check_port_scan(src_ip, dp, ts)
            check_ddos(src_ip, ts)

            size = len(raw)
            t    = datetime.datetime.now().strftime("%H:%M:%S")
            pstr = f"{sp}->{dp}" if sp else "---"
            col  = G if proto==6 else C if proto==17 else Y
            flag = R+"!!"+RST if dp in MALWARE_PORTS else ""

            if verbose or dp in (80,443,22,53,21,3306,3389) or flag:
                print(f"  {t} {col}{proto_name:6}{RST} {src_ip:20} {dst_ip:20} {pstr:12} {size:5}B {flag}")

            with LOCK:
                traffic_log.append({
                    "time":t,"proto":proto_name,"src":src_ip,"dst":dst_ip,
                    "src_port":sp,"dst_port":dp,"size":size,"flags":flags
                })
                if len(traffic_log) > 1000:
                    traffic_log.pop(0)
                ids_stats["packets_analyzed"] += 1

    except KeyboardInterrupt:
        print(f"\n{Y}[*] Monitor stopped.{RST}")
        show_alert_summary()
    finally:
        try: sock.close()
        except: pass

def _fallback_monitor(verbose=False):
    """WSL/container fallback using ss command."""
    print(f"{C}[FALLBACK]{RST} Using connection-based monitor (WSL mode)...\n")
    seen = set()
    try:
        while True:
            try:
                r = subprocess.run(["ss","-tunp","--no-header"],
                                   capture_output=True, text=True)
                t = datetime.datetime.now().strftime("%H:%M:%S")
                for line in r.stdout.strip().split("\n"):
                    parts = line.split()
                    if len(parts) < 6: continue
                    key = f"{parts[4]}-{parts[5]}"
                    if key not in seen:
                        seen.add(key)
                        proto = parts[0]
                        local = parts[4]
                        peer  = parts[5]
                        # Check remote port
                        try:
                            rport = int(peer.split(":")[-1])
                            flag  = ""
                            if rport in MALWARE_PORTS:
                                flag = f" {R}[MALWARE PORT: {MALWARE_PORTS[rport]}]{RST}"
                                make_alert(
                                    "SUSPICIOUS_CONNECTION","CRITICAL",peer,
                                    f"Connection to malware port {rport}",
                                    {"Service":MALWARE_PORTS[rport]}
                                )
                        except: flag = ""
                        print(f"  {t} {G}{proto:5}{RST} {local:28} -> {peer}{flag}")
                        with LOCK:
                            traffic_log.append({
                                "time":t,"proto":proto,"src":local,"dst":peer,
                                "src_port":0,"dst_port":0,"size":0,"flags":0
                            })
            except: pass
            time.sleep(2)
    except KeyboardInterrupt:
        print(f"\n{Y}[*] Monitor stopped.{RST}")
        show_alert_summary()

# ================================================================
#  3. WIFI ANALYZER
# ================================================================

def wifi_analyzer():
    print(f"\n{C}[WIFI]{RST} Scanning nearby networks...\n")
    try:
        r = subprocess.run(
            ["nmcli","-f","SSID,BSSID,CHAN,SIGNAL,SECURITY","dev","wifi","list"],
            capture_output=True, text=True, timeout=10
        )
        if r.returncode == 0:
            lines = r.stdout.strip().split("\n")
            print(f"  {BLD}{lines[0]}{RST}")
            print(f"  {'-'*70}")
            for line in lines[1:]:
                if not line.strip(): continue
                parts = line.split()
                sig   = 0
                for p in parts:
                    if p.isdigit(): sig = int(p); break
                col = G if sig>70 else Y if sig>40 else R
                sec = "OPEN" if "WPA" not in line else ""
                flag = f" {R}[OPEN NETWORK]{RST}" if "open" in line.lower() else ""
                print(f"  {col}{line}{RST}{flag}")
                if sec: make_alert("OPEN_WIFI","LOW",line.split()[0],"Open WiFi network detected",{})
            return
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # Fallback iwlist
    try:
        result = subprocess.run(["iwconfig"], capture_output=True, text=True)
        iface  = None
        for line in result.stdout.split("\n"):
            if "IEEE 802.11" in line or "ESSID" in line:
                iface = line.split()[0]; break
        if iface:
            r = subprocess.run(["iwlist",iface,"scan"],
                                capture_output=True,text=True,timeout=15)
            networks,cur = [],{}
            for line in r.stdout.split("\n"):
                line = line.strip()
                if "Cell" in line:
                    if cur: networks.append(cur)
                    cur = {"mac": line.split("Address:")[-1].strip()}
                elif "ESSID:"     in line: cur["ssid"]    = line.split('"')[1] if '"' in line else "Hidden"
                elif "Channel:"   in line: cur["channel"] = line.split(":")[-1].strip()
                elif "Signal level=" in line: cur["signal"] = line.split("Signal level=")[-1].split()[0]
                elif "Encryption key:" in line: cur["enc"] = line.split(":")[-1].strip()
            if cur: networks.append(cur)
            print(f"\n  {'SSID':30} {'MAC':20} {'CH':4} {'SIGNAL':8} {'ENC'}")
            print(f"  {'-'*70}")
            for n in networks:
                col = G if n.get("enc")=="on" else R
                print(f"  {col}{n.get('ssid','?'):30} {n.get('mac','?'):20} {n.get('channel','?'):4} {n.get('signal','?'):8} {n.get('enc','?')}{RST}")
        else:
            print(f"  {Y}[!] No wireless interface found.{RST}")
    except Exception as e:
        print(f"  {R}[!] WiFi scan error: {e}{RST}")
        print(f"  {Y}    Try: sudo python3 netguard_pro.py then option 3{RST}")

# ================================================================
#  4. AUDIO RECORDER
# ================================================================

def audio_recorder(duration=10, output_file=None):
    print(f"\n{C}[AUDIO]{RST} Recording YOUR microphone for {duration}s...")
    print(f"{Y}  [!] Captures ONLY your own device mic.{RST}\n")

    if not output_file:
        output_file = f"rec_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.wav"

    recorded = False
    for cmd in [
        ["arecord","-d",str(duration),"-f","cd","-t","wav",output_file],
        ["ffmpeg","-f","alsa","-i","default","-t",str(duration),output_file,"-y"],
    ]:
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=duration+5)
            if r.returncode == 0:
                recorded = True
                break
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue

    if not recorded:
        print(f"{R}[!] No recorder found. Install: sudo apt install alsa-utils{RST}")
        return None

    print(f"  {G}[+] Saved: {output_file}{RST}")

    # Analyze WAV
    try:
        import array, math
        with wave.open(output_file,"r") as wf:
            frames  = wf.getnframes()
            rate    = wf.getframerate()
            ch      = wf.getnchannels()
            sw      = wf.getsampwidth()
            dur     = frames / float(rate)
            raw     = wf.readframes(frames)

        if sw == 2:
            samples = array.array("h", raw)
            rms     = (sum(s*s for s in samples) / len(samples)) ** 0.5
        else:
            rms = 0
        db  = 20 * math.log10(rms + 1)
        lvl = "Silent" if rms<100 else "Low" if rms<500 else "Normal Speech" if rms<2000 else "Loud"

        print(f"\n  {C}--- Audio Analysis ---{RST}")
        print(f"  Duration   : {dur:.1f}s")
        print(f"  Sample Rate: {rate} Hz")
        print(f"  Channels   : {ch} ({'Stereo' if ch==2 else 'Mono'})")
        print(f"  Bit Depth  : {sw*8} bit")
        print(f"  RMS Level  : {rms:.0f} ({db:.1f} dB)")
        print(f"  Audio Level: {lvl}")

        with LOCK:
            audio_log.append({
                "file":output_file,"duration":dur,"rate":rate,
                "rms":rms,"db":db,"level":lvl,
                "time":datetime.datetime.now().strftime("%H:%M:%S")
            })
    except Exception as e:
        print(f"  {Y}[!] Analysis error: {e}{RST}")

    return output_file

# ================================================================
#  IP BLOCK / UNBLOCK (using iptables)
# ================================================================

def block_ip(ip):
    print(f"\n{C}[BLOCK]{RST} Attempting to block IP: {ip}")
    try:
        ipaddress_obj = __import__("ipaddress").ip_address(ip)
    except:
        print(f"  {R}[!] Invalid IP address.{RST}")
        return

    try:
        r = subprocess.run(
            ["iptables","-I","INPUT","-s",ip,"-j","DROP"],
            capture_output=True, text=True
        )
        if r.returncode == 0:
            blocked_ips.add(ip)
            print(f"  {G}[+] Blocked: {ip}{RST}")
            make_alert("IP_BLOCKED","INFO","localhost",f"Manually blocked IP: {ip}",{})
        else:
            print(f"  {R}[!] Failed (need sudo): {r.stderr.strip()}{RST}")
    except FileNotFoundError:
        print(f"  {R}[!] iptables not found. Try: sudo apt install iptables{RST}")

def unblock_ip(ip):
    print(f"\n{C}[UNBLOCK]{RST} Removing block for: {ip}")
    try:
        r = subprocess.run(
            ["iptables","-D","INPUT","-s",ip,"-j","DROP"],
            capture_output=True, text=True
        )
        if r.returncode == 0:
            blocked_ips.discard(ip)
            print(f"  {G}[+] Unblocked: {ip}{RST}")
        else:
            print(f"  {Y}[!] IP was not blocked or iptables error.{RST}")
    except FileNotFoundError:
        print(f"  {R}[!] iptables not found.{RST}")

# ================================================================
#  VIEW ALERT LOG
# ================================================================

def view_alert_log():
    log_file = "netguard_alerts.log"
    print(f"\n{C}[LOG]{RST} Reading: {log_file}\n")
    if not os.path.exists(log_file):
        print(f"  {Y}[!] No log file yet. Run monitor first.{RST}")
        return
    try:
        with open(log_file,"r",encoding="utf-8") as f:
            lines = f.readlines()
        if not lines:
            print(f"  {G}No alerts logged.{RST}")
            return
        print(f"  Total logged alerts: {len(lines)}\n")
        print(f"  {'#':4} {'TIME':8} {'SEVERITY':10} {'TYPE':25} {'SRC':18} {'DETAIL'}")
        print(f"  {'-'*85}")
        for i, line in enumerate(lines[-30:], 1):
            try:
                a  = json.loads(line)
                sc = SEVERITY_COLOR.get(a["severity"], W)
                print(f"  {i:4} {a['time']:8} {sc}{a['severity']:10}{RST} {a['type']:25} {a['src']:18} {a['detail'][:35]}")
            except:
                pass
        if len(lines) > 30:
            print(f"\n  {Y}(showing last 30 of {len(lines)} total){RST}")
    except Exception as e:
        print(f"  {R}[!] Error reading log: {e}{RST}")

# ================================================================
#  WEB DASHBOARD
# ================================================================

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetGuard Pro v2 Dashboard</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Orbitron:wght@400;700;900&display=swap');
:root{--bg:#030810;--panel:#060f1e;--border:#0a3060;--accent:#00d4ff;
--g:#00ff88;--y:#ffaa00;--r:#ff3355;--t:#8bbcdd;--w:#cce8ff;}
*{margin:0;padding:0;box-sizing:border-box}
body{background:var(--bg);color:var(--t);font-family:'Share Tech Mono',monospace;min-height:100vh}
body::before{content:'';position:fixed;top:0;left:0;width:100%;height:100%;
background-image:linear-gradient(rgba(0,212,255,.03) 1px,transparent 1px),
linear-gradient(90deg,rgba(0,212,255,.03) 1px,transparent 1px);
background-size:40px 40px;pointer-events:none;z-index:0;animation:gs 20s linear infinite}
@keyframes gs{0%{transform:translateY(0)}100%{transform:translateY(40px)}}
header{position:relative;z-index:10;padding:16px 28px;border-bottom:1px solid var(--border);
background:linear-gradient(180deg,rgba(0,212,255,.08),transparent);
display:flex;align-items:center;justify-content:space-between}
.logo{font-family:'Orbitron',monospace;font-size:1.4rem;font-weight:900;color:var(--accent);
text-shadow:0 0 30px var(--accent);letter-spacing:4px}
.logo span{color:var(--g)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--g);
box-shadow:0 0 10px var(--g);animation:p 2s infinite;display:inline-block;margin-right:6px}
@keyframes p{0%,100%{opacity:1}50%{opacity:.3}}
.container{position:relative;z-index:10;max-width:1400px;margin:0 auto;padding:20px}
.stats{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:20px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:4px;
padding:16px;position:relative;overflow:hidden}
.card::before{content:'';position:absolute;top:0;left:0;width:3px;height:100%;background:var(--accent)}
.card.r::before{background:var(--r)}.card.y::before{background:var(--y)}.card.g::before{background:var(--g)}.card.m::before{background:#cc44ff}
.lbl{font-size:.6rem;text-transform:uppercase;letter-spacing:2px;color:var(--t);margin-bottom:6px}
.val{font-family:'Orbitron',monospace;font-size:1.6rem;font-weight:700;color:var(--w)}
.card.r .val{color:var(--r)}.card.y .val{color:var(--y)}.card.g .val{color:var(--g)}.card.m .val{color:#cc44ff}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:14px}
.panel{background:var(--panel);border:1px solid var(--border);border-radius:4px;overflow:hidden}
.ph{padding:10px 16px;border-bottom:1px solid var(--border);display:flex;align-items:center;
justify-content:space-between;background:rgba(0,212,255,.04)}
.pt{font-family:'Orbitron',monospace;font-size:.65rem;letter-spacing:3px;color:var(--accent);text-transform:uppercase}
.pb{padding:14px;max-height:260px;overflow-y:auto}
table{width:100%;border-collapse:collapse;font-size:.7rem}
th{text-align:left;padding:5px 7px;color:var(--accent);border-bottom:1px solid var(--border);
font-size:.58rem;letter-spacing:2px;text-transform:uppercase}
td{padding:4px 7px;border-bottom:1px solid rgba(10,48,96,.4)}
tr:hover td{background:rgba(0,212,255,.04)}
.ai{padding:8px 10px;border-left:3px solid var(--y);margin-bottom:7px;
background:rgba(255,170,0,.04);border-radius:2px;font-size:.7rem}
.ai.cr{border-color:var(--r);background:rgba(255,51,85,.06)}
.ai.hi{border-color:var(--r);background:rgba(255,80,0,.05)}
.ai.me{border-color:var(--y)}.ai.lo{border-color:var(--g);background:rgba(0,255,136,.03)}
.at{font-family:'Orbitron',monospace;font-size:.6rem;letter-spacing:2px}
.cr .at{color:var(--r)}.hi .at{color:#ff7700}.me .at{color:var(--y)}.lo .at{color:var(--g)}
.ctrl{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:18px}
.cg{display:flex;align-items:center;gap:8px;background:var(--panel);
border:1px solid var(--border);padding:9px 12px;border-radius:4px}
.cl{font-size:.6rem;letter-spacing:2px;color:var(--t);text-transform:uppercase}
input{background:rgba(0,212,255,.06);border:1px solid var(--border);color:var(--w);
padding:5px 9px;font-family:'Share Tech Mono',monospace;font-size:.78rem;
border-radius:3px;outline:none;width:130px}
input:focus{border-color:var(--accent)}
button{background:transparent;border:1px solid var(--accent);color:var(--accent);
padding:6px 14px;font-family:'Orbitron',monospace;font-size:.6rem;letter-spacing:2px;
cursor:pointer;text-transform:uppercase;border-radius:3px;transition:all .2s}
button:hover{background:var(--accent);color:var(--bg);box-shadow:0 0 15px rgba(0,212,255,.4)}
button.rd{border-color:var(--r);color:var(--r)}
button.rd:hover{background:var(--r);color:#fff}
button.gn{border-color:var(--g);color:var(--g)}
button.gn:hover{background:var(--g);color:#000}
.badge{display:inline-block;padding:2px 7px;border-radius:2px;font-size:.58rem;letter-spacing:1px;text-transform:uppercase}
.bg{background:rgba(0,255,136,.15);color:var(--g)}
.by{background:rgba(255,170,0,.15);color:var(--y)}
.br{background:rgba(255,51,85,.15);color:var(--r)}
.fw{grid-column:1/-1}
.nd{color:rgba(139,188,221,.3);font-size:.72rem;text-align:center;padding:28px}
::-webkit-scrollbar{width:4px}
::-webkit-scrollbar-track{background:var(--bg)}
::-webkit-scrollbar-thumb{background:var(--border);border-radius:2px}
.sk{animation:bk 1s infinite;color:var(--y)}
@keyframes bk{0%,100%{opacity:1}50%{opacity:.3}}
.pt-ok{color:var(--g)}.pt-hi{color:var(--r)}.pt-me{color:var(--y)}
</style>
</head>
<body>
<header>
  <div class="logo">NET<span>GUARD</span> <span style="font-size:.9rem">PRO v2</span></div>
  <div style="display:flex;gap:18px;align-items:center;font-size:.72rem">
    <span><span class="dot"></span>LIVE</span>
    <span id="clk">--:--:--</span>
    <span style="font-size:.6rem;color:rgba(139,188,221,.4)">AUTO-REFRESH 3s</span>
  </div>
</header>

<div class="container">
  <div class="stats">
    <div class="card"><div class="lbl">Packets</div><div class="val" id="s1">0</div></div>
    <div class="card g"><div class="lbl">Open Ports</div><div class="val" id="s2">0</div></div>
    <div class="card y"><div class="lbl">Alerts</div><div class="val" id="s3">0</div></div>
    <div class="card r"><div class="lbl">Critical</div><div class="val" id="s4">0</div></div>
    <div class="card m"><div class="lbl">Malware Signals</div><div class="val" id="s5">0</div></div>
  </div>

  <div class="ctrl">
    <div class="cg">
      <span class="cl">Target IP</span>
      <input id="sh" value="127.0.0.1" placeholder="192.168.1.1">
      <input id="sp" value="1" style="width:55px">
      <input id="ep" value="1024" style="width:65px">
      <button onclick="doScan()">SCAN</button>
    </div>
    <div class="cg">
      <span class="cl">WiFi</span>
      <button class="gn" onclick="doWifi()">SCAN WIFI</button>
    </div>
    <div class="cg">
      <span class="cl">Mic</span>
      <input id="ad" value="5" style="width:45px"> <span style="font-size:.7rem">s</span>
      <button class="gn" onclick="doAudio()">RECORD</button>
    </div>
    <div class="cg">
      <span class="cl">Block IP</span>
      <input id="bi" placeholder="192.168.1.x" style="width:120px">
      <button class="rd" onclick="doBlock()">BLOCK</button>
    </div>
    <div class="cg">
      <button class="rd" onclick="doClear()">CLEAR ALERTS</button>
    </div>
  </div>

  <div class="grid">
    <div class="panel">
      <div class="ph"><span class="pt">Live Traffic</span><span class="badge bg" id="tb">MONITORING</span></div>
      <div class="pb">
        <table><thead><tr><th>Time</th><th>Proto</th><th>Source</th><th>Dest</th><th>Size</th><th>!</th></tr></thead>
        <tbody id="tt"><tr><td colspan="6" class="nd">Waiting... run monitor in CLI</td></tr></tbody></table>
      </div>
    </div>

    <div class="panel">
      <div class="ph"><span class="pt">Threat Alerts</span><span class="badge br" id="ac">0</span></div>
      <div class="pb" id="ap"><div class="nd">No threats detected</div></div>
    </div>

    <div class="panel">
      <div class="ph"><span class="pt">Port Scan</span><span class="badge bg" id="ss">READY</span></div>
      <div class="pb" id="pp"><div class="nd">Enter IP and click SCAN</div></div>
    </div>

    <div class="panel">
      <div class="ph"><span class="pt">WiFi Networks</span><span class="badge bg">NEARBY</span></div>
      <div class="pb" id="wp"><div class="nd">Click SCAN WIFI</div></div>
    </div>

    <div class="panel fw">
      <div class="ph"><span class="pt">Audio Analyzer — Your Mic Only</span><span class="badge bg">OWN DEVICE</span></div>
      <div class="pb" id="auP"><div class="nd">Click RECORD to use your microphone</div></div>
    </div>
  </div>
</div>

<script>
setInterval(()=>document.getElementById('clk').textContent=new Date().toLocaleTimeString('en-GB'),1000);

async function fetchState(){
  try{
    const d=await(await fetch('/api/state')).json();
    document.getElementById('s1').textContent=d.ids_stats.packets_analyzed;
    document.getElementById('s2').textContent=d.scan_results.length;
    document.getElementById('s3').textContent=d.ids_stats.total_alerts;
    document.getElementById('s4').textContent=d.alerts.filter(a=>a.severity==='CRITICAL').length;
    document.getElementById('s5').textContent=d.ids_stats.malware_signals;
    document.getElementById('ac').textContent=d.alerts.length+' ALERTS';

    // Traffic
    const tb=document.getElementById('tt');
    if(d.traffic_log.length===0){
      tb.innerHTML='<tr><td colspan="6" class="nd">No traffic. Run: sudo python3 netguard_pro.py then option 2</td></tr>';
    }else{
      tb.innerHTML=d.traffic_log.slice(-20).reverse().map(t=>{
        const pc=t.proto==='TCP'?'style="color:#00ff88"':t.proto==='UDP'?'style="color:#00d4ff"':'style="color:#ffaa00"';
        const flag=t.is_malware?'<span style="color:#ff3355">!!</span>':'';
        return `<tr><td>${t.time}</td><td ${pc}>${t.proto}</td><td>${t.src}${t.src_port?':'+t.src_port:''}</td><td>${t.dst}${t.dst_port?':'+t.dst_port:''}</td><td>${t.size}B</td><td>${flag}</td></tr>`;
      }).join('');
    }

    // Alerts
    const ap=document.getElementById('ap');
    if(d.alerts.length===0){
      ap.innerHTML='<div class="nd">No threats detected. System clean.</div>';
    }else{
      const sevClass={'CRITICAL':'cr','HIGH':'hi','MEDIUM':'me','LOW':'lo','INFO':'lo'};
      ap.innerHTML=d.alerts.slice(-15).reverse().map(a=>`
        <div class="ai ${sevClass[a.severity]||'me'}">
          <div class="at">[${a.time}] ${a.type} — ${a.severity}</div>
          <div style="margin-top:3px;font-size:.68rem">SRC: ${a.src} &nbsp; ${a.detail}</div>
          ${a.extra&&Object.keys(a.extra).length?'<div style="font-size:.63rem;color:#8bbcdd;margin-top:2px">'+Object.entries(a.extra).map(([k,v])=>`${k}:${v}`).join(' | ')+'</div>':''}
        </div>`).join('');
    }

    // Ports
    const pp=document.getElementById('pp');
    if(d.scan_results.length>0){
      pp.innerHTML=`<table><thead><tr><th>Port</th><th>Service</th><th>Risk</th><th>Banner</th></tr></thead><tbody>`+
        d.scan_results.map(p=>{
          const rc=p.risk==='HIGH'?'pt-hi':p.risk==='MED'?'pt-me':'pt-ok';
          return `<tr><td class="pt-ok">${p.port}/tcp</td><td style="color:#00ff88">${p.service}</td><td class="${rc}">${p.risk}</td><td style="font-size:.62rem;color:#8bbcdd">${p.banner||''}</td></tr>`;
        }).join('')+'</tbody></table>';
    }

    // Audio
    const auP=document.getElementById('auP');
    if(d.audio_log.length>0){
      auP.innerHTML=d.audio_log.slice(-3).reverse().map(a=>{
        const pct=Math.min(100,(a.rms/3000)*100);
        return `<div style="margin-bottom:12px;padding-bottom:12px;border-bottom:1px solid var(--border)">
          <div style="display:flex;justify-content:space-between;margin-bottom:5px">
            <span style="color:var(--w);font-size:.78rem">${a.file}</span>
            <span style="font-size:.68rem">${a.time}</span>
          </div>
          <div style="display:flex;gap:16px;font-size:.7rem;margin-bottom:7px">
            <span>Duration:<span style="color:var(--accent)"> ${a.duration.toFixed(1)}s</span></span>
            <span>Rate:<span style="color:var(--accent)"> ${a.rate}Hz</span></span>
            <span>Level:<span style="color:var(--g)"> ${a.level}</span></span>
            <span>dB:<span style="color:var(--accent)"> ${a.db.toFixed(1)}</span></span>
          </div>
          <div style="height:5px;background:var(--border);border-radius:3px">
            <div style="height:100%;width:${pct}%;background:linear-gradient(90deg,var(--g),var(--accent));border-radius:3px"></div>
          </div></div>`;
      }).join('');
    }
  }catch(e){}
}

async function doScan(){
  const h=document.getElementById('sh').value||'127.0.0.1';
  const s=document.getElementById('sp').value||1;
  const e=document.getElementById('ep').value||1024;
  document.getElementById('ss').textContent='SCANNING...';
  document.getElementById('ss').className='badge by';
  document.getElementById('pp').innerHTML='<div class="nd sk">Scanning '+h+' ports '+s+'-'+e+'...</div>';
  try{
    const d=await(await fetch(`/api/scan?host=${h}&start=${s}&end=${e}`)).json();
    document.getElementById('ss').textContent=d.count+' OPEN';
    document.getElementById('ss').className='badge bg';
  }catch(e){document.getElementById('ss').textContent='ERROR';document.getElementById('ss').className='badge br';}
}

async function doWifi(){
  document.getElementById('wp').innerHTML='<div class="nd sk">Scanning WiFi networks...</div>';
  try{
    const d=await(await fetch('/api/wifi')).json();
    if(d.networks&&d.networks.length>0){
      document.getElementById('wp').innerHTML=`<table><thead><tr><th>SSID</th><th>MAC</th><th>Ch</th><th>Signal</th><th>Security</th></tr></thead><tbody>`+
        d.networks.map(n=>`<tr><td style="color:var(--w)">${n.ssid||'?'}</td><td style="font-size:.62rem">${n.mac||'?'}</td><td>${n.channel||'?'}</td><td style="color:${parseInt(n.signal)>70?'var(--g)':parseInt(n.signal)>40?'var(--y)':'var(--r)'}">${n.signal||'?'}</td><td>${n.enc||'?'}</td></tr>`).join('')+
        '</tbody></table>';
    }else{
      document.getElementById('wp').innerHTML='<div class="nd">'+(d.message||'No networks found')+'</div>';
    }
  }catch(e){document.getElementById('wp').innerHTML='<div class="nd">Scan failed</div>';}
}

async function doAudio(){
  const dur=document.getElementById('ad').value||5;
  document.getElementById('auP').innerHTML='<div class="nd sk">Recording for '+dur+'s from your microphone...</div>';
  try{
    const d=await(await fetch(`/api/audio?duration=${dur}`)).json();
    document.getElementById('auP').innerHTML=d.success
      ?'<div class="nd" style="color:var(--g)">Recorded: '+d.file+' — refreshing...</div>'
      :'<div class="nd" style="color:var(--r)">'+(d.error||'Failed')+'</div>';
    setTimeout(fetchState,1500);
  }catch(e){}
}

async function doBlock(){
  const ip=document.getElementById('bi').value.trim();
  if(!ip){alert('Enter IP to block');return;}
  const d=await(await fetch(`/api/block?ip=${ip}`)).json();
  alert(d.message);
}

async function doClear(){
  await fetch('/api/clear_alerts');
  fetchState();
}

fetchState();
setInterval(fetchState,3000);
</script>
</body>
</html>"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def do_GET(self):
        p  = urlparse(self.path)
        qs = parse_qs(p.query)

        if p.path in ("/", "/dashboard"):
            self._html(DASHBOARD_HTML)

        elif p.path == "/api/state":
            self._json({
                "ids_stats"   : ids_stats,
                "alerts"      : alerts[-60:],
                "traffic_log" : traffic_log[-60:],
                "scan_results": scan_results,
                "audio_log"   : audio_log,
                "blocked_ips" : list(blocked_ips),
            })

        elif p.path == "/api/scan":
            host  = qs.get("host",["127.0.0.1"])[0]
            start = int(qs.get("start",[1])[0])
            end   = int(qs.get("end",[1024])[0])
            t = threading.Thread(target=port_scanner,args=(host,start,end),daemon=True)
            t.start(); t.join()
            self._json({"count":len(scan_results),"host":host})

        elif p.path == "/api/wifi":
            nets = self._wifi_json()
            self._json({"networks":nets})

        elif p.path == "/api/audio":
            dur = int(qs.get("duration",[5])[0])
            def _rec():
                audio_recorder(dur)
            t = threading.Thread(target=_rec, daemon=True)
            t.start(); t.join()
            if audio_log:
                self._json({"success":True,"file":audio_log[-1]["file"]})
            else:
                self._json({"success":False,"error":"Install alsa-utils: sudo apt install alsa-utils"})

        elif p.path == "/api/block":
            ip = qs.get("ip",[""])[0]
            if ip:
                block_ip(ip)
                self._json({"message":f"Block command sent for {ip} (needs sudo for iptables)"})
            else:
                self._json({"message":"No IP provided"})

        elif p.path == "/api/clear_alerts":
            alerts.clear()
            ids_stats["total_alerts"] = 0
            self._json({"ok":True})
        else:
            self.send_response(404); self.end_headers()

    def _html(self, content):
        b = content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type","text/html")
        self.send_header("Content-Length",str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _json(self, data):
        b = json.dumps(data, default=str).encode()
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _wifi_json(self):
        networks = []
        try:
            r = subprocess.run(
                ["nmcli","-t","-f","SSID,BSSID,CHAN,SIGNAL,SECURITY","dev","wifi","list"],
                capture_output=True,text=True,timeout=10
            )
            if r.returncode == 0:
                for line in r.stdout.strip().split("\n"):
                    parts = line.split(":")
                    if len(parts) >= 4:
                        networks.append({
                            "ssid":parts[0] or "Hidden",
                            "mac":":".join(parts[1:7]) if len(parts)>5 else parts[1] if len(parts)>1 else "?",
                            "channel":parts[-3] if len(parts)>=3 else "?",
                            "signal":parts[-2] if len(parts)>=2 else "?",
                            "enc":parts[-1] if parts else "?"
                        })
        except: pass
        return networks

def start_dashboard(port=8080):
    server = HTTPServer(("0.0.0.0", port), Handler)
    print(f"\n{G}[DASHBOARD]{RST} Running at:")
    print(f"  {C}http://localhost:{port}{RST}")
    print(f"  {C}http://127.0.0.1:{port}{RST}")
    print(f"  {Y}Ctrl+C to stop{RST}\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print(f"\n{Y}[*] Dashboard stopped.{RST}")

# ================================================================
#  INTERACTIVE MENU
# ================================================================

def menu_scan():
    print(f"\n{C}--- PORT SCANNER ---{RST}")
    host  = input(f"  Target IP   [{G}127.0.0.1{RST}]: ").strip() or "127.0.0.1"
    start = input(f"  Start Port  [{G}1{RST}]: ").strip()
    end   = input(f"  End Port    [{G}1024{RST}]: ").strip()
    port_scanner(host,
                 int(start) if start.isdigit() else 1,
                 int(end)   if end.isdigit()   else 1024)

def menu_monitor():
    print(f"\n{C}--- TRAFFIC MONITOR + IDS ---{RST}")
    iface   = input(f"  Interface   [{G}auto{RST}]: ").strip() or None
    verbose = input(f"  Verbose?    [{G}n{RST}] (y/n): ").strip().lower() == "y"
    traffic_monitor(iface, verbose)

def menu_audio():
    print(f"\n{C}--- AUDIO RECORDER ---{RST}")
    dur = input(f"  Duration    [{G}10{RST}] seconds: ").strip()
    out = input(f"  Output file [{G}auto{RST}]: ").strip() or None
    audio_recorder(int(dur) if dur.isdigit() else 10, out)

def menu_dashboard():
    print(f"\n{C}--- WEB DASHBOARD ---{RST}")
    port = input(f"  Port [{G}8080{RST}]: ").strip()
    start_dashboard(int(port) if port.isdigit() else 8080)

def menu_dashboard_full():
    print(f"\n{C}--- DASHBOARD + MONITOR ---{RST}")
    iface = input(f"  Interface [{G}auto{RST}]: ").strip() or None
    port  = input(f"  Port      [{G}8080{RST}]: ").strip()
    port  = int(port) if port.isdigit() else 8080
    print(f"\n{Y}[*] Starting traffic monitor in background...{RST}")
    threading.Thread(target=traffic_monitor, args=(iface,False), daemon=True).start()
    time.sleep(1)
    start_dashboard(port)

def menu_block():
    print(f"\n{C}--- IP BLOCK / UNBLOCK ---{RST}")
    if blocked_ips:
        print(f"  Currently blocked: {R}{', '.join(blocked_ips)}{RST}")
    choice = input(f"  (B)lock or (U)nblock? [{G}B{RST}]: ").strip().upper() or "B"
    ip = input(f"  IP address: ").strip()
    if ip:
        if choice == "U":
            unblock_ip(ip)
        else:
            block_ip(ip)

def menu_file_scan():
    print(f"\n{C}--- FILE HASH SCANNER ---{RST}")
    path = input(f"  File path: ").strip()
    if path:
        scan_file_hash(path)

# ================================================================
#  FIREWALL SYSTEM — Real + Simulator
# ================================================================

# Firewall rule structure:
# {"id": int, "action": "ALLOW|DENY|LOG", "direction": "IN|OUT|BOTH",
#  "proto": "TCP|UDP|ICMP|ANY", "src": "ip/cidr or ANY",
#  "dst": "ip/cidr or ANY", "port": int or "ANY", "desc": str, "hits": int}

firewall_rules = []
fw_rule_counter = [1]
fw_log = []
fw_active = False
fw_simulator_mode = False

# Default hardened ruleset
DEFAULT_RULES = [
    {"action":"DENY",  "direction":"IN",  "proto":"TCP", "src":"ANY","dst":"ANY","port":23,    "desc":"Block Telnet (unencrypted)"},
    {"action":"DENY",  "direction":"IN",  "proto":"TCP", "src":"ANY","dst":"ANY","port":1337,  "desc":"Block Metasploit/Backdoor"},
    {"action":"DENY",  "direction":"IN",  "proto":"TCP", "src":"ANY","dst":"ANY","port":4444,  "desc":"Block Metasploit default"},
    {"action":"DENY",  "direction":"IN",  "proto":"TCP", "src":"ANY","dst":"ANY","port":31337, "desc":"Block Elite backdoor"},
    {"action":"DENY",  "direction":"IN",  "proto":"TCP", "src":"ANY","dst":"ANY","port":6667,  "desc":"Block IRC Botnet"},
    {"action":"DENY",  "direction":"IN",  "proto":"ANY", "src":"ANY","dst":"ANY","port":135,   "desc":"Block RPC (MS exploit target)"},
    {"action":"DENY",  "direction":"IN",  "proto":"TCP", "src":"ANY","dst":"ANY","port":445,   "desc":"Block SMB (EternalBlue)"},
    {"action":"LOG",   "direction":"IN",  "proto":"TCP", "src":"ANY","dst":"ANY","port":22,    "desc":"Log all SSH attempts"},
    {"action":"LOG",   "direction":"IN",  "proto":"TCP", "src":"ANY","dst":"ANY","port":3389,  "desc":"Log RDP attempts"},
    {"action":"ALLOW", "direction":"OUT", "proto":"TCP", "src":"ANY","dst":"ANY","port":80,    "desc":"Allow HTTP out"},
    {"action":"ALLOW", "direction":"OUT", "proto":"TCP", "src":"ANY","dst":"ANY","port":443,   "desc":"Allow HTTPS out"},
    {"action":"ALLOW", "direction":"OUT", "proto":"UDP", "src":"ANY","dst":"ANY","port":53,    "desc":"Allow DNS out"},
    {"action":"DENY",  "direction":"IN",  "proto":"ANY", "src":"ANY","dst":"ANY","port":"ANY", "desc":"Default DENY all inbound"},
]

def fw_init_defaults():
    """Load default hardened rules."""
    firewall_rules.clear()
    for r in DEFAULT_RULES:
        fw_add_rule(
            r["action"], r["direction"], r["proto"],
            r["src"], r["dst"], r["port"], r["desc"], silent=True
        )
    print(f"\n  {G}[+] {len(firewall_rules)} default hardened rules loaded.{RST}")

def fw_add_rule(action, direction, proto, src, dst, port, desc="", silent=False):
    """Add a firewall rule."""
    rule = {
        "id"       : fw_rule_counter[0],
        "action"   : action.upper(),
        "direction": direction.upper(),
        "proto"    : proto.upper(),
        "src"      : src,
        "dst"      : dst,
        "port"     : port,
        "desc"     : desc,
        "hits"     : 0,
        "created"  : datetime.datetime.now().strftime("%H:%M:%S"),
    }
    firewall_rules.append(rule)
    fw_rule_counter[0] += 1
    if not silent:
        print(f"  {G}[+] Rule #{rule['id']} added: {action} {direction} {proto} port {port}{RST}")
    return rule

def fw_delete_rule(rule_id):
    """Delete a rule by ID."""
    for i, r in enumerate(firewall_rules):
        if r["id"] == rule_id:
            firewall_rules.pop(i)
            print(f"  {G}[+] Rule #{rule_id} deleted.{RST}")
            return
    print(f"  {R}[!] Rule #{rule_id} not found.{RST}")

def fw_match_packet(src_ip, dst_ip, proto_name, port, direction):
    """Match packet against rules. Returns (action, rule) or ('ALLOW', None)."""
    for rule in firewall_rules:
        # Direction check
        if rule["direction"] not in ("ANY", direction, "BOTH"):
            continue
        # Protocol check
        if rule["proto"] not in ("ANY", proto_name.upper()):
            continue
        # Port check
        if rule["port"] != "ANY" and str(rule["port"]) != str(port):
            continue
        # Source IP check
        if rule["src"] != "ANY":
            try:
                net = __import__("ipaddress").ip_network(rule["src"], strict=False)
                if __import__("ipaddress").ip_address(src_ip) not in net:
                    continue
            except:
                if rule["src"] != src_ip:
                    continue
        # Match found
        rule["hits"] += 1
        return rule["action"], rule
    return "ALLOW", None   # default allow if no rule matches

def fw_process_packet(src_ip, dst_ip, proto_name, port, direction="IN", payload=None):
    """Process a packet through the firewall. Returns True if allowed."""
    action, rule = fw_match_packet(src_ip, dst_ip, proto_name, port, direction)
    t   = datetime.datetime.now().strftime("%H:%M:%S")
    log = {
        "time"   : t,
        "action" : action,
        "src"    : src_ip,
        "dst"    : dst_ip,
        "proto"  : proto_name,
        "port"   : port,
        "dir"    : direction,
        "rule_id": rule["id"] if rule else "default",
    }
    fw_log.append(log)
    if len(fw_log) > 500:
        fw_log.pop(0)

    if action == "DENY":
        make_alert(
            "FIREWALL_BLOCK", "MEDIUM", src_ip,
            f"Blocked {proto_name} {direction} port {port}",
            {"Rule": rule["id"] if rule else "default", "Desc": rule["desc"] if rule else ""}
        )
        return False
    elif action == "LOG":
        make_alert(
            "FIREWALL_LOG", "LOW", src_ip,
            f"Logged {proto_name} {direction} port {port}",
            {"Rule": rule["id"] if rule else "default"}
        )
    return True

def fw_show_rules():
    """Display all firewall rules in a table."""
    print(f"\n{C}+-------+--------+-------+--------+------------------+------------------+--------+------+--------------------------------------+{RST}")
    print(f"{C}| {'ID':5} | {'ACT':6} | {'DIR':5} | {'PROTO':6} | {'SRC':16} | {'DST':16} | {'PORT':6} | {'HITS':4} | {'DESCRIPTION'}{RST}")
    print(f"{C}+-------+--------+-------+--------+------------------+------------------+--------+------+--------------------------------------+{RST}")
    for r in firewall_rules:
        ac = r["action"]
        color = G if ac=="ALLOW" else R if ac=="DENY" else Y
        print(f"  {r['id']:5} {color}{ac:8}{RST} {r['direction']:7} {r['proto']:8} {str(r['src']):18} {str(r['dst']):18} {str(r['port']):8} {r['hits']:4}  {r['desc'][:38]}")
    print(f"\n  Total rules: {len(firewall_rules)}")

def fw_show_log():
    """Display firewall packet log."""
    print(f"\n{C}--- FIREWALL LOG (last 30) ---{RST}")
    print(f"  {'TIME':8} {'ACTION':7} {'DIR':4} {'PROTO':6} {'SRC':20} {'PORT':6}")
    print(f"  {'-'*60}")
    for entry in fw_log[-30:]:
        color = R if entry["action"]=="DENY" else Y if entry["action"]=="LOG" else G
        print(f"  {entry['time']} {color}{entry['action']:7}{RST} {entry['dir']:4} {entry['proto']:6} {entry['src']:20} {entry['port']}")

def fw_apply_iptables():
    """Apply current rules to real Linux iptables (needs sudo)."""
    print(f"\n{C}[FIREWALL]{RST} Applying rules to iptables...\n")
    errors = 0
    # Flush existing rules
    subprocess.run(["iptables","-F"], capture_output=True)
    subprocess.run(["iptables","-X"], capture_output=True)
    # Set default policies
    subprocess.run(["iptables","-P","INPUT","DROP"], capture_output=True)
    subprocess.run(["iptables","-P","FORWARD","DROP"], capture_output=True)
    subprocess.run(["iptables","-P","OUTPUT","ACCEPT"], capture_output=True)
    # Allow loopback
    subprocess.run(["iptables","-A","INPUT","-i","lo","-j","ACCEPT"], capture_output=True)
    # Allow established connections
    subprocess.run(["iptables","-A","INPUT","-m","state","--state","ESTABLISHED,RELATED","-j","ACCEPT"], capture_output=True)

    for rule in firewall_rules:
        if rule["action"] == "ALLOW" and rule["port"] != "ANY":
            chain = "INPUT" if rule["direction"] in ("IN","BOTH") else "OUTPUT"
            proto = rule["proto"].lower() if rule["proto"] != "ANY" else "tcp"
            cmd   = ["iptables","-A",chain,"-p",proto,"--dport",str(rule["port"]),"-j","ACCEPT"]
            r     = subprocess.run(cmd, capture_output=True)
            color = G if r.returncode==0 else R
            status = "OK" if r.returncode==0 else "FAIL"
            print(f"  {color}[{status}]{RST} ALLOW {proto.upper()} port {rule['port']}")
            if r.returncode != 0: errors += 1

        elif rule["action"] == "DENY" and rule["port"] != "ANY":
            chain = "INPUT" if rule["direction"] in ("IN","BOTH") else "OUTPUT"
            proto = rule["proto"].lower() if rule["proto"] != "ANY" else "tcp"
            cmd   = ["iptables","-A",chain,"-p",proto,"--dport",str(rule["port"]),"-j","DROP"]
            r     = subprocess.run(cmd, capture_output=True)
            color = G if r.returncode==0 else R
            status = "OK" if r.returncode==0 else "FAIL"
            print(f"  {color}[{status}]{RST} DENY  {proto.upper()} port {rule['port']}")
            if r.returncode != 0: errors += 1

    if errors == 0:
        print(f"\n  {G}[+] All rules applied to iptables successfully!{RST}")
    else:
        print(f"\n  {Y}[!] {errors} rule(s) failed. Make sure you run with sudo.{RST}")

def fw_save_rules(filename="netguard_fw_rules.json"):
    """Save rules to JSON file."""
    try:
        with open(filename, "w") as f:
            json.dump(firewall_rules, f, indent=2)
        print(f"  {G}[+] Rules saved to {filename}{RST}")
    except Exception as e:
        print(f"  {R}[!] Save failed: {e}{RST}")

def fw_load_rules(filename="netguard_fw_rules.json"):
    """Load rules from JSON file."""
    try:
        with open(filename) as f:
            rules = json.load(f)
        firewall_rules.clear()
        firewall_rules.extend(rules)
        print(f"  {G}[+] {len(rules)} rules loaded from {filename}{RST}")
    except FileNotFoundError:
        print(f"  {Y}[!] No saved rules file found: {filename}{RST}")
    except Exception as e:
        print(f"  {R}[!] Load failed: {e}{RST}")

# ================================================================
#  FIREWALL PRACTICE SIMULATOR
# ================================================================

SIMULATOR_SCENARIOS = [
    {
        "name"   : "Port Scan Attack",
        "desc"   : "Attacker scanning your open ports",
        "packets": [
            {"src":"10.0.0.5","dst":"192.168.1.1","proto":"TCP","port":22,"dir":"IN"},
            {"src":"10.0.0.5","dst":"192.168.1.1","proto":"TCP","port":80,"dir":"IN"},
            {"src":"10.0.0.5","dst":"192.168.1.1","proto":"TCP","port":4444,"dir":"IN"},
            {"src":"10.0.0.5","dst":"192.168.1.1","proto":"TCP","port":1337,"dir":"IN"},
            {"src":"10.0.0.5","dst":"192.168.1.1","proto":"TCP","port":443,"dir":"IN"},
        ],
        "lesson": "Port scans probe for open services. Block unknown ports, log SSH/RDP."
    },
    {
        "name"   : "DDoS Simulation",
        "desc"   : "Flood of packets from multiple IPs",
        "packets": [
            {"src":f"192.168.5.{i}","dst":"192.168.1.1","proto":"UDP","port":80,"dir":"IN"}
            for i in range(1, 21)
        ],
        "lesson": "DDoS floods exhaust resources. Rate-limiting and geo-blocking help."
    },
    {
        "name"   : "Malware C2 Beacon",
        "desc"   : "Infected machine calling home to C2 server",
        "packets": [
            {"src":"192.168.1.50","dst":"185.220.101.5","proto":"TCP","port":6667,"dir":"OUT"},
            {"src":"192.168.1.50","dst":"185.220.101.5","proto":"TCP","port":4444,"dir":"OUT"},
            {"src":"192.168.1.50","dst":"8.8.8.8","proto":"UDP","port":53,"dir":"OUT"},
        ],
        "lesson": "Malware beacons on IRC/bot ports. Block outbound to known C2 ports."
    },
    {
        "name"   : "Brute Force SSH",
        "desc"   : "Attacker hammering SSH with passwords",
        "packets": [
            {"src":"203.0.113.42","dst":"192.168.1.1","proto":"TCP","port":22,"dir":"IN"}
            for _ in range(10)
        ],
        "lesson": "Brute force = repeated auth attempts. Rate-limit SSH, use key-based auth."
    },
    {
        "name"   : "SMB EternalBlue",
        "desc"   : "WannaCry-style SMB exploit attempt",
        "packets": [
            {"src":"172.16.0.99","dst":"192.168.1.1","proto":"TCP","port":445,"dir":"IN"},
            {"src":"172.16.0.99","dst":"192.168.1.1","proto":"TCP","port":135,"dir":"IN"},
        ],
        "lesson": "Block port 445/135 completely. SMB should never be exposed externally."
    },
    {
        "name"   : "Mixed Normal + Attack Traffic",
        "desc"   : "Real-world mix — identify the threats",
        "packets": [
            {"src":"8.8.8.8",     "dst":"192.168.1.1","proto":"UDP","port":53, "dir":"IN"},
            {"src":"1.1.1.1",     "dst":"192.168.1.1","proto":"TCP","port":443,"dir":"IN"},
            {"src":"10.10.10.9",  "dst":"192.168.1.1","proto":"TCP","port":4444,"dir":"IN"},
            {"src":"192.168.1.50","dst":"192.168.1.1","proto":"TCP","port":22, "dir":"IN"},
            {"src":"45.33.32.156","dst":"192.168.1.1","proto":"TCP","port":31337,"dir":"IN"},
            {"src":"192.168.1.1", "dst":"8.8.8.8",   "proto":"UDP","port":53, "dir":"OUT"},
        ],
        "lesson": "Not all traffic is bad. Learn to distinguish legitimate vs malicious."
    },
]

def fw_simulator():
    """Interactive firewall practice simulator."""
    print(f"""
{C}+============================================================+
|           FIREWALL PRACTICE SIMULATOR                      |
|     Learn how firewalls work with real scenarios           |
+============================================================+{RST}

  This simulator lets you:
  {G}1.{RST} See attack packets hit your firewall rules
  {G}2.{RST} Learn what each attack looks like
  {G}3.{RST} Practice writing your own rules
  {G}4.{RST} Understand ALLOW vs DENY vs LOG
""")

    if not firewall_rules:
        print(f"  {Y}[!] No rules loaded. Loading defaults first...{RST}")
        fw_init_defaults()

    while True:
        print(f"\n{C}--- SIMULATOR MENU ---{RST}")
        print(f"  {G}[1]{RST}  Run scenario (choose from list)")
        print(f"  {G}[2]{RST}  Test custom packet against rules")
        print(f"  {G}[3]{RST}  View current firewall rules")
        print(f"  {G}[4]{RST}  Add a custom rule (practice)")
        print(f"  {G}[5]{RST}  Delete a rule")
        print(f"  {G}[6]{RST}  Reset to default rules")
        print(f"  {G}[7]{RST}  View firewall log")
        print(f"  {G}[0]{RST}  Back to main menu")

        ch = input(f"\n  Choice: ").strip()

        if ch == "1":
            # Show scenarios
            print(f"\n{C}--- ATTACK SCENARIOS ---{RST}")
            for i, s in enumerate(SIMULATOR_SCENARIOS, 1):
                print(f"  [{i}] {s['name']:30}  {Y}{s['desc']}{RST}")
            sel = input(f"\n  Select scenario [1-{len(SIMULATOR_SCENARIOS)}]: ").strip()
            try:
                scenario = SIMULATOR_SCENARIOS[int(sel)-1]
                _run_scenario(scenario)
            except (IndexError, ValueError):
                print(f"  {R}Invalid selection.{RST}")

        elif ch == "2":
            print(f"\n{C}--- TEST CUSTOM PACKET ---{RST}")
            src   = input(f"  Source IP      : ").strip() or "10.0.0.5"
            dst   = input(f"  Dest IP        : ").strip() or "192.168.1.1"
            proto = input(f"  Protocol (TCP/UDP/ICMP): ").strip().upper() or "TCP"
            port  = input(f"  Port           : ").strip() or "80"
            direc = input(f"  Direction (IN/OUT): ").strip().upper() or "IN"
            _test_packet(src, dst, proto, port, direc)

        elif ch == "3":
            fw_show_rules()

        elif ch == "4":
            print(f"\n{C}--- ADD RULE ---{RST}")
            print(f"  Action    : ALLOW / DENY / LOG")
            print(f"  Direction : IN / OUT / BOTH")
            print(f"  Proto     : TCP / UDP / ICMP / ANY")
            print(f"  Port      : number or ANY")
            act  = input(f"  Action    : ").strip().upper() or "DENY"
            dirn = input(f"  Direction : ").strip().upper() or "IN"
            prot = input(f"  Protocol  : ").strip().upper() or "TCP"
            src  = input(f"  Source IP [ANY]: ").strip() or "ANY"
            dst  = input(f"  Dest IP   [ANY]: ").strip() or "ANY"
            port = input(f"  Port [ANY]: ").strip() or "ANY"
            desc = input(f"  Description: ").strip()
            fw_add_rule(act, dirn, prot, src, dst, port, desc)

        elif ch == "5":
            fw_show_rules()
            rid = input(f"\n  Rule ID to delete: ").strip()
            if rid.isdigit():
                fw_delete_rule(int(rid))

        elif ch == "6":
            fw_init_defaults()

        elif ch == "7":
            fw_show_log()

        elif ch == "0":
            break

def _run_scenario(scenario):
    """Run a firewall training scenario."""
    print(f"\n{C}+-- SCENARIO: {scenario['name']} --+{RST}")
    print(f"  {Y}{scenario['desc']}{RST}\n")
    print(f"  Processing {len(scenario['packets'])} packets through your firewall...\n")
    print(f"  {'TIME':8} {'ACTION':8} {'SRC':18} {'DST':18} {'PROTO':6} {'PORT':6} {'RULE'}")
    print(f"  {'-'*80}")

    allowed = denied = logged = 0
    for pkt in scenario["packets"]:
        action, rule = fw_match_packet(
            pkt["src"], pkt["dst"],
            pkt["proto"], pkt["port"], pkt["dir"]
        )
        t = datetime.datetime.now().strftime("%H:%M:%S")
        color  = G if action=="ALLOW" else R if action=="DENY" else Y
        rdesc  = rule["desc"][:25] if rule else "default-allow"
        rid    = f"#{rule['id']}" if rule else "#-"
        if rule: rule["hits"] += 1

        print(f"  {t} {color}{action:8}{RST} {pkt['src']:18} {pkt['dst']:18} {pkt['proto']:6} {str(pkt['port']):6} {rid} {rdesc}")
        if action == "ALLOW": allowed += 1
        elif action == "DENY": denied += 1
        elif action == "LOG":  logged += 1; allowed += 1

        time.sleep(0.15)  # dramatic effect

    print(f"\n  {'-'*50}")
    print(f"  Results: {G}ALLOWED: {allowed}{RST}  {R}DENIED: {denied}{RST}  {Y}LOGGED: {logged}{RST}")
    print(f"\n  {C}LESSON:{RST} {scenario['lesson']}\n")

def _test_packet(src, dst, proto, port, direction):
    """Test a single custom packet."""
    print(f"\n  Testing packet: {src} -> {dst} {proto} port {port} ({direction})")
    action, rule = fw_match_packet(src, dst, proto, port, direction)
    color = G if action=="ALLOW" else R if action=="DENY" else Y
    print(f"\n  Result: {color}{BLD}{action}{RST}")
    if rule:
        print(f"  Matched Rule #{rule['id']}: {rule['desc']}")
        print(f"  Rule: {rule['action']} {rule['direction']} {rule['proto']} port {rule['port']}")
    else:
        print(f"  No specific rule matched -> default ALLOW")

# Firewall menu
def menu_firewall():
    print(f"""
{C}+============================================================+
|              NETGUARD FIREWALL SYSTEM                      |
+============================================================+{RST}

  {G}[1]{RST}  Show Firewall Rules
  {G}[2]{RST}  Add Rule
  {G}[3]{RST}  Delete Rule
  {G}[4]{RST}  Load Default Hardened Rules
  {G}[5]{RST}  Apply Rules to iptables     (real system - sudo)
  {G}[6]{RST}  Save Rules to File
  {G}[7]{RST}  Load Rules from File
  {G}[8]{RST}  View Firewall Log
  {G}[9]{RST}  Block/Unblock IP
  {Y}[S]{RST}  Practice Simulator          (training mode)
  {R}[0]{RST}  Back
""")
    if not firewall_rules:
        print(f"  {Y}[!] No rules. Loading defaults...{RST}")
        fw_init_defaults()

    while True:
        ch = input(f"  {BLD}Firewall Menu [{C}0-9/S{RST}]{BLD}:{RST} ").strip().upper()

        if   ch == "1": fw_show_rules()
        elif ch == "2":
            print(f"\n{C}--- ADD RULE ---{RST}")
            act  = input("  Action (ALLOW/DENY/LOG): ").strip().upper() or "DENY"
            dirn = input("  Direction (IN/OUT/BOTH) : ").strip().upper() or "IN"
            prot = input("  Protocol (TCP/UDP/ANY)  : ").strip().upper() or "TCP"
            src  = input("  Source IP [ANY]         : ").strip() or "ANY"
            dst  = input("  Dest   IP [ANY]         : ").strip() or "ANY"
            port = input("  Port [ANY]              : ").strip() or "ANY"
            desc = input("  Description             : ").strip()
            fw_add_rule(act, dirn, prot, src, dst, port, desc)
        elif ch == "3":
            fw_show_rules()
            rid = input("  Rule ID to delete: ").strip()
            if rid.isdigit(): fw_delete_rule(int(rid))
        elif ch == "4": fw_init_defaults()
        elif ch == "5": fw_apply_iptables()
        elif ch == "6": fw_save_rules()
        elif ch == "7": fw_load_rules()
        elif ch == "8": fw_show_log()
        elif ch == "9": menu_block()
        elif ch == "S": fw_simulator()
        elif ch == "0": break
        else: print(f"  {R}Invalid.{RST}")

def interactive_menu():
    while True:
        print_menu()
        choice = input(f"  {BLD}Select [0-9/A-F]: ").strip().upper()

        if   choice == "1": menu_scan()
        elif choice == "2": menu_monitor()
        elif choice == "3": wifi_analyzer()
        elif choice == "4": menu_audio()
        elif choice == "5": show_alert_summary()
        elif choice == "6": menu_dashboard()
        elif choice == "7": menu_dashboard_full()
        elif choice == "8": check_suspicious_processes()
        elif choice == "9": menu_file_scan()
        elif choice == "A": check_open_connections()
        elif choice == "B": menu_block()
        elif choice == "C": view_alert_log()
        elif choice == "F": menu_firewall()
        elif choice == "0":
            print(f"\n{G}[*] NetGuard Pro — Stay safe!{RST}\n")
            sys.exit(0)
        else:
            print(f"  {R}[!] Invalid option.{RST}")
            continue

        if choice not in ("2","6","7","F"):
            input(f"\n  {Y}Press Enter to return to menu...{RST}")

# ================================================================
#  MAIN
# ================================================================

def main():
    banner()

    if len(sys.argv) > 1:
        parser = argparse.ArgumentParser(description="NetGuard Pro v2.0")
        sub    = parser.add_subparsers(dest="cmd")

        s = sub.add_parser("scan");    s.add_argument("host",nargs="?",default="127.0.0.1"); s.add_argument("start",nargs="?",type=int,default=1); s.add_argument("end",nargs="?",type=int,default=1024)
        m = sub.add_parser("monitor"); m.add_argument("-i","--interface",default=None);       m.add_argument("-v","--verbose",action="store_true")
        sub.add_parser("wifi")
        a = sub.add_parser("audio");   a.add_argument("-d","--duration",type=int,default=10); a.add_argument("-o","--output",default=None)
        sub.add_parser("ids")
        sub.add_parser("processes")
        sub.add_parser("connections")
        sub.add_parser("firewall")
        f = sub.add_parser("filescan"); f.add_argument("path")
        d = sub.add_parser("dashboard"); d.add_argument("-p","--port",type=int,default=8080); d.add_argument("--with-monitor",action="store_true")

        args = parser.parse_args()

        if   args.cmd == "scan"       : port_scanner(args.host, args.start, args.end)
        elif args.cmd == "monitor"    : traffic_monitor(args.interface, args.verbose)
        elif args.cmd == "wifi"       : wifi_analyzer()
        elif args.cmd == "audio"      : audio_recorder(args.duration, args.output)
        elif args.cmd == "ids"        : show_alert_summary()
        elif args.cmd == "processes"  : check_suspicious_processes()
        elif args.cmd == "connections": check_open_connections()
        elif args.cmd == "firewall"    : menu_firewall()
        elif args.cmd == "filescan"   : scan_file_hash(args.path)
        elif args.cmd == "dashboard"  :
            if args.with_monitor:
                threading.Thread(target=traffic_monitor, daemon=True).start()
            start_dashboard(args.port)
        else: parser.print_help()
        return

    interactive_menu()

if __name__ == "__main__":
    main()
