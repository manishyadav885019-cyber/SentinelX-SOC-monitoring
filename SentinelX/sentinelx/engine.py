import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from .rules import RULES, IOCS

# Supports common Linux auth.log / sshd-style lines and a simple generic format.
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
FAIL_RE = re.compile(r"failed password|authentication failure|login failed", re.I)
SUCCESS_RE = re.compile(r"accepted password|accepted publickey|login successful", re.I)
SUDO_RE = re.compile(r"\bsudo\b.*COMMAND=", re.I)
PORT_RE = re.compile(r"(?:dpt=|dst_port=)(\d{1,5})", re.I)
USER_RE = re.compile(r"(?:for|user[=: ]+)(?:invalid user )?([A-Za-z0-9_.-]+)", re.I)

def valid_ip(ip):
    try:
        parts = [int(x) for x in ip.split(".")]
        return len(parts) == 4 and all(0 <= p <= 255 for p in parts)
    except (ValueError, AttributeError):
        return False

def parse_line(line, source):
    ips = [ip for ip in IP_RE.findall(line) if valid_ip(ip)]
    ip = ips[-1] if ips else "unknown"
    user_match = USER_RE.search(line)
    port_match = PORT_RE.search(line)
    return {
        "raw": line.strip(), "src_ip": ip,
        "username": user_match.group(1) if user_match else "unknown",
        "port": int(port_match.group(1)) if port_match else None,
        "failed": bool(FAIL_RE.search(line)),
        "success": bool(SUCCESS_RE.search(line)),
        "sudo": bool(SUDO_RE.search(line)),
        "source": source
    }

def make_alert(rule_id, title, severity, description, ip, mitre_id, evidence):
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "severity": severity, "rule_id": rule_id, "title": title,
        "src_ip": ip, "description": description,
        "mitre_id": mitre_id, "evidence": evidence[:5]
    }

def analyze_text(text, source="uploaded.log"):
    events = [parse_line(line, source) for line in text.splitlines() if line.strip()]
    by_ip = defaultdict(list)
    for event in events:
        if event["src_ip"] != "unknown":
            by_ip[event["src_ip"]].append(event)

    alerts = []
    for ip, rows in by_ip.items():
        failures = [r for r in rows if r["failed"]]
        successes = [r for r in rows if r["success"]]
        usernames = {r["username"] for r in failures if r["username"] != "unknown"}
        ports = {r["port"] for r in rows if r["port"] is not None}

        if len(failures) >= RULES["brute_force"]["threshold"]:
            alerts.append(make_alert("SX-001", "Possible SSH brute-force activity", "HIGH",
                f"{len(failures)} authentication failures observed from {ip}. Validate against baseline and firewall telemetry.",
                ip, "T1110.001", [r["raw"] for r in failures]))
        if len(usernames) >= RULES["password_spray"]["unique_users"]:
            alerts.append(make_alert("SX-002", "Possible password spraying", "HIGH",
                f"Failures involved {len(usernames)} distinct usernames from {ip}.",
                ip, "T1110.003", [r["raw"] for r in failures]))
        if failures and successes:
            alerts.append(make_alert("SX-003", "Successful login after authentication failures", "MEDIUM",
                f"Both failed and successful authentication events appear for {ip}; confirm account and session legitimacy.",
                ip, "T1078", [r["raw"] for r in (failures + successes)]))
        if len(ports) >= RULES["port_scan"]["unique_ports"]:
            alerts.append(make_alert("SX-004", "Possible port scanning", "MEDIUM",
                f"{len(ports)} distinct destination ports observed from {ip}.",
                ip, "T1046", [r["raw"] for r in rows if r["port"] is not None]))
        if any(r["sudo"] for r in rows):
            sudo_rows = [r for r in rows if r["sudo"]]
            alerts.append(make_alert("SX-005", "Privileged command execution observed", "LOW",
                f"Found {len(sudo_rows)} sudo command event(s). Review user, command, and change ticket.",
                ip, "T1548.003", [r["raw"] for r in sudo_rows]))

        if ip in IOCS:
            alerts.append(make_alert("SX-006", "Source IP matched local IOC list", "CRITICAL",
                f"{ip} exactly matched a locally configured indicator. Verify indicator freshness and context.",
                ip, "TA0001", [r["raw"] for r in rows]))

    return alerts

def analyze_file(path):
    p = Path(path)
    return analyze_text(p.read_text(encoding="utf-8", errors="replace"), source=p.name)
