"""
Windows endpoint monitoring agent.
Run this on YOUR Windows computer. It sends security events to your deployed dashboard.
"""
import os, time, json, socket, platform, subprocess, urllib.request, urllib.error
from datetime import datetime, timezone
import psutil

SERVER_URL = os.environ.get("THREAT_SERVER_URL", "").rstrip("/")
AGENT_TOKEN = os.environ.get("AGENT_TOKEN", "")
INTERVAL = int(os.environ.get("POLL_SECONDS", "10"))
HOST = socket.gethostname()
previous_connections = set()
failed_login_seen = set()

def send_events(events):
    if not SERVER_URL or not AGENT_TOKEN:
        print("Set THREAT_SERVER_URL and AGENT_TOKEN before starting the agent.")
        return
    data = json.dumps({"events": events}).encode("utf-8")
    req = urllib.request.Request(
        SERVER_URL + "/api/events", data=data,
        headers={"Content-Type": "application/json", "X-Agent-Token": AGENT_TOKEN},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            print("Uploaded", len(events), "event(s); server status:", response.status)
    except Exception as exc:
        print("Upload failed:", exc)

def collect_connections():
    global previous_connections
    events = []
    current = set()
    try:
        for conn in psutil.net_connections(kind="inet"):
            if not conn.raddr:
                continue
            remote_ip = conn.raddr.ip
            remote_port = conn.raddr.port
            key = (remote_ip, remote_port, conn.status)
            current.add(key)
            if key not in previous_connections:
                events.append({
                    "event_type": "network_connection",
                    "severity": "info",
                    "source": HOST,
                    "message": f"New network connection to {remote_ip}:{remote_port}",
                    "details": {"remote_ip": remote_ip, "remote_port": remote_port,
                                "status": conn.status, "protocol": "TCP/UDP"}
                })
        # A basic heuristic: many distinct destination ports for one remote IP
        by_ip = {}
        for ip, port, status in current:
            by_ip.setdefault(ip, set()).add(port)
        for ip, ports in by_ip.items():
            if len(ports) >= 15:
                events.append({
                    "event_type": "port_activity",
                    "severity": "medium",
                    "source": HOST,
                    "message": f"Unusual number of destination ports observed for {ip}",
                    "details": {"remote_ip": ip, "distinct_ports": len(ports),
                                "note": "Heuristic alert; verify whether activity is expected."}
                })
        previous_connections = current
    except (psutil.AccessDenied, OSError) as exc:
        print("Some connection details unavailable:", exc)
    return events

def collect_failed_logins():
    """Read recent Windows Security event 4625 (failed logon), when permitted."""
    events = []
    if platform.system() != "Windows":
        return events
    try:
        cmd = [
            "powershell", "-NoProfile", "-Command",
            "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 5 "
            "| Select-Object -ExpandProperty RecordId"
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
        for line in result.stdout.splitlines():
            rid = line.strip()
            if rid.isdigit() and rid not in failed_login_seen:
                failed_login_seen.add(rid)
                events.append({
                    "event_type": "failed_login",
                    "severity": "high",
                    "source": HOST,
                    "message": "Windows recorded a failed logon attempt (Event ID 4625)",
                    "details": {"windows_event_id": 4625, "record_id": rid,
                                "note": "Check Windows Event Viewer for full details."}
                })
    except Exception as exc:
        print("Failed-login event collection unavailable (permissions/audit policy):", exc)
    return events

def main():
    print("Real-Time Threat Detection agent started for", HOST)
    print("Dashboard:", SERVER_URL or "(server URL not configured)")
    while True:
        batch = collect_connections() + collect_failed_logins()
        if batch:
            send_events(batch)
        time.sleep(max(5, INTERVAL))

if __name__ == "__main__":
    main()
