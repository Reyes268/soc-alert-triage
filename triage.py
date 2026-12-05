import csv
import json
from collections import defaultdict
from datetime import datetime

# Herramientas autorizadas para el escaneo y que evitan falsos positivos
TRUSTED_SCANNERS = {"10.10.5.99"}
CRITICAL_USERS = {"root", "admin", "administrator"}


def load_alerts(filepath):
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)


def is_off_hours(timestamp_str):
    dt = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
    return dt.hour < 7 or dt.hour >= 23


def analyze_alerts(alerts):
    failed_ssh_by_ip = defaultdict(list)
    incidents = []
    false_positives = 0

    # escaneo 1 para agrupar fallos por IP de origen
    for alert in alerts:
        if alert["event_type"] == "ssh_failed_login":
            failed_ssh_by_ip[alert["source_ip"]].append(alert)

    # escaneo 2 para evaluar riesgos y reglas de triaje SOC L1
    for alert in alerts:
        src_ip = alert["source_ip"]
        ev_type = alert["event_type"]

        # deja fuera falsos positivos
        if src_ip in TRUSTED_SCANNERS:
            false_positives += 1
            continue

        if ev_type == "ssh_login_success" and len(failed_ssh_by_ip[src_ip]) >= 3:
            incidents.append({
                "alert_id": alert["id"],
                "timestamp": alert["timestamp"],
                "severity": "CRITICAL",
                "rule": "SSH Brute Force Followed by Successful Login",
                "mitre_attack": "T1110 - Brute Force",
                "source_ip": src_ip,
                "target": alert["dest_host"],
                "user": alert["user"],
                "action": "ESCALATE_TO_L2 & BLOCK_IP",
            })

        elif ev_type == "outbound_transfer" and alert["bytes_out"] > 500_000_000:
            sev = "HIGH" if is_off_hours(alert["timestamp"]) else "MEDIUM"
            incidents.append({
                "alert_id": alert["id"],
                "timestamp": alert["timestamp"],
                "severity": sev,
                "rule": "Large Outbound Data Transfer (Possible Exfiltration)",
                "mitre_attack": "T1041 - Exfiltration Over C2 Channel",
                "source_ip": src_ip,
                "target": alert["dest_host"],
                "user": alert["user"],
                "action": "ISOLATE_HOST & INVESTIGATE_PROCESS",
            })

        elif ev_type == "ssh_failed_login" and alert["user"] in CRITICAL_USERS:
            
            if len(failed_ssh_by_ip[src_ip]) >= 3 and alert == failed_ssh_by_ip[src_ip][-1]:
                incidents.append({
                    "alert_id": alert["id"],
                    "timestamp": alert["timestamp"],
                    "severity": "MEDIUM",
                    "rule": f"Repeated SSH Failures ({len(failed_ssh_by_ip[src_ip])} attempts)",
                    "mitre_attack": "T1110.001 - Password Guessing",
                    "source_ip": src_ip,
                    "target": alert["dest_host"],
                    "user": alert["user"],
                    "action": "MONITOR & ADD_TO_WATCHLIST",
                })

    priority = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}
    incidents.sort(key=lambda x: priority.get(x["severity"], 99))
    return incidents, false_positives


def export_csv(incidents, output_path):
    if not incidents:
        return
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=incidents[0].keys())
        writer.writeheader()
        writer.writerows(incidents)


def main():
    alerts = load_alerts("sample_alerts.json")
    incidents, fp_count = analyze_alerts(alerts)
    export_csv(incidents, "triage_report.csv")

    print("=== SOC L1 AUTOMATED TRIAGE SUMMARY ===")
    print(f"Total Alerts Ingested : {len(alerts)}")
    print(f"False Positives Filtered: {fp_count}")
    print(f"Actionable Incidents  : {len(incidents)}\n")

    for inc in incidents:
        print(
            f"[{inc['severity']}] {inc['alert_id']} | {inc['rule']} "
            f"| Src: {inc['source_ip']} -> {inc['target']} ({inc['user']}) "
            f"| MITRE: {inc['mitre_attack']} | Action: {inc['action']}"
        )


if __name__ == "__main__":
    main()