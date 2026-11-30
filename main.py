import sqlite3
import json
from datetime import datetime, timezone
from typing import List, Dict, Any
import numpy as np
from sklearn.ensemble import IsolationForest
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="ZimShield AI - Sovereign SOC & Incident Correlation Engine")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_PATH = "zimshield_telemetry.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS telemetry_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            source_node TEXT,
            target_node TEXT,
            event_type TEXT,
            bytes_transferred INTEGER,
            failed_logins INTEGER,
            privilege_level INTEGER,
            mitre_tactic TEXT,
            mitre_technique TEXT,
            anomaly_score REAL,
            severity TEXT,
            description TEXT
        )
    """)
    conn.commit()
    conn.close()

init_db()

rng = np.random.RandomState(42)
normal_traffic = np.column_stack([
    rng.normal(loc=15000, scale=4000, size=120),   # Normal payload sizes
    rng.poisson(lam=0.2, size=120),                # Near-zero failed logins
    rng.choice([1, 2], size=120, p=[0.85, 0.15])   # Standard user privileges
])
ai_detector = IsolationForest(contamination=0.12, random_state=42)
ai_detector.fit(normal_traffic)

def score_event(bytes_tx: int, failed_logins: int, priv_level: int) -> tuple[float, str]:
    features = np.array([[bytes_tx, failed_logins, priv_level]])
    raw_score = ai_detector.decision_function(features)[0]
    # Normalize to 0 - 100 risk score
    risk_score = round(min(max((0.25 - raw_score) * 160, 5.0), 99.4), 1)
    if risk_score >= 75:
        severity = "CRITICAL"
    elif risk_score >= 50:
        severity = "HIGH"
    elif risk_score >= 30:
        severity = "MEDIUM"
    else:
        severity = "LOW"
    return risk_score, severity

SCENARIOS = {
    "ransomware_chain": [
        {
            "source_node": "External IP (196.201.x.x)",
            "target_node": "Ministry_Mail_Gateway",
            "event_type": "Spearphishing Attachment",
            "bytes_transferred": 48000,
            "failed_logins": 1,
            "privilege_level": 1,
            "mitre_tactic": "Initial Access",
            "mitre_technique": "T1566.001 - Spearphishing Attachment",
            "description": "Malicious macro invoice disguised as ZIMRA tax clearance opened by registry workstation."
        },
        {
            "source_node": "Ministry_Mail_Gateway",
            "target_node": "Registry_Workstation_04",
            "event_type": "Credential Dumping & Lateral Move",
            "bytes_transferred": 120000,
            "failed_logins": 14,
            "privilege_level": 3,
            "mitre_tactic": "Privilege Escalation",
            "mitre_technique": "T1078 - Valid Accounts",
            "description": "LSASS memory dump detected; compromised domain admin credentials used via SMB."
        },
        {
            "source_node": "Registry_Workstation_04",
            "target_node": "Civil_Service_Payroll_DB",
            "event_type": "Database Exfiltration & Encryption",
            "bytes_transferred": 980000,
            "failed_logins": 0,
            "privilege_level": 3,
            "mitre_tactic": "Impact",
            "mitre_technique": "T1486 - Data Encrypted for Impact",
            "description": "Anomalous 980MB outbound transfer followed by rapid shadow-copy deletion and file encryption."
        }
    ],
    "citizen_portal_breach": [
        {
            "source_node": "Unverified_VPN_Node",
            "target_node": "eGov_Citizen_Portal",
            "event_type": "SQL Injection / API Abuse",
            "bytes_transferred": 310000,
            "failed_logins": 29,
            "privilege_level": 2,
            "mitre_tactic": "Initial Access",
            "mitre_technique": "T1190 - Exploit Public-Facing Application",
            "description": "Automated enumeration targeting citizen National ID lookup endpoint."
        },
        {
            "source_node": "eGov_Citizen_Portal",
            "target_node": "Identity_Registry_Cluster",
            "event_type": "Unauthorized Bulk Query",
            "bytes_transferred": 850000,
            "failed_logins": 2,
            "privilege_level": 3,
            "mitre_tactic": "Exfiltration",
            "mitre_technique": "T1041 - Exfiltration Over C2 Channel",
            "description": "Bulk export of PII records triggered SI 155 24-hour breach reporting threshold."
        }
    ],
    "normal_baseline": [
        {
            "source_node": "Harare_HQ_Router",
            "target_node": "GovCloud_Backup_Node",
            "event_type": "Scheduled Encrypted Sync",
            "bytes_transferred": 14500,
            "failed_logins": 0,
            "privilege_level": 1,
            "mitre_tactic": "None (Baseline)",
            "mitre_technique": "Normal Telemetry",
            "description": "Routine authenticated synchronization within expected departmental parameters."
        }
    ]
}

class LogInput(BaseModel):
    source_node: str
    target_node: str
    event_type: str
    bytes_transferred: int
    failed_logins: int
    privilege_level: int
    mitre_tactic: str
    mitre_technique: str
    description: str

@app.get("/", response_class=HTMLResponse)
def serve_dashboard():
    with open("index.html", "r", encoding="utf-8") as f:
        return f.read()

@app.post("/api/simulate/{scenario_name}")
def simulate_attack(scenario_name: str):
    events = SCENARIOS.get(scenario_name, SCENARIOS["normal_baseline"])
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    inserted = []
    for ev in events:
        score, severity = score_event(ev["bytes_transferred"], ev["failed_logins"], ev["privilege_level"])
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        cur.execute("""
            INSERT INTO telemetry_logs 
            (timestamp, source_node, target_node, event_type, bytes_transferred, failed_logins, 
             privilege_level, mitre_tactic, mitre_technique, anomaly_score, severity, description)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            ts, ev["source_node"], ev["target_node"], ev["event_type"],
            ev["bytes_transferred"], ev["failed_logins"], ev["privilege_level"],
            ev["mitre_tactic"], ev["mitre_technique"], score, severity, ev["description"]
        ))
        inserted.append({**ev, "anomaly_score": score, "severity": severity, "timestamp": ts})
    conn.commit()
    conn.close()
    return {"status": "ingested", "count": len(inserted), "events": inserted}

@app.get("/api/dashboard-data")
def get_dashboard_data():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM telemetry_logs ORDER BY id DESC LIMIT 30")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()

    # Build Graph Nodes & Edges for vis-network
    nodes_map = {}
    edges = []
    critical_count = 0

    for r in reversed(rows):
        if r["severity"] in ("CRITICAL", "HIGH"):
            critical_count += 1

        for node_name, is_target in [(r["source_node"], False), (r["target_node"], True)]:
            if node_name not in nodes_map:
                nodes_map[node_name] = {
                    "id": node_name,
                    "label": node_name,
                    "risk": r["anomaly_score"] if is_target else 20.0,
                    "severity": r["severity"] if is_target else "LOW"
                }
            elif is_target and r["anomaly_score"] > nodes_map[node_name]["risk"]:
                nodes_map[node_name]["risk"] = r["anomaly_score"]
                nodes_map[node_name]["severity"] = r["severity"]

        edges.append({
            "from": r["source_node"],
            "to": r["target_node"],
            "label": f"{r['mitre_technique'].split(' ')[0]} ({r['anomaly_score']}%)",
            "severity": r["severity"],
            "title": r["description"]
        })

    return {
        "logs": rows,
        "nodes": list(nodes_map.values()),
        "edges": edges,
        "stats": {
            "total_events": len(rows),
            "critical_alerts": critical_count,
            "potraz_24h_flag": critical_count > 0
        }
    }

@app.post("/api/reset")
def reset_demo():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("DELETE FROM telemetry_logs")
    conn.commit()
    conn.close()
    return {"status": "cleared"}