import csv
import io
import sqlite3
import json
from datetime import datetime, timezone
from typing import List, Dict, Any, Literal, Optional
import numpy as np
from sklearn.ensemble import IsolationForest
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, ValidationError

app = FastAPI(title="ZimShield AI - Sovereign SOC & Incident Correlation Engine")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_PATH = "zimshield_telemetry.db"
MAX_IMPORT_BYTES = 5 * 1024 * 1024
MAX_IMPORT_RECORDS = 1000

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
    cur.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            telemetry_id INTEGER NOT NULL UNIQUE,
            status TEXT NOT NULL DEFAULT 'OPEN'
                CHECK (status IN ('OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED')),
            notes TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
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
    timestamp: Optional[str] = None
    source_node: str = Field(min_length=1, max_length=255)
    target_node: str = Field(min_length=1, max_length=255)
    event_type: str = Field(min_length=1, max_length=255)
    bytes_transferred: int = Field(ge=0)
    failed_logins: int = Field(ge=0)
    privilege_level: int = Field(ge=0, le=3)
    mitre_tactic: str = Field(default="Unmapped", max_length=255)
    mitre_technique: str = Field(default="Unmapped", max_length=255)
    description: str = Field(default="Imported telemetry event.", max_length=2000)

class IncidentUpdate(BaseModel):
    status: Literal["OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED"]
    notes: str = Field(max_length=5000)

def ingest_events(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    inserted = []
    for event in events:
        score, severity = score_event(
            event["bytes_transferred"],
            event["failed_logins"],
            event["privilege_level"]
        )
        timestamp = event.get("timestamp") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        cur.execute("""
            INSERT INTO telemetry_logs
            (timestamp, source_node, target_node, event_type, bytes_transferred, failed_logins,
             privilege_level, mitre_tactic, mitre_technique, anomaly_score, severity, description)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            timestamp, event["source_node"], event["target_node"], event["event_type"],
            event["bytes_transferred"], event["failed_logins"], event["privilege_level"],
            event["mitre_tactic"], event["mitre_technique"], score, severity, event["description"]
        ))
        inserted.append({
            "id": cur.lastrowid,
            **event,
            "anomaly_score": score,
            "severity": severity,
            "timestamp": timestamp
        })
    conn.commit()
    conn.close()
    return inserted

@app.get("/", response_class=HTMLResponse)
def serve_dashboard():
    with open("index.html", "r", encoding="utf-8") as f:
        return f.read()

@app.post("/api/simulate/{scenario_name}")
def simulate_attack(scenario_name: str):
    events = SCENARIOS.get(scenario_name, SCENARIOS["normal_baseline"])
    inserted = ingest_events(events)
    return {"status": "ingested", "count": len(inserted), "events": inserted}

@app.post("/api/telemetry/import")
async def import_telemetry(request: Request):
    media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media_type not in ("text/csv", "application/json"):
        raise HTTPException(status_code=415, detail="Upload a CSV or JSON telemetry file.")

    body_parts = []
    body_size = 0
    async for chunk in request.stream():
        body_size += len(chunk)
        if body_size > MAX_IMPORT_BYTES:
            raise HTTPException(status_code=413, detail="Telemetry files must be 5 MB or smaller.")
        body_parts.append(chunk)
    if body_size == 0:
        raise HTTPException(status_code=400, detail="The uploaded telemetry file is empty.")

    try:
        text = b"".join(body_parts).decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="Telemetry files must use UTF-8 encoding.") from exc

    try:
        if media_type == "application/json":
            records = json.loads(text)
            if isinstance(records, dict):
                records = records.get("events")
            if not isinstance(records, list):
                raise HTTPException(status_code=400, detail="JSON must contain an array of event objects.")
        else:
            reader = csv.DictReader(io.StringIO(text))
            if not reader.fieldnames:
                raise HTTPException(status_code=400, detail="The CSV file needs a header row.")
            headers = [header.strip() for header in reader.fieldnames]
            if any(not header for header in headers) or len(headers) != len(set(headers)):
                raise HTTPException(status_code=400, detail="CSV headers must be non-empty and unique.")
            reader.fieldnames = headers
            records = list(reader)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="The JSON file is not valid JSON.") from exc
    except csv.Error as exc:
        raise HTTPException(status_code=400, detail="The CSV file could not be parsed.") from exc

    if not records:
        raise HTTPException(status_code=400, detail="The telemetry file contains no event records.")
    if len(records) > MAX_IMPORT_RECORDS:
        raise HTTPException(status_code=413, detail="Import up to 1,000 telemetry records at a time.")

    events = []
    for record_number, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            raise HTTPException(
                status_code=422,
                detail=f"Record {record_number} must be an event object; no records were imported."
            )
        try:
            event = LogInput(**record)
        except ValidationError as exc:
            fields = ", ".join(
                f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}"
                for error in exc.errors()
            )
            raise HTTPException(
                status_code=422,
                detail=f"Record {record_number} is invalid ({fields}); no records were imported."
            ) from exc
        events.append(event.dict())

    inserted = ingest_events(events)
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
    cur.execute("DELETE FROM incidents")
    cur.execute("DELETE FROM telemetry_logs")
    conn.commit()
    conn.close()
    return {"status": "cleared"}

@app.get("/api/incidents")
def get_incidents():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("""
        SELECT i.id, i.telemetry_id, i.status, i.notes, i.created_at, i.updated_at,
               t.timestamp, t.source_node, t.target_node, t.event_type,
               t.mitre_tactic, t.mitre_technique, t.anomaly_score, t.severity,
               t.description
        FROM incidents i
        JOIN telemetry_logs t ON t.id = i.telemetry_id
        ORDER BY i.updated_at DESC, i.id DESC
    """)
    incidents = [dict(row) for row in cur.fetchall()]
    conn.close()
    return {"incidents": incidents}

@app.post("/api/incidents/{telemetry_id}", status_code=201)
def create_incident(telemetry_id: int):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT id FROM telemetry_logs WHERE id = ?", (telemetry_id,))
    if cur.fetchone() is None:
        conn.close()
        raise HTTPException(status_code=404, detail="Telemetry alert not found.")

    cur.execute("SELECT id FROM incidents WHERE telemetry_id = ?", (telemetry_id,))
    if cur.fetchone() is not None:
        conn.close()
        raise HTTPException(status_code=409, detail="An incident case already exists for this alert.")

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    try:
        cur.execute(
            "INSERT INTO incidents (telemetry_id, created_at, updated_at) VALUES (?, ?, ?)",
            (telemetry_id, now, now)
        )
        incident_id = cur.lastrowid
        conn.commit()
    except sqlite3.IntegrityError as exc:
        conn.close()
        raise HTTPException(status_code=409, detail="An incident case already exists for this alert.") from exc
    conn.close()
    return {"id": incident_id, "telemetry_id": telemetry_id, "status": "OPEN"}

@app.patch("/api/incidents/{incident_id}")
def update_incident(incident_id: int, update: IncidentUpdate):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,))
    if cur.fetchone() is None:
        conn.close()
        raise HTTPException(status_code=404, detail="Incident case not found.")

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cur.execute(
        "UPDATE incidents SET status = ?, notes = ?, updated_at = ? WHERE id = ?",
        (update.status, update.notes, now, incident_id)
    )
    conn.commit()
    conn.close()
    return {"id": incident_id, "status": update.status, "notes": update.notes, "updated_at": now}