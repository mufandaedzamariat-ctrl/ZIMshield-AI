import sqlite3
import json
from datetime import datetime, timezone
from typing import List, Dict, Any
import numpy as np
from sklearn.ensemble import IsolationForest
from fastapi import FastAPI, FastApi
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app =FastAPI(title="ZimShield AI - Sovereign SOC & Incident Corrrelation Engine")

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

# ---------------------------------------------------------
# 3. SIMULATED ZIMBABWE PUBLIC-SECTOR SCENARIOS
# ---------------------------------------------------------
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
    ],
}