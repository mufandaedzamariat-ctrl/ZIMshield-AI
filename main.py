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