import sqlite3
import json
from pathlib import Path

DB_PATH = Path("sentinelx.db")

def connect():
    return sqlite3.connect(DB_PATH)

def init_db():
    with connect() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT, severity TEXT, rule_id TEXT, title TEXT,
            src_ip TEXT, description TEXT, mitre_id TEXT, evidence TEXT
        )""")

def save_alerts(alerts):
    if not alerts:
        return
    with connect() as con:
        for a in alerts:
            con.execute("""INSERT INTO alerts
            (timestamp,severity,rule_id,title,src_ip,description,mitre_id,evidence)
            VALUES (?,?,?,?,?,?,?,?)""",
            (a["timestamp"],a["severity"],a["rule_id"],a["title"],a["src_ip"],
             a["description"],a["mitre_id"],json.dumps(a["evidence"])))

def load_alerts():
    with connect() as con:
        rows = con.execute("""SELECT timestamp,severity,rule_id,title,src_ip,
        description,mitre_id,evidence FROM alerts ORDER BY id DESC""").fetchall()
    keys = ["timestamp","severity","rule_id","title","src_ip","description","mitre_id","evidence"]
    result = []
    for row in rows:
        item = dict(zip(keys, row))
        item["evidence"] = json.loads(item["evidence"])
        result.append(item)
    return result
