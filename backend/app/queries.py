"""Read/update queries used by the API. Plain sqlite3, so they are unit-testable without FastAPI."""
import json

SEVERITIES = ["Critical", "High", "Medium", "Low"]
VALID_STATUS = {"open", "investigating", "resolved", "false_positive"}


def _incident(row) -> dict:
    d = dict(row)
    d["evidence"] = json.loads(d.pop("evidence_json") or "{}")
    return d


def list_incidents(conn, severity=None, status=None, search=None, limit=200) -> list[dict]:
    sql, params = "SELECT * FROM incidents WHERE 1=1", []
    if severity:
        sql += " AND severity = ?"
        params.append(severity)
    if status:
        sql += " AND status = ?"
        params.append(status)
    if search:
        like = f"%{search}%"
        sql += " AND (threat_type LIKE ? OR source LIKE ? OR user LIKE ? OR mitre LIKE ?)"
        params += [like] * 4
    sql += (" ORDER BY CASE severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 "
            "WHEN 'Medium' THEN 3 ELSE 4 END, last_seen DESC LIMIT ?")
    params.append(min(max(limit, 1), 1000))
    return [_incident(r) for r in conn.execute(sql, params)]


def get_incident(conn, incident_id: int) -> dict | None:
    row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if not row:
        return None
    incident = _incident(row)
    events = conn.execute(
        """SELECT e.record_number, e.event_id, e.time_created, e.user, e.source_ip,
                  e.logon_type, e.workstation, e.host
           FROM incident_events ie JOIN events e ON e.record_number = ie.record_number
           WHERE ie.incident_id = ? ORDER BY e.time_created""",
        (incident_id,),
    ).fetchall()
    incident["events"] = [dict(e) for e in events]
    return incident


def stats(conn) -> dict:
    by_sev = {s: 0 for s in SEVERITIES}
    for r in conn.execute("SELECT severity, COUNT(*) c FROM incidents GROUP BY severity"):
        by_sev[r["severity"]] = r["c"]          # severities are always one of the four
    by_status = {s: 0 for s in sorted(VALID_STATUS)}
    for r in conn.execute("SELECT status, COUNT(*) c FROM incidents GROUP BY status"):
        by_status[r["status"]] = r["c"]
    row = conn.execute("SELECT COUNT(*) n, MAX(time_created) last FROM events").fetchone()
    return {
        "total_incidents": sum(by_sev.values()),
        "by_severity": by_sev,
        "by_status": by_status,
        "total_events": row["n"],
        "last_event_time": row["last"],
    }


def update_status(conn, incident_id: int, status: str) -> dict | None:
    if status not in VALID_STATUS:
        raise ValueError(f"status must be one of {sorted(VALID_STATUS)}")
    cur = conn.execute(
        "UPDATE incidents SET status=?, updated_at=datetime('now') WHERE id=?",
        (status, incident_id),
    )
    conn.commit()
    return get_incident(conn, incident_id) if cur.rowcount else None
