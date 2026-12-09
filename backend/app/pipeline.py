"""Ingest events -> store -> detect -> create or update incidents. Idempotent."""
import json
from datetime import datetime, timedelta, timezone

from .detection import WINDOW, detect, max_severity
from .models import Event, Finding

LOOKBACK = timedelta(minutes=60)   # context re-read so bursts split across polls still merge


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _row_to_event(r) -> Event:
    return Event(
        record_number=r["record_number"], event_id=r["event_id"],
        time_created=datetime.fromisoformat(r["time_created"]),
        user=r["user"], source_ip=r["source_ip"], logon_type=r["logon_type"],
        workstation=r["workstation"], host=r["host"],
        raw=json.loads(r["raw_json"] or "{}"),
    )


def store_events(conn, events: list[Event]) -> int:
    """Insert events; duplicates (same record_number) are ignored. Returns new rows."""
    before = conn.total_changes
    conn.executemany(
        "INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?)",
        [(e.record_number, e.event_id, _iso(e.time_created), e.user, e.source_ip,
          e.logon_type, e.workstation, e.host, json.dumps(e.raw)) for e in events],
    )
    conn.commit()
    return conn.total_changes - before


def _upsert_incident(conn, f: Finding) -> int:
    now = _iso(datetime.now(timezone.utc))
    lo, hi = _iso(f.first_seen - WINDOW), _iso(f.last_seen + WINDOW)
    existing = conn.execute(
        "SELECT * FROM incidents WHERE rule=? AND subject=? AND last_seen>=? AND first_seen<=?",
        (f.rule, f.subject, lo, hi),
    ).fetchone()

    if existing:
        incident_id = existing["id"]
        severity = max_severity(existing["severity"], f.severity)
        first_seen = min(existing["first_seen"], _iso(f.first_seen))
        last_seen = max(existing["last_seen"], _iso(f.last_seen))
        # Rule text may be refreshed, but never overwrite an LLM analysis.
        keep_text = existing["analysis_source"] != "rules"
        agent = json.loads(existing["evidence_json"] or "{}").get("agent")
        evidence = f.evidence | {"rule_explanation": f.explanation, "rule_action": f.recommended_action} \
            | ({"agent": agent} if agent else {})
        conn.execute(
            """UPDATE incidents SET threat_type=?, severity=?, confidence=?, first_seen=?,
               last_seen=?, explanation=?, recommended_action=?, evidence_json=?, updated_at=?
               WHERE id=?""",
            (f.threat_type, severity, f.confidence, first_seen, last_seen,
             existing["explanation"] if keep_text else f.explanation,
             existing["recommended_action"] if keep_text else f.recommended_action,
             json.dumps(evidence), now, incident_id),
        )
    else:
        cur = conn.execute(
            """INSERT INTO incidents (rule, subject, threat_type, severity, confidence, mitre,
               event_id, source, user, source_ip, event_count, first_seen, last_seen,
               explanation, recommended_action, evidence_json, created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (f.rule, f.subject, f.threat_type, f.severity, f.confidence, f.mitre,
             f.primary_event_id, f.source_ip or f.user, f.user, f.source_ip, 0,
             _iso(f.first_seen), _iso(f.last_seen), f.explanation, f.recommended_action,
             json.dumps(f.evidence | {"rule_explanation": f.explanation, "rule_action": f.recommended_action}),
             now, now),
        )
        incident_id = cur.lastrowid

    conn.executemany(
        "INSERT OR IGNORE INTO incident_events VALUES (?, ?)",
        [(incident_id, rn) for rn in f.record_numbers],
    )
    conn.execute(
        "UPDATE incidents SET event_count=(SELECT COUNT(*) FROM incident_events WHERE incident_id=?) WHERE id=?",
        (incident_id, incident_id),
    )
    return incident_id


def ingest(conn, events: list[Event]) -> list[int]:
    """Full pipeline for a batch of events. Safe to call repeatedly with overlaps."""
    if not events:
        return []
    store_events(conn, events)
    oldest = min(e.time_created for e in events)
    rows = conn.execute(
        "SELECT * FROM events WHERE time_created >= ? ORDER BY time_created",
        (_iso(oldest - LOOKBACK),),
    ).fetchall()
    findings = detect([_row_to_event(r) for r in rows])
    ids = [_upsert_incident(conn, f) for f in findings]
    conn.commit()
    return ids


def reprocess_all(conn) -> list[int]:
    """Re-run detection over every stored event (use after changing rules or thresholds)."""
    rows = conn.execute("SELECT * FROM events ORDER BY time_created").fetchall()
    findings = detect([_row_to_event(r) for r in rows])
    ids = [_upsert_incident(conn, f) for f in findings]
    conn.commit()
    return ids
