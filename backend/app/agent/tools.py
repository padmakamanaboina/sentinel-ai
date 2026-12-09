"""Read-only investigation tools. Each takes the DB connection and returns JSON-safe data."""
from .knowledge import MITRE


def ip_history(conn, ip: str) -> dict:
    rows = conn.execute("SELECT event_id, COUNT(*) c FROM events WHERE source_ip=? GROUP BY event_id", (ip,)).fetchall()
    span = conn.execute("SELECT MIN(time_created) a, MAX(time_created) b FROM events WHERE source_ip=?", (ip,)).fetchone()
    users = [r["user"] for r in conn.execute(
        "SELECT DISTINCT user FROM events WHERE source_ip=? AND user IS NOT NULL LIMIT 10", (ip,))]
    return {"ip": ip, "events_by_id": {str(r["event_id"]): r["c"] for r in rows},
            "first_seen": span["a"], "last_seen": span["b"], "accounts_touched": users}


def user_activity(conn, user: str) -> dict:
    rows = conn.execute("SELECT event_id, COUNT(*) c FROM events WHERE user=? GROUP BY event_id", (user,)).fetchall()
    ips = [r["source_ip"] for r in conn.execute(
        "SELECT DISTINCT source_ip FROM events WHERE user=? AND source_ip IS NOT NULL LIMIT 10", (user,))]
    return {"user": user, "events_by_id": {str(r["event_id"]): r["c"] for r in rows}, "source_ips": ips}


def lookup_mitre(conn, technique: str) -> dict:
    info = MITRE.get(technique)
    return {"technique": technique, **info} if info else {"technique": technique, "found": False}


# Registry: lets a model-driven planner pick tools by name later (Phase 3b).
TOOLS = {
    "ip_history": ip_history,
    "user_activity": user_activity,
    "lookup_mitre": lookup_mitre,
}
