"""Generate synthetic events so the whole system can be demoed and tested without Windows."""
import random
import time
from datetime import datetime, timedelta, timezone

from .models import Event

# Time-based start so repeated demo runs never collide with each other
# (real Windows record numbers are far smaller than this).
_counter = int(time.time() * 1000)


def _next_record() -> int:
    global _counter
    _counter += 1
    return _counter


def normal_activity(start: datetime, n: int = 20, host: str = "WIN-SRV01") -> list[Event]:
    users = ["alice", "bob", "carol"]
    return [
        Event(_next_record(), 4624, start + timedelta(minutes=i * 3), random.choice(users),
              f"10.0.0.{random.randint(10, 50)}", 3, host="WIN-SRV01")
        for i in range(n)
    ]


def brute_force_attack(start: datetime, ip: str = "203.0.113.45", attempts: int = 12,
                       user: str = "administrator", succeed: bool = False,
                       host: str = "WIN-SRV01") -> list[Event]:
    events = [
        Event(_next_record(), 4625, start + timedelta(seconds=i * 4), user, ip, 3, "ATTACKER-PC", host)
        for i in range(attempts)
    ]
    if succeed:
        events.append(Event(_next_record(), 4624, start + timedelta(seconds=attempts * 4 + 2),
                            user, ip, 3, "ATTACKER-PC", host))
    return events


def password_spray(start: datetime, ip: str = "198.51.100.7",
                   users=("admin", "svc_backup", "bob", "carol", "dave"), attempts: int = 10) -> list[Event]:
    return [
        Event(_next_record(), 4625, start + timedelta(seconds=i * 6), users[i % len(users)], ip, 3, host="WIN-SRV01")
        for i in range(attempts)
    ]


def log_cleared(start: datetime, user: str = "administrator") -> list[Event]:
    return [Event(_next_record(), 1102, start, user, host="WIN-SRV01")]


SIM_MIN = 10**11   # simulated record numbers are time-based (~1.7e12); real Windows ones are far smaller


def clear_simulated(conn) -> None:
    """Remove earlier demo data so repeated 'Simulate attack' clicks do not pile up."""
    conn.execute("DELETE FROM incident_events WHERE record_number >= ?", (SIM_MIN,))
    conn.execute("DELETE FROM incidents WHERE id NOT IN (SELECT incident_id FROM incident_events)")
    conn.execute("DELETE FROM events WHERE record_number >= ?", (SIM_MIN,))
    conn.commit()


def demo_scenario(now: datetime | None = None) -> list[Event]:
    now = now or datetime.now(timezone.utc)
    events = []
    events += normal_activity(now - timedelta(hours=1))
    events += brute_force_attack(now - timedelta(minutes=30), attempts=14, succeed=True)
    events += password_spray(now - timedelta(minutes=15))
    events += log_cleared(now - timedelta(minutes=5))
    return events


if __name__ == "__main__":
    from . import db, pipeline
    conn = db.connect("sentinel.db")
    ids = pipeline.ingest(conn, demo_scenario())
    print(f"demo data loaded -> {len(set(ids))} incident(s)")
