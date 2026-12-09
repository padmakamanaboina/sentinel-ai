import sys, pathlib, unittest
from datetime import datetime, timedelta, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))

from app import db, pipeline, queries, simulate
from app.detection import detect
from collector.parser import parse_event_xml

T0 = datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)

XML_4625 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><EventID>4625</EventID><EventRecordID>777</EventRecordID>
<TimeCreated SystemTime="2026-12-06T10:00:01.1234567Z"/><Computer>WIN-SRV01</Computer></System>
<EventData><Data Name="TargetUserName">administrator</Data><Data Name="IpAddress">203.0.113.45</Data>
<Data Name="LogonType">3</Data><Data Name="WorkstationName">ATTACKER-PC</Data></EventData></Event>"""


class DetectionTests(unittest.TestCase):
    def test_below_threshold_raises_nothing(self):
        self.assertEqual(detect(simulate.brute_force_attack(T0, attempts=4)), [])

    def test_brute_force_medium_then_high(self):
        medium = detect(simulate.brute_force_attack(T0, attempts=6))
        high = detect(simulate.brute_force_attack(T0, attempts=12))
        self.assertEqual((medium[0].threat_type, medium[0].severity), ("Brute Force", "Medium"))
        self.assertEqual(high[0].severity, "High")
        self.assertEqual(high[0].mitre, "T1110.001")

    def test_success_after_failures_is_critical(self):
        f = detect(simulate.brute_force_attack(T0, attempts=8, succeed=True))[0]
        self.assertEqual(f.severity, "Critical")
        self.assertIn("Successful Login", f.threat_type)
        self.assertTrue(f.evidence["successful_logon_after"])

    def test_password_spraying_detected(self):
        f = detect(simulate.password_spray(T0))[0]
        self.assertEqual(f.threat_type, "Password Spraying")
        self.assertEqual(f.mitre, "T1110.003")

    def test_two_bursts_far_apart_are_two_findings(self):
        events = (simulate.brute_force_attack(T0, attempts=6)
                  + simulate.brute_force_attack(T0 + timedelta(hours=1), attempts=6))
        self.assertEqual(len(detect(events)), 2)

    def test_local_attack_split_across_loopback_and_link_local_is_one_finding(self):
        from app.models import Event
        ips = ["::1", "fe80::1%12", "127.0.0.1", "::1", "fe80::1%12", "::1"]
        events = [Event(i, 4625, T0 + timedelta(seconds=i), "fakeuser", ip, 3)
                  for i, ip in enumerate(ips, start=1)]
        findings = detect(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].subject, "user:fakeuser")

    def test_log_cleared_is_high(self):
        self.assertEqual(detect(simulate.log_cleared(T0))[0].severity, "High")


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(":memory:")

    def count(self, table):
        return self.conn.execute(f"SELECT COUNT(*) c FROM {table}").fetchone()["c"]

    def test_ingest_is_idempotent(self):
        events = simulate.brute_force_attack(T0, attempts=12)
        pipeline.ingest(self.conn, events)
        pipeline.ingest(self.conn, events)       # same batch again
        self.assertEqual(self.count("events"), 12)
        self.assertEqual(self.count("incidents"), 1)

    def test_burst_split_across_polls_merges_into_one_incident(self):
        events = simulate.brute_force_attack(T0, attempts=14)
        pipeline.ingest(self.conn, events[:7])
        pipeline.ingest(self.conn, events[7:])
        inc = self.conn.execute("SELECT * FROM incidents").fetchall()
        self.assertEqual(len(inc), 1)
        self.assertEqual(inc[0]["event_count"], 14)
        self.assertEqual(inc[0]["severity"], "High")

    def test_severity_escalates_when_login_succeeds(self):
        events = simulate.brute_force_attack(T0, attempts=8, succeed=True)
        pipeline.ingest(self.conn, events[:8])
        self.assertEqual(self.conn.execute("SELECT severity FROM incidents").fetchone()[0], "Medium")
        pipeline.ingest(self.conn, events[8:])
        rows = self.conn.execute("SELECT severity FROM incidents").fetchall()
        self.assertEqual([r[0] for r in rows], ["Critical"])

    def test_demo_scenario_has_no_unknowns(self):
        pipeline.ingest(self.conn, simulate.demo_scenario(T0 + timedelta(hours=2)))
        rows = self.conn.execute("SELECT threat_type, severity FROM incidents").fetchall()
        self.assertGreaterEqual(len(rows), 3)
        for r in rows:
            self.assertNotIn("Unknown", (r["threat_type"], r["severity"]))

    def test_reprocess_all_creates_incident_from_stored_events(self):
        events = simulate.brute_force_attack(T0, attempts=6)
        pipeline.store_events(self.conn, events)       # stored but never detected
        self.assertEqual(self.count("incidents"), 0)
        pipeline.reprocess_all(self.conn)
        pipeline.reprocess_all(self.conn)              # idempotent
        self.assertEqual(self.count("incidents"), 1)

    def test_collector_state_survives(self):
        db.set_state(self.conn, "last_record", "42")
        self.assertEqual(db.get_state(self.conn, "last_record"), "42")


class QueryTests(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(":memory:")
        pipeline.ingest(self.conn, simulate.demo_scenario(T0 + timedelta(hours=2)))

    def test_stats_severity_counts_add_up_to_total(self):
        s = queries.stats(self.conn)
        self.assertEqual(sum(s["by_severity"].values()), s["total_incidents"])
        self.assertEqual(s["by_severity"]["Critical"], 1)
        self.assertGreater(s["total_events"], 0)

    def test_list_filters_and_orders_by_severity(self):
        rows = queries.list_incidents(self.conn)
        self.assertEqual(rows[0]["severity"], "Critical")
        self.assertTrue(all(r["severity"] == "High" for r in queries.list_incidents(self.conn, severity="High")))
        self.assertEqual(len(queries.list_incidents(self.conn, search="spray")), 1)

    def test_get_incident_includes_events_and_evidence(self):
        inc = queries.list_incidents(self.conn, severity="Critical")[0]
        full = queries.get_incident(self.conn, inc["id"])
        self.assertEqual(len(full["events"]), full["event_count"])
        self.assertIsInstance(full["evidence"], dict)
        self.assertIsNone(queries.get_incident(self.conn, 99999))

    def test_update_status(self):
        inc = queries.list_incidents(self.conn)[0]
        self.assertEqual(queries.update_status(self.conn, inc["id"], "resolved")["status"], "resolved")
        with self.assertRaises(ValueError):
            queries.update_status(self.conn, inc["id"], "bogus")
        self.assertIsNone(queries.update_status(self.conn, 99999, "open"))


class ParserTests(unittest.TestCase):
    def test_parses_4625_xml(self):
        e = parse_event_xml(XML_4625)
        self.assertEqual((e.record_number, e.event_id, e.user, e.source_ip, e.logon_type),
                         (777, 4625, "administrator", "203.0.113.45", 3))
        self.assertEqual(e.host, "WIN-SRV01")
        self.assertEqual(e.time_created.year, 2026)


if __name__ == "__main__":
    unittest.main()
