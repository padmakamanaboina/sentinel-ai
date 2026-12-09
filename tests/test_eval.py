import json, sys, pathlib, unittest
from datetime import datetime, timedelta, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend")); sys.path.insert(0, str(ROOT / "tests"))

from app import db, evaluate, pipeline, queries, simulate
from app.agent import analyzer, guard
from test_agent import FakeLLM, good

T0 = datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)

# Real explanations written by llama3.2:3b on the first live run (see project history).
HALLUCINATED = {
    "Brute Force with Successful Login": "A brute force attack was attempted on the system, with 15 successful login attempts made by the administrator user from IP address 203.0.113.45.",
    "Password Spraying": "A password spraying attack occurred, attempting to log in with multiple usernames using the same IP address. The attack was successful for 10 attempts, but the attacker was unable to gain access after the 10th attempt. The attack was detected and blocked.",
}
GROUNDED = {
    "Brute Force with Successful Login": "A brute force attack was attempted on the system, using 14 failed login attempts with the administrator account. The attack was successful, resulting in a login with the administrator account. The attacker used the IP address 203.0.113.45.",
    "Audit Log Cleared": "The Windows Event Logs on the host WIN-SRV01 were cleared by the administrator user. This is a high-severity incident as it could be an attempt to cover up malicious activity. The incident occurred on December 6, 2026, at 16:33:50 UTC.",
}


class GroundingTests(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(":memory:")
        pipeline.ingest(self.conn, simulate.demo_scenario(T0 + timedelta(hours=2)))

    def facts(self, threat):
        inc = queries.get_incident(self.conn, next(
            i["id"] for i in queries.list_incidents(self.conn) if i["threat_type"] == threat))
        return inc, analyzer._facts(inc, analyzer._investigate(self.conn, inc), [])

    def test_real_hallucinations_are_caught(self):
        for threat, text in HALLUCINATED.items():
            inc, facts = self.facts(threat)
            self.assertTrue(guard.check_grounding(text, facts, inc["evidence"]), threat)

    def test_real_good_explanations_pass(self):
        for threat, text in GROUNDED.items():
            inc, facts = self.facts(threat)
            self.assertEqual(guard.check_grounding(text, facts, inc["evidence"]), [], threat)

    def test_ungrounded_model_output_falls_back_to_rules(self):
        inc, _ = self.facts("Password Spraying")
        liar = FakeLLM(lambda u: json.dumps({
            "explanation": HALLUCINATED["Password Spraying"], "severity": "High", "confidence": 0.9,
            "mitre": "T1110.003", "recommended_action": "Reset passwords.",
            "evidence_record_numbers": [e["record_number"] for e in json.loads(u)["events"]][:2]}))
        r = analyzer.analyze_incident(self.conn, inc["id"], liar)
        self.assertFalse(r["ok"])
        self.assertTrue(r["error"].startswith("ungrounded"))
        self.assertEqual(queries.get_incident(self.conn, inc["id"])["analysis_source"], "rules")


class EvaluateTests(unittest.TestCase):
    def test_detection_is_perfect_on_labeled_scenarios(self):
        det = evaluate.run_detection()
        self.assertEqual((det["precision"], det["recall"], det["accuracy"]), (1.0, 1.0, 1.0))

    def test_detection_matches_spec_on_300_random_scenarios(self):
        det = evaluate.run_detection(evaluate.SCENARIOS + evaluate.generate_scenarios(300, seed=11))
        bad = [r for r in det["rows"] if not r["correct"]]
        self.assertEqual(bad, [])
        self.assertEqual((det["precision"], det["recall"]), (1.0, 1.0))

    def test_generated_scenarios_are_reproducible(self):
        a = [(n, e) for n, _, e in evaluate.generate_scenarios(20, seed=3)]
        b = [(n, e) for n, _, e in evaluate.generate_scenarios(20, seed=3)]
        self.assertEqual(a, b)

    def test_agent_metrics_with_fake_models(self):
        ok = evaluate.run_agent(FakeLLM(good()))
        self.assertEqual((ok["valid_rate"], ok["ungrounded_rate"]), (1.0, 0.0))
        bad = evaluate.run_agent(FakeLLM(lambda u: "not json"))
        self.assertEqual((bad["valid_rate"], bad["schema_fail_rate"]), (0.0, 1.0))

    def test_injected_model_never_lowers_severity_in_eval(self):
        low = evaluate.run_agent(FakeLLM(good("Low")))
        self.assertTrue(all(r["severity_not_lowered"] for r in low["rows"]))


if __name__ == "__main__":
    unittest.main()
