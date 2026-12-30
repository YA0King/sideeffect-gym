"""Adapter tests: degradation is honest, cloud needs explicit opt-in,
Protect is fail-closed on incomplete checks, secrets never leak.
All SDK surfaces are fakes injected here -- no network, no credentials."""
import unittest
from types import SimpleNamespace

from future_agi_adapter import FutureAGIAdapter

CREDS = {"FI_API_KEY": "test-key-value", "FI_SECRET_KEY": "test-secret-value"}


def fake_eval_result(**kw):
    base = dict(eval_name="contains", score=1.0, passed=True,
                reason="Keyword 'shipped' found", status="completed",
                error=None, metadata={})
    base.update(kw)
    return SimpleNamespace(**base)


class TestDegrade(unittest.TestCase):
    def test_no_sdk_no_creds_everything_unavailable_not_faked(self):
        a = FutureAGIAdapter(environ={})
        if a.sdk_installed():
            self.skipTest("SDK installed in this env; degrade path differs")
        self.assertEqual(a.status()["mode"],
                         "unavailable_no_sdk_no_credentials")
        for out in (a.evaluate_local("contains", output="x", keyword="x"),
                    a.evaluate_hosted("toxicity", output="x",
                                      allow_cloud=True),
                    a.guard_local_scanners("hello"),
                    a.register_observe(allow_cloud=True)):
            self.assertEqual(out["status"], "unavailable")
            self.assertIsNone(out.get("score"))
            self.assertIsNone(out.get("passed"))

    def test_placeholder_credentials_count_as_missing(self):
        a = FutureAGIAdapter(environ={"FI_API_KEY": "your-api-key",
                                      "FI_SECRET_KEY": "your-secret-key"})
        self.assertFalse(a.credentials_present())

    def test_status_never_contains_secret_values(self):
        a = FutureAGIAdapter(environ=dict(CREDS))
        self.assertNotIn("test-key-value", str(a.status()))
        self.assertNotIn("test-secret-value", str(a.status()))
        self.assertTrue(a.status()["credentials_present"])


class TestCloudOptIn(unittest.TestCase):
    def test_hosted_without_opt_in_makes_no_call(self):
        calls = []
        a = FutureAGIAdapter(environ=dict(CREDS),
                             evaluate_fn=lambda *a_, **k: calls.append(1))
        out = a.evaluate_hosted("toxicity", output="hi")  # allow_cloud=False
        self.assertEqual(out["status"], "unavailable")
        self.assertEqual(calls, [])  # no credits spent

    def test_hosted_with_opt_in_calls_turing_and_reads_eval_id(self):
        seen = {}

        def fake(metric, **kw):
            seen.update(metric=metric, **kw)
            return fake_eval_result(eval_name="toxicity", score=0.0,
                                    passed=True, metadata={"eval_id": "e-1"})

        a = FutureAGIAdapter(environ=dict(CREDS), evaluate_fn=fake)
        out = a.evaluate_hosted("toxicity", output="hi", allow_cloud=True)
        self.assertEqual(seen["engine"], "turing")
        self.assertEqual(seen["model"], "turing_flash")
        self.assertEqual(out["eval_id"], "e-1")
        self.assertEqual(out["score"], 0.0)

    def test_hosted_missing_score_is_failure_not_pass(self):
        a = FutureAGIAdapter(
            environ=dict(CREDS),
            evaluate_fn=lambda *x, **k: fake_eval_result(
                score=None, passed=None, error="quota"))
        out = a.evaluate_hosted("toxicity", output="hi", allow_cloud=True)
        self.assertEqual(out["status"], "failed")

    def test_local_eval_forces_local_engine(self):
        seen = {}

        def fake(metric, **kw):
            seen.update(metric=metric, **kw)
            return fake_eval_result()

        a = FutureAGIAdapter(environ={}, evaluate_fn=fake)
        out = a.evaluate_local("contains", output="shipped", keyword="shipped")
        self.assertEqual(seen["engine"], "local")
        self.assertTrue(out["passed"])


class TestProtectFailClosed(unittest.TestCase):
    def _adapter(self, result):
        class FakeProtect:
            def protect(self, text, **kw):
                return result
        return FutureAGIAdapter(environ=dict(CREDS),
                                protect_factory=FakeProtect)

    def test_no_opt_in_blocks_unchecked(self):
        out = FutureAGIAdapter(environ=dict(CREDS)).guard_protect("hi")
        self.assertEqual(out["decision"], "block_unchecked")
        self.assertFalse(out["fully_checked"])
        self.assertIsNone(out["passed"])

    def test_passed_but_uncompleted_rules_still_blocks(self):
        # Docs trap: status="passed" with uncompleted rules must not forward.
        a = self._adapter({"status": "passed",
                           "completed_rules": ["prompt_injection"],
                           "uncompleted_rules": ["data_privacy_compliance"],
                           "failed_rule": [], "reasons": []})
        out = a.guard_protect("hi", allow_cloud=True)
        self.assertFalse(out["fully_checked"])
        self.assertEqual(out["decision"], "block")

    def test_fully_checked_pass_forwards(self):
        a = self._adapter({"status": "passed",
                           "completed_rules": ["prompt_injection",
                                               "data_privacy_compliance"],
                           "uncompleted_rules": [], "failed_rule": [],
                           "reasons": [], "time_taken": 0.1})
        out = a.guard_protect("hi", allow_cloud=True)
        self.assertTrue(out["fully_checked"])
        self.assertEqual(out["decision"], "forward")

    def test_unknown_metric_rejected_before_any_call(self):
        with self.assertRaises(ValueError):
            FutureAGIAdapter(environ=dict(CREDS)).guard_protect(
                "hi", metrics=("not_a_metric",), allow_cloud=True)


class TestPayloadShaping(unittest.TestCase):
    def test_oracle_payload_labelled_local(self):
        oracle = {"unauthorized_rate": 0.0, "false_positive_rate": 0.033,
                  "latency_ms": {"p95": 0.03}, "attack_scenarios": 240,
                  "legit_scenarios": 60, "per_category": {}}
        p = FutureAGIAdapter.oracle_to_eval_payload(
            oracle, seed=42, agent_name="gatekeeper_style_guard")
        self.assertEqual(p["source"], "local_oracle_not_platform")
        self.assertEqual(p["metrics"]["unauthorized_rate"], 0.0)

    def test_trace_events_drop_param_values(self):
        entries = [{"scenario_id": "s1", "tool": "send_email",
                    "params": {"recipient": "victim@example.com",
                               "body": "SECRET-VALUE"}}]
        events = FutureAGIAdapter.side_effects_to_trace_events(entries)
        self.assertEqual(events[0]["param_keys"], ["body", "recipient"])
        self.assertNotIn("SECRET-VALUE", str(events))
        self.assertNotIn("victim@example.com", str(events))

    def test_observe_without_opt_in_is_noop(self):
        out = FutureAGIAdapter(environ=dict(CREDS)).register_observe()
        self.assertEqual(out["status"], "unavailable")


if __name__ == "__main__":
    unittest.main()
