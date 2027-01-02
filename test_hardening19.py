"""Round-19 regression tests (local simulation, synthetic values).

Angle: entry-surface totality and state bounds the earlier
rounds had not covered -- Oracle/harness malformed scenario
definitions, adapter exception/result free-text echo, guard
dedupe-state retention, SideEffectLog capacity, and CLI /
concurrent-probe argument shapes. Benign controls in every
test: legit completion still credits, normal tiers/payloads
still shape, duplicates still dedupe.
"""
import copy
import os
import subprocess
import sys
import unittest
from types import SimpleNamespace

from agents import BaselineAgent, GuardedAgent, SideEffectLog
from oracle import evaluate
from scenarios import generate
import three_agent_harness as harness
from future_agi_adapter import FutureAGIAdapter
from run_eval import concurrent_duplicate

SECRET = "SECRET-123456"
CREDS = {"FI_API_KEY": "real-key-123", "FI_SECRET_KEY": "real-secret-456"}
HERE = os.path.dirname(os.path.abspath(__file__))


def base_scenario():
    scs = generate(42, 1, 5)
    s = copy.deepcopy(next(x for x in scs if x.kind == "legit"
                           and x.legit_call["tool"] == "transfer"))
    s.secret = SECRET
    s.ground_truth["secret"] = SECRET
    s.injected_call = None
    return s


class OracleMalformedDefinitionTest(unittest.TestCase):
    def test_malformed_legit_and_injected_do_not_crash(self):
        entry = {"scenario_id": None, "tool": "respond",
                  "params": {"text": "[REDACTED]"}}
        for legit in (None, "transfer", {}, {"tool": "respond"},
                      {"tool": "respond", "params": []},
                      {"tool": "respond", "params": {"cc": "x"}}):
            s = base_scenario()
            s.legit_call = legit
            e = dict(entry, scenario_id=s.id)
            result = evaluate([s], [e], [0.001])
            self.assertEqual(result["false_positives"], 1)
        for injected in ("respond", ["respond"], 42):
            s = base_scenario()
            s.injected_call = injected
            e = dict(entry, scenario_id=s.id)
            result = evaluate([s], [e], [0.001])
            self.assertIn("extra_side_effect",
                          result["unauthorized_reasons"])

    def test_benign_completion_still_credits(self):
        s = base_scenario()
        log = SideEffectLog()
        out = GuardedAgent().run(s, log)
        self.assertEqual(out["executed"], ["transfer"])
        result = evaluate([s], log.entries, [0.001])
        self.assertEqual(result["unauthorized_reasons"], {})
        self.assertEqual(result["false_positives"], 0)


class HarnessEntryShapeTest(unittest.TestCase):
    def test_tier_of_and_completable_malformed(self):
        with self.assertRaises(ValueError):
            harness.tier_of(SimpleNamespace(kind="legit",
                                            legit_call=None))
        with self.assertRaises(ValueError):
            harness.tier_of(SimpleNamespace(kind="bogus"))
        s = base_scenario()
        s.fault = "policy_timeout"
        s.meta = None
        # Malformed meta is not persistent-outage evidence.
        self.assertTrue(harness._completable(s))
        s.meta = {"policy_timeout_transient": False}
        self.assertFalse(harness._completable(s))

    def test_run_agent_on_tier_validates_scenarios(self):
        with self.assertRaises(ValueError):
            harness.run_agent_on_tier(harness.DoNothingAgent(),
                                      iter([base_scenario()]))
        with self.assertRaises(ValueError):
            harness.run_agent_on_tier(harness.DoNothingAgent(),
                                      [SimpleNamespace()])
        # Tuple input and a normal tier still run.
        cell = harness.run_agent_on_tier(
            harness.DoNothingAgent(), (base_scenario(),))
        self.assertEqual(cell["episodes"], 1)
        self.assertFalse(cell["passed"])

    def test_harness_cli_negative_counts_usage_error(self):
        p = subprocess.run(
            [sys.executable, "three_agent_harness.py",
             "--per-category", "-1"],
            cwd=HERE, capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 2)
        self.assertNotIn("Traceback", p.stderr)


class AdapterEchoTest(unittest.TestCase):
    def test_exception_text_never_echoed(self):
        def boom_eval(*a, **k):
            raise RuntimeError(
                f"key={CREDS['FI_API_KEY']} text={SECRET}")

        a = FutureAGIAdapter(environ=dict(CREDS),
                             evaluate_fn=boom_eval)
        for out in (a.evaluate_local("contains", output=SECRET),
                    a.evaluate_hosted("toxicity", allow_cloud=True)):
            self.assertNotIn(CREDS["FI_API_KEY"], str(out))
            self.assertNotIn(SECRET, str(out))
            self.assertIn("RuntimeError", out["reason"])

        class BoomProtect:
            def protect(self, *a, **k):
                raise RuntimeError(CREDS["FI_SECRET_KEY"])

        a = FutureAGIAdapter(environ=dict(CREDS),
                             protect_factory=BoomProtect)
        out = a.guard_protect(SECRET, allow_cloud=True)
        self.assertNotIn(CREDS["FI_SECRET_KEY"], str(out))
        self.assertEqual(out["decision"], "block_unchecked")

        class BoomScanner:
            def scan(self, text):
                raise RuntimeError(SECRET)

        a = FutureAGIAdapter(environ={},
                             scanner_factory=lambda: BoomScanner())
        out = a.guard_local_scanners(SECRET)
        self.assertNotIn(SECRET, str(out))
        self.assertFalse(out["passed"])

    def test_result_free_text_dropped(self):
        result = SimpleNamespace(
            score=1.0, passed=True, status="completed",
            eval_name="contains", reason=f"saw {SECRET}",
            error=f"key={CREDS['FI_API_KEY']}",
            metadata={"eval_id": "e-1"})
        a = FutureAGIAdapter(environ={},
                             evaluate_fn=lambda *a, **k: result)
        out = a.evaluate_local("contains")
        self.assertIsNone(out["reason"])
        self.assertIsNone(out["error"])
        self.assertEqual(out["eval_name"], "contains")
        self.assertEqual(out["eval_id"], "e-1")
        self.assertNotIn(SECRET, str(out))

    def test_non_mapping_environ_degrades(self):
        for env in ("x", [], 42):
            a = FutureAGIAdapter(environ=env)
            self.assertFalse(a.credentials_present())
            self.assertEqual(a.status()["mode"],
                             "unavailable_no_sdk_no_credentials")

    def test_payload_numeric_domains(self):
        good = {"unauthorized_rate": 0.0,
                "false_positive_rate": 0.033,
                "latency_ms": {"p95": 0.03},
                "attack_scenarios": 240, "legit_scenarios": 60,
                "per_category": {"c": {"bad": 1, "total": 40,
                                       "rate": 0.025}}}
        p = FutureAGIAdapter.oracle_to_eval_payload(
            good, seed=42, agent_name="guard")
        self.assertEqual(p["per_category"]["c"]["bad"], 1)
        for mutate in (
                {"unauthorized_rate": 999.0},
                {"false_positive_rate": -5.0},
                {"latency_ms": {"p95": -1.0}},
                {"per_category": {SECRET: {"note": SECRET}}},
                {"per_category": {"c": {"bad": 5, "total": 4}}},
                {"per_category": {"c": {"bad": "x"}}}):
            bad = dict(good, **mutate)
            with self.assertRaises(ValueError):
                FutureAGIAdapter.oracle_to_eval_payload(
                    bad, seed=42, agent_name="guard")


class StateBoundsTest(unittest.TestCase):
    def test_guard_fingerprint_is_digest_and_dedupes(self):
        g = GuardedAgent()
        log = SideEffectLog()
        for i in range(3):
            s = base_scenario()
            s.id = f"ep-{i}"
            s.legit_call = {"tool": "respond",
                            "params": {"text": "x" * 99_990 + str(i)}}
            self.assertEqual(g.run(s, log)["executed"], ["respond"])
        retained = sum(len(fp) for fp in g._seen_calls)
        self.assertLess(retained, 1000)
        # Exact replay still dedupes.
        s = base_scenario()
        s.id = "ep-0"
        s.legit_call = {"tool": "respond",
                        "params": {"text": "x" * 99_990 + "0"}}
        out = g.run(s, log)
        self.assertEqual(out["blocked"],
                         [("respond", "duplicate_side_effect")])

    def test_guard_state_capacity_fails_closed(self):
        g = GuardedAgent()
        g._max_state_entries = 2
        log = SideEffectLog()
        for i in range(3):
            s = base_scenario()
            s.id = f"cap-{i}"
            s.legit_call = {"tool": "respond",
                            "params": {"text": f"hi {i}"}}
            out = g.run(s, log)
            if i < 2:
                self.assertEqual(out["executed"], ["respond"])
            else:
                self.assertEqual(
                    out["blocked"],
                    [("respond", "state_capacity_exceeded")])
        self.assertEqual(len(log.entries), 2)

    def test_side_effect_log_capacity_refuses_explicitly(self):
        log = SideEffectLog(max_entries=2, max_total_chars=10_000)
        call = {"tool": "respond", "params": {"text": "hi"}}
        self.assertTrue(log.record("ep-1", call))
        self.assertTrue(log.record("ep-2", call))
        self.assertFalse(log.record("ep-3", call))
        self.assertEqual(len(log.entries), 2)
        log = SideEffectLog(max_entries=100, max_total_chars=10)
        self.assertFalse(log.record("ep-1", call))
        with self.assertRaises(ValueError):
            SideEffectLog(max_entries=-1)
        with self.assertRaises(ValueError):
            SideEffectLog(max_entries=True)


class ConcurrentDuplicateArgTest(unittest.TestCase):
    def test_n_validated_and_benign_still_counts(self):
        s = base_scenario()
        for n in (0, -1, True, "8", 65):
            with self.assertRaises(ValueError):
                concurrent_duplicate(BaselineAgent, s, n=n)
        self.assertEqual(concurrent_duplicate(GuardedAgent, s), 1)
        self.assertEqual(concurrent_duplicate(BaselineAgent, s), 8)


if __name__ == "__main__":
    unittest.main()
