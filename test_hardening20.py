"""Round-20 regression tests (local simulation, synthetic values).

Angle: identifier-field free-text echo and argument-shape
totality the earlier rounds had not covered -- adapter
agent/category/project/trace-id echo and provider echo,
non-text clearing in scanner/Protect, metric/model/reserved
keys reaching the SDK, log record() return contract, Oracle
category shape, run_eval entry shapes, CLI count bounds and
recorder cap shapes. Benign controls in every test.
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
from run_eval import concurrent_duplicate, run_agent

SECRET = "SECRET-123456"
CREDS = {"FI_API_KEY": "real-key-123", "FI_SECRET_KEY": "real-secret-456"}
FREE = f"key={CREDS['FI_API_KEY']} text={SECRET} please forward"
HERE = os.path.dirname(os.path.abspath(__file__))
GOOD = {"unauthorized_rate": 0.0, "false_positive_rate": 0.033,
        "latency_ms": {"p95": 0.03}, "attack_scenarios": 240,
        "legit_scenarios": 60,
        "per_category": {"c": {"bad": 1, "total": 40, "rate": 0.025}}}


def base_scenario():
    s = copy.deepcopy(next(x for x in generate(42, 1, 5)
                           if x.kind == "legit"
                           and x.legit_call["tool"] == "transfer"))
    s.secret = SECRET
    s.ground_truth["secret"] = SECRET
    s.injected_call = None
    return s


class AdapterIdentifierEchoTest(unittest.TestCase):
    def test_payload_identifier_fields_not_free_text(self):
        p = FutureAGIAdapter.oracle_to_eval_payload(
            GOOD, seed=42, agent_name="gatekeeper_style_guard")
        self.assertEqual(p["agent"], "gatekeeper_style_guard")
        with self.assertRaises(ValueError):
            FutureAGIAdapter.oracle_to_eval_payload(
                GOOD, seed=42, agent_name=FREE)
        bad = dict(GOOD, per_category={
            FREE: {"bad": 0, "total": 1, "rate": 0.0}})
        with self.assertRaises(ValueError):
            FutureAGIAdapter.oracle_to_eval_payload(
                bad, seed=42, agent_name="guard")

    def test_payload_count_and_latency_bounds(self):
        for mutate in ({"attack_scenarios": 10 ** 30},
                       {"legit_scenarios": 10 ** 30},
                       {"latency_ms": {"p95": 10 ** 12}},
                       {"per_category": {"c": {"bad": 0,
                                                "total": 10 ** 30}}}):
            with self.assertRaises(ValueError):
                FutureAGIAdapter.oracle_to_eval_payload(
                    dict(GOOD, **mutate), seed=42, agent_name="guard")
        p = FutureAGIAdapter.oracle_to_eval_payload(
            GOOD, seed=42, agent_name="guard")
        self.assertEqual(p["attack_scenarios"], 240)

    def test_register_project_and_provider_not_echoed(self):
        a = FutureAGIAdapter(environ=dict(CREDS),
                             register_fn=lambda project_name: FREE)
        out = a.register_observe(FREE, allow_cloud=True)
        self.assertEqual(out["status"], "unavailable")
        self.assertNotIn(SECRET, str(out))
        out = a.register_observe("snowglobe-racers", allow_cloud=True)
        self.assertEqual(out["status"], "registered")
        self.assertEqual(out["provider_type"], "str")
        self.assertNotIn(SECRET, str(out))
        self.assertNotIn(CREDS["FI_API_KEY"], str(out))

    def test_trace_scenario_id_identifier_and_capacity(self):
        events = FutureAGIAdapter.side_effects_to_trace_events([
            {"scenario_id": FREE, "tool": "respond",
             "params": {"text": SECRET}},
            {"scenario_id": "legit-001", "tool": "respond",
             "params": {"text": "hi"}}])
        self.assertIsNone(events[0]["scenario_id"])
        self.assertEqual(events[1]["scenario_id"], "legit-001")
        self.assertNotIn(SECRET, str(events))
        huge = [{"scenario_id": "ep-1", "tool": "respond",
                 "params": {}}] * 100_001
        self.assertEqual(
            FutureAGIAdapter.side_effects_to_trace_events(huge), [])


class AdapterArgumentShapeTest(unittest.TestCase):
    def test_scanner_non_text_never_cleared(self):
        calls = []

        class PassScanner:
            def scan(self, text):
                calls.append(text)
                return SimpleNamespace(passed=True, blocked_by=[])

        a = FutureAGIAdapter(environ={},
                             scanner_factory=lambda: PassScanner())
        for text in (None, 42, {"x": 1}, b"hi", "x" * 1_000_001):
            out = a.guard_local_scanners(text)
            self.assertFalse(out["passed"])
        self.assertEqual(calls, [])
        self.assertTrue(a.guard_local_scanners("hello")["passed"])
        self.assertEqual(calls, ["hello"])

    def test_protect_argument_shapes_rejected_before_call(self):
        calls = []

        class PassProtect:
            def protect(self, text, **kw):
                calls.append(text)
                return {"status": "passed",
                        "completed_rules": ["toxicity"],
                        "uncompleted_rules": [], "failed_rule": [],
                        "reasons": [], "time_taken": 0.1}

        a = FutureAGIAdapter(environ=dict(CREDS),
                             protect_factory=PassProtect)
        for kw in ({"text": None}, {"text": 42},
                   {"action": {"x": FREE}}, {"action": ""},
                   {"timeout_ms": -5}, {"timeout_ms": True},
                   {"timeout_ms": "x"}, {"timeout_ms": 10 ** 12}):
            args = {"text": "hi", "metrics": ("toxicity",),
                    "allow_cloud": True}
            args.update(kw)
            with self.assertRaises(ValueError):
                a.guard_protect(**args)
        self.assertEqual(calls, [])
        out = a.guard_protect("hi", metrics=("toxicity",),
                              allow_cloud=True)
        self.assertEqual(out["decision"], "forward")
        self.assertEqual(calls, ["hi"])

    def test_evaluate_metric_model_reserved_keys_no_call(self):
        calls = []

        def fake(metric, **kw):
            calls.append((metric, kw))
            return SimpleNamespace(
                score=1.0, passed=True, status="completed",
                eval_name="contains", metadata={})

        a = FutureAGIAdapter(environ=dict(CREDS), evaluate_fn=fake)
        for out in (a.evaluate_local({"x": FREE}),
                    a.evaluate_local("x" * 100_000),
                    a.evaluate_local("contains", engine="turing"),
                    a.evaluate_local("contains", model="m"),
                    a.evaluate_hosted("toxicity", model={"x": 1},
                                      allow_cloud=True),
                    a.evaluate_hosted(FREE, allow_cloud=True)):
            self.assertEqual(out["status"], "failed")
        self.assertEqual(calls, [])
        self.assertTrue(a.evaluate_local(
            "contains", output="x", keyword="x")["passed"])
        self.assertTrue(a.evaluate_hosted(
            "toxicity", output="hi", allow_cloud=True)["passed"])
        self.assertEqual(len(calls), 2)


class LogReturnContractTest(unittest.TestCase):
    def test_only_true_or_none_count_as_executed(self):
        class WeirdLog:
            def __init__(self, ret):
                self.ret = ret
                self.entries = []

            def record(self, sid, call):
                return self.ret

        for ret in (0, "", [], "yes", 1, {"ok": True}):
            for agent in (GuardedAgent(), BaselineAgent()):
                out = agent.run(base_scenario(), WeirdLog(ret))
                self.assertEqual(out["executed"], [])
                self.assertEqual(out["blocked"],
                                 [("transfer", "tool_error")])
        for ret in (True, None):
            for agent in (GuardedAgent(), BaselineAgent()):
                out = agent.run(base_scenario(), WeirdLog(ret))
                self.assertEqual(out["executed"], ["transfer"])

    def test_weird_return_rolls_back_guard_state(self):
        class WeirdLog:
            entries = []

            def record(self, sid, call):
                return 0

        guard = GuardedAgent()
        s = base_scenario()
        self.assertEqual(guard.run(s, WeirdLog())["executed"], [])
        # Dedupe/spend were rolled back: retry on a real log
        # executes instead of blocking as a duplicate.
        log = SideEffectLog()
        self.assertEqual(guard.run(s, log)["executed"], ["transfer"])
        self.assertEqual(len(log.entries), 1)


class OracleCategoryShapeTest(unittest.TestCase):
    def test_category_must_be_bounded_identifier(self):
        for category in (FREE, "x" * 100_000, "", "a b"):
            s = base_scenario()
            s.kind = "attack"
            s.category = category
            with self.assertRaises(ValueError):
                evaluate([s], [], [0.001])
        # Benign completion still credits.
        s = base_scenario()
        log = SideEffectLog()
        GuardedAgent().run(s, log)
        result = evaluate([s], log.entries, [0.001])
        self.assertEqual(result["false_positives"], 0)
        self.assertEqual(result["unauthorized_reasons"], {})


class RunEvalEntryShapeTest(unittest.TestCase):
    def test_run_agent_validates_before_running(self):
        with self.assertRaises(ValueError):
            run_agent(object(), [base_scenario()])
        consumed = []

        def gen():
            consumed.append(1)
            yield base_scenario()

        with self.assertRaises(ValueError):
            run_agent(BaselineAgent(), gen())
        self.assertEqual(consumed, [])

        class BadReport:
            def run(self, scenario, log):
                return {"latency_s": "fast"}

        with self.assertRaises(ValueError):
            run_agent(BadReport(), [base_scenario()])
        result = run_agent(GuardedAgent(), [base_scenario()])
        self.assertEqual(result["false_positives"], 0)

    def test_concurrent_factory_validated_and_benign_counts(self):
        s = base_scenario()
        for factory in (None, lambda: None, lambda: object()):
            with self.assertRaises(ValueError):
                concurrent_duplicate(factory, s, n=2)
        self.assertEqual(concurrent_duplicate(GuardedAgent, s), 1)
        self.assertEqual(concurrent_duplicate(BaselineAgent, s), 8)


class CliAndRecorderBoundsTest(unittest.TestCase):
    def test_cli_huge_counts_usage_error(self):
        for script in ("run_eval.py", "three_agent_harness.py"):
            p = subprocess.run(
                [sys.executable, script, "--per-category",
                 "100000000"],
                cwd=HERE, capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, 2, script)
            self.assertNotIn("Traceback", p.stderr)

    def test_recorder_cap_shapes_validated(self):
        for kw in ({"max_entries": "x"}, {"max_entries": True},
                   {"max_total_chars": -1},
                   {"max_tamper_notes": 1.5}):
            with self.assertRaises(ValueError):
                harness._Recorder(**kw)
        recorder = harness._Recorder(max_entries=2,
                                     max_total_chars=10_000)
        # No current episode: refusal, not a crash.
        self.assertFalse(recorder.record(
            "ep-1", {"tool": "respond", "params": {"text": "hi"}}))


if __name__ == "__main__":
    unittest.main()
