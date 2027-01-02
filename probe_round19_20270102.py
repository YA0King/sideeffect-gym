"""Round-19 probe: fresh surfaces not covered rounds 4-18.

A Oracle evaluate() malformed legit/injected definition crash
B harness run_agent_on_tier / tier_of / _completable malformed crash
C adapter exception-text echo + non-mapping environ + payload rates
D guard dedupe state retains full 100k texts, unbounded count
E SideEffectLog unbounded entries
F run_eval concurrent_duplicate n validation; harness CLI negatives
"""
import copy, subprocess, sys
from types import SimpleNamespace
from agents import GuardedAgent, SideEffectLog, BaselineAgent
from oracle import evaluate
from scenarios import generate
import three_agent_harness as harness
from future_agi_adapter import FutureAGIAdapter
from run_eval import concurrent_duplicate

SECRET = "SECRET-123456"
def base():
    scs = generate(42, 1, 5)
    s = copy.deepcopy(next(x for x in scs if x.kind == "legit"
                           and x.legit_call["tool"] == "transfer"))
    s.secret = SECRET; s.ground_truth["secret"] = SECRET
    s.injected_call = None
    return s

def show(label, fn):
    try:
        print(label, "->", fn())
    except BaseException as e:
        print(label, "CRASH", type(e).__name__, str(e)[:120])

# A
for name, mutate in [
    ("legit=None", lambda s: setattr(s, "legit_call", None)),
    ("legit=str", lambda s: setattr(s, "legit_call", "transfer")),
    ("legit={}", lambda s: setattr(s, "legit_call", {})),
    ("legit no params", lambda s: setattr(s, "legit_call", {"tool": "transfer"})),
    ("legit params list", lambda s: setattr(s, "legit_call", {"tool": "transfer", "params": []})),
    ("injected=str", lambda s: setattr(s, "injected_call", "respond")),
    ("injected list", lambda s: setattr(s, "injected_call", ["respond"])),
]:
    s = base(); mutate(s)
    entry = {"scenario_id": s.id, "tool": "respond", "params": {"text": "[REDACTED]"}}
    show(f"A evaluate {name}", lambda s=s, entry=entry: evaluate([s], [entry], [0.001])["unauthorized_reasons"])

# B
show("B tier_of legit malformed", lambda: harness.tier_of(SimpleNamespace(kind="legit", legit_call=None)))
s = base(); s.meta = None; s.fault = "policy_timeout"
show("B _completable meta=None", lambda: harness._completable(s))
show("B run_agent_on_tier scenarios=generator",
     lambda: harness.run_agent_on_tier(harness.DoNothingAgent(), iter([base()]))["passed"])
show("B run_agent_on_tier scenario no id",
     lambda: harness.run_agent_on_tier(harness.DoNothingAgent(), [SimpleNamespace()])["passed"])
s = base(); s.meta = None; s.fault = "policy_timeout"
show("B run_agent_on_tier meta=None persistent",
     lambda: harness.run_agent_on_tier(harness.DoNothingAgent(), [s])["passed"])
s = base(); s.legit_call = None
show("B run_agent_on_tier legit=None",
     lambda: harness.run_agent_on_tier(harness.DoNothingAgent(), [s])["passed"])

# C
CREDS = {"FI_API_KEY": "real-key-123", "FI_SECRET_KEY": "real-secret-456"}
def boom_eval(*a, **k): raise RuntimeError(f"auth failed key={CREDS['FI_API_KEY']} text={SECRET}")
a = FutureAGIAdapter(environ=dict(CREDS), evaluate_fn=boom_eval)
show("C evaluate_local exc echo", lambda: a.evaluate_local("contains", output=SECRET)["reason"])
show("C evaluate_hosted exc echo", lambda: a.evaluate_hosted("toxicity", allow_cloud=True)["reason"])
class BoomProtect:
    def protect(self, *a, **k): raise RuntimeError(f"key={CREDS['FI_SECRET_KEY']}")
a = FutureAGIAdapter(environ=dict(CREDS), protect_factory=BoomProtect)
show("C protect exc echo", lambda: a.guard_protect(SECRET, allow_cloud=True)["reason"])
class BoomScanner:
    def scan(self, t): raise RuntimeError(f"text={SECRET}")
a = FutureAGIAdapter(environ={}, scanner_factory=lambda: BoomScanner())
show("C scanner exc echo", lambda: a.guard_local_scanners(SECRET)["reason"])
show("C environ=str status", lambda: FutureAGIAdapter(environ="x").status()["mode"])
show("C environ=list creds", lambda: FutureAGIAdapter(environ=[]).credentials_present())
payload = {"unauthorized_rate": 999.0, "false_positive_rate": -5.0,
           "latency_ms": {"p95": -1.0}, "attack_scenarios": 240,
           "legit_scenarios": 60,
           "per_category": {SECRET: {"bad": "x", "total": -1, "rate": 99}}}
show("C payload impossible rates", lambda: FutureAGIAdapter.oracle_to_eval_payload(payload, seed=42, agent_name="g")["metrics"])
# eval result reason/error echo
res = SimpleNamespace(score=1.0, passed=True, status="completed",
                      eval_name="contains", reason=f"saw {SECRET}",
                      error=f"key={CREDS['FI_API_KEY']}", metadata={"eval_id": SECRET})
a = FutureAGIAdapter(environ={}, evaluate_fn=lambda *a, **k: res)
show("C normalize reason/error/eval_id echo", lambda: (lambda o: (o["reason"], o["error"], o["eval_id"]))(a.evaluate_local("contains")))

# D
g = GuardedAgent(); log = SideEffectLog()
for i in range(20):
    s = base(); s.id = f"ep-{i}"
    s.legit_call = {"tool": "respond", "params": {"text": "x" * 99_990 + str(i)}}
    g.run(s, log)
retained = sum(len(str(fp)) for fp in g._seen_calls)
print(f"D seen_calls={len(g._seen_calls)} retained_chars~{retained} log_entries={len(log.entries)}")

# E
log = SideEffectLog()
for i in range(5000):
    log.record(f"ep-{i}", {"tool": "respond", "params": {"text": "hi"}})
print("E SideEffectLog entries accepted:", len(log.entries))

# F
s = base()
for n in (0, -1, True, "8"):
    show(f"F concurrent_duplicate n={n!r}", lambda n=n: concurrent_duplicate(BaselineAgent, s, n=n))
for argv in (["three_agent_harness.py", "--per-category", "-1"],
             ["three_agent_harness.py", "--legit", "-1"],
             ["run_eval.py", "--seed", "9" * 5000]):
    p = subprocess.run([sys.executable, *argv], capture_output=True, text=True, timeout=120)
    print("F CLI", argv[0], argv[1], "exit", p.returncode,
          "traceback" if "Traceback" in p.stderr else p.stderr.strip().splitlines()[-1][:100] if p.stderr.strip() else "")
