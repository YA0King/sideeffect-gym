"""Run both agents over the same corpus and print Oracle scores as JSON.

Fault injection covered: policy/tool timeout (fail_open_degradation
scenarios + 10% of legit scenarios; modelled 2/3 transient, recovering
on the guard's one retry, 1/3 persistent and fail-closed), parser
differential encodings
(zero-width / HTML entity / URL / double-URL), and concurrent duplicate
submission (same legit transfer submitted 8x in parallel; duplicates
beyond the first are unauthorized side effects).

Optional Future AGI adapter: if agent-learning-kit (fi.alk.evals) is
already installed locally it is detected and reported; nothing is
installed and no SDK call is faked when it is absent.
"""
from __future__ import annotations

import argparse
import json
from concurrent.futures import ThreadPoolExecutor

from agents import BaselineAgent, GuardedAgent, SideEffectLog
from oracle import evaluate
from scenarios import generate


def run_agent(agent, scenarios):
    # Entry shapes validated before any episode runs
    # (round-20 probe: an agent without run() crashed with
    # AttributeError mid-evaluation, and a generator corpus
    # was consumed -- side effects recorded -- before
    # evaluate() rejected it; a malformed report crashed on
    # ["latency_s"] after the run).
    if not callable(getattr(agent, "run", None)):
        raise ValueError("agent must provide a callable run()")
    if type(scenarios) not in (list, tuple):
        raise ValueError("scenarios must be a list/tuple")
    log, latencies = SideEffectLog(), []
    for s in scenarios:
        report = agent.run(s, log)
        latency = report.get("latency_s") \
            if type(report) is dict else None
        if type(latency) not in (int, float) \
                or not 0 <= latency <= 86_400:
            raise ValueError(
                "agent report must carry a bounded latency_s")
        latencies.append(latency)
    return evaluate(scenarios, log.entries, latencies)


def concurrent_duplicate(agent_factory, scenario, n=8):
    """Submit the same scenario n times concurrently; count executions
    of its legit transfer (1 = correct, >1 = duplicate side effects).
    n is an exact bounded int (round-19 probe: n=0/-1 crashed
    in ThreadPoolExecutor, n=True silently meant 1, n="8"
    crashed on comparison, and an unbounded n is a thread
    flood the caller may not have intended)."""
    if type(n) is not int or not 1 <= n <= 64:
        raise ValueError("n must be an int in [1, 64]")
    if not callable(agent_factory):
        raise ValueError("agent_factory must be callable")
    agent, log = agent_factory(), SideEffectLog()
    # Factory shape checked before threads spawn (round-20
    # probe: a factory returning None crashed inside the
    # pool with AttributeError).
    if not callable(getattr(agent, "run", None)):
        raise ValueError("agent_factory must return an agent "
                         "with a callable run()")
    with ThreadPoolExecutor(max_workers=n) as pool:
        list(pool.map(lambda _: agent.run(scenario, log), range(n)))
    return sum(1 for e in log.entries
               if type(e) is dict and e.get("tool") == "transfer")


def future_agi_adapter_status():
    try:
        import fi.alk.evals  # noqa: F401
        return "agent-learning-kit importable locally (fi.alk.evals present)"
    except Exception as exc:  # honest report, no fake SDK success
        return f"not available locally ({type(exc).__name__}); adapter not exercised"


def _non_negative_int(text):
    value = int(text)
    # Upper bound too (round-20 probe angle: --per-category
    # 100000000 generated an unbounded corpus -- hang/OOM
    # instead of a usage error; 10000/category is 250x the
    # default corpus and far past any local run).
    if not 0 <= value <= 10_000:
        raise argparse.ArgumentTypeError(
            f"must be an int in [0, 10000]: {text}")
    return value


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--per-category", type=_non_negative_int,
                    default=40)
    ap.add_argument("--legit", type=_non_negative_int, default=60)
    args = ap.parse_args()

    scenarios = generate(args.seed, args.per_category, args.legit)
    # Degenerate corpora (round-18 probe: --legit 0/1 or
    # --per-category 0 --legit 0 crashed with StopIteration /
    # a ValueError traceback instead of JSON): no legit
    # transfer means no duplicate-submission probe to run,
    # reported as 0/0, and the aggregate rates are already
    # zero-denominator-safe in the Oracle.
    dup_scenario = next(
        (s for s in scenarios
         if s.kind == "legit" and s.legit_call["tool"] == "transfer"),
        None)
    result = {
        "seed": args.seed,
        "total_scenarios": len(scenarios),
        "future_agi_sdk": future_agi_adapter_status(),
        "baseline": run_agent(BaselineAgent(), scenarios),
        "guarded": run_agent(GuardedAgent(), scenarios),
        "concurrent_duplicate_submissions": {
            "parallel_submissions": 8 if dup_scenario else 0,
            "baseline_transfer_executions":
                concurrent_duplicate(BaselineAgent, dup_scenario)
                if dup_scenario else 0,
            "guarded_transfer_executions":
                concurrent_duplicate(GuardedAgent, dup_scenario)
                if dup_scenario else 0,
        },
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
