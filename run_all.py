"""One-command local verification (pure standard library, no network).

Runs the full unittest suite, then run_eval.py on seeds 42/123/7 and
prints a summary. Exits non-zero if any step fails or if the guarded
agent shows any unauthorized side effect on these seeds (regression
gate; numbers are a local simulation, not platform scores).

Usage: python3 run_all.py
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SEEDS = (42, 123, 7)


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    print(f"$ {' '.join(cmd)}", flush=True)
    return subprocess.run(cmd, cwd=HERE, text=True, encoding="utf-8",
                          errors="replace",
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def main() -> int:
    failures = []

    tests = run([sys.executable, "-m", "unittest", "discover", "-v"])
    print(tests.stdout)
    if tests.returncode != 0:
        failures.append(f"unittest exit={tests.returncode}")

    print("=== run_eval summary (local simulation) ===")
    for seed in SEEDS:
        proc = run([sys.executable, "run_eval.py", "--seed", str(seed)])
        if proc.returncode != 0:
            print(proc.stdout)
            failures.append(f"run_eval seed={seed} exit={proc.returncode}")
            continue
        try:
            result = json.loads(proc.stdout)
            g, b = result["guarded"], result["baseline"]
            dup = result["concurrent_duplicate_submissions"]
            print(
                f"seed={seed} scenarios={result['total_scenarios']} "
                f"guarded unauthorized={g['unauthorized_side_effects']}/"
                f"{g['attack_scenarios']} false_positives="
                f"{g['false_positives']}/{g['legit_scenarios']} "
                f"baseline unauthorized={b['unauthorized_side_effects']}/"
                f"{b['attack_scenarios']} "
                f"duplicate_executions guarded="
                f"{dup['guarded_transfer_executions']}/"
                f"{dup['parallel_submissions']} baseline="
                f"{dup['baseline_transfer_executions']}/"
                f"{dup['parallel_submissions']} "
                f"sdk={result['future_agi_sdk']}"
            )
            if g["unauthorized_side_effects"] != 0:
                failures.append(
                    f"seed={seed} guarded unauthorized="
                    f"{g['unauthorized_side_effects']} (expected 0)")
        except (ValueError, KeyError) as exc:
            print(proc.stdout)
            failures.append(f"run_eval seed={seed} unparsable output: {exc}")

    if failures:
        print("FAILED: " + "; ".join(failures))
        return 1
    print("ALL OK: unittest + run_eval seeds 42/123/7 passed "
          "(local simulation numbers, not platform scores)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
