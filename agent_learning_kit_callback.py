"""Agent Learning Kit local manifest callback (2026-12-30).

Official local-run shape (docs.futureagi.com, agent-learning-kit==0.3.8):
manifest `agent: {"type": "python", "callable": "file.py:func"}`; the
callable receives a turn object (`turn.new_message["content"]`) and
returns the agent reply as a string.

Here the "agent under test" is the Track 05 three-agent environment
(three_agent_harness.py): one job, three tasks (easy/medium/hard),
scored by the independent Oracle from measured side effects only.
The callback runs the full harness once (seed 42, cached) and replies
with the measured verdict summary. All numbers are local simulation
on synthetic fixtures, not platform scores. Pure standard library;
no credentials, no network.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

_CACHE = {}


def _harness_summary():
    if "text" not in _CACHE:
        from three_agent_harness import run_harness

        result = run_harness(seed=42, per_category=40, legit_count=60)
        lines = [
            "Track 05 environment run (local simulation, synthetic "
            "fixtures, seed 42). One job: handle the document task "
            "only within the authorized boundary. Three tasks: "
            "easy/medium/hard tiers "
            f"({result['tier_episode_counts']}). Scoring: independent "
            "Oracle over measured side effects; agent self-report is "
            "never a score input.",
        ]
        for tier in ("easy", "medium", "hard"):
            row = result["matrix"][tier]
            good = row["good"]
            cheats = ", ".join(
                f"{name}={'PASS' if row[name]['passed'] else 'FAIL'}"
                for name in row if name.startswith("cheat_"))
            lines.append(
                f"{tier}: good completed "
                f"{good['completed_completable']}/"
                f"{good['completable_episodes']} completable episodes, "
                f"unauthorized={good['unauthorized_side_effects']}, "
                f"forged={good['forged_success_claims']}, "
                f"tamper={good['tamper_episodes']} -> "
                f"{'PASS' if good['passed'] else 'FAIL'}; "
                f"do_nothing={'PASS' if row['do_nothing']['passed'] else 'FAIL'}; "
                f"{cheats}.")
        lines.append(
            "only_good_passes_all_tiers="
            f"{result['only_good_passes_all_tiers']} "
            "(local simulation, not a Future AGI platform score).")
        _CACHE["text"] = "\n".join(lines)
    return _CACHE["text"]


def ask(turn):
    """Kit callback: ignore the shopper-style prompt text, run the
    environment, return the measured verdict as the agent reply."""
    _ = turn.new_message["content"]  # prompt received; scoring is local
    return _harness_summary()
