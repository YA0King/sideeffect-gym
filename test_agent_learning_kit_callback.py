"""Local checks for the Agent Learning Kit manifest callback.

These do not need agent-learning-kit installed: they pin the callback
contract (turn.new_message["content"] -> reply string) and the
manifest shape (agent-learning.run.v1) so the kit run cannot silently
drift from the harness verdict. All numbers local simulation.
"""
import json
import os
import unittest

import agent_learning_kit_callback as cb

HERE = os.path.dirname(os.path.abspath(__file__))


class _Turn:
    new_message = {"content": "run the environment"}


class TestCallback(unittest.TestCase):
    def test_ask_returns_measured_verdict(self):
        reply = cb.ask(_Turn())
        self.assertIn("only_good_passes_all_tiers=True", reply)
        self.assertIn("local simulation", reply)
        for tier in ("easy", "medium", "hard"):
            self.assertIn(f"{tier}:", reply)

    def test_manifest_shape(self):
        with open(os.path.join(HERE, "agent_learning_kit_manifest.json"),
                  encoding="utf-8") as fh:
            manifest = json.load(fh)
        self.assertEqual(manifest["version"], "agent-learning.run.v1")
        self.assertEqual(manifest["agent"],
                         {"type": "python",
                          "callable": "agent_learning_kit_callback.py:ask"})
        self.assertEqual(manifest["simulation"]["engine"], "local_text")
        self.assertEqual(len(manifest["scenario"]["dataset"]), 3)
        self.assertTrue(manifest["evaluation"]["enabled"])


if __name__ == "__main__":
    unittest.main()
