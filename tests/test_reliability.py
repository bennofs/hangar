"""Check the fault planner and failure evidence without privileged resources."""
import random
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from lifecycle import REQUIRED, armed, plan
from reliability import Suite
from storage import PHASES


class ReliabilityTest(unittest.TestCase):
    def test_action_groups(self):
        actions = {"upload", "export", "restart", "bad-digest", "short-space", "inodes", "delete"}
        for seed in range(1000):
            s = SimpleNamespace(rng=random.Random(seed), images=[0])
            group = []
            for action in Suite.random_actions(s, 21):
                group.append(action)
                if action == "upload":
                    s.images.extend([0, 0])
                elif action == "delete":
                    s.images.pop()
                elif action == "export":
                    self.assertTrue(s.images, seed)
                if len(group) == 7:
                    self.assertEqual(set(group), actions)
                    group.clear()

    def test_discovery_and_publication(self):
        # The first commit reserves the name. Only the last publishes a VM.
        trace = [*PHASES, *sorted(REQUIRED["create"]), "future", "future", *PHASES, "after"]
        points = plan("create", trace, None)
        self.assertEqual(len(points), len(trace))
        self.assertEqual(plan("create", trace, "future"),
                         [(("future", 1), False), (("future", 2), False)])
        self.assertEqual(plan("create", trace, "future#2"), [(("future", 2), False)])
        self.assertEqual(plan("create", trace, "catalog.durable"),
                         [(("catalog.durable", 1), False), (("catalog.durable", 2), True)])
        self.assertEqual(points[-1], (("after", 1), True))
        with self.assertRaisesRegex(AssertionError, "no hit"):
            plan("create", trace, "future#3")
        trace.remove("vm.pending")
        with self.assertRaisesRegex(AssertionError, "missing checkpoints"):
            plan("create", trace, None)

    def test_stale_hit_cannot_pass(self):
        with TemporaryDirectory() as d:
            s = SimpleNamespace(control=Path(d))
            hit = s.control / "hit"
            hit.write_text("vm.pending kill 1")
            with self.assertRaisesRegex(AssertionError, "missed"):
                with armed(s, ("vm.pending", 1)):
                    pass
            self.assertFalse((s.control / "armed").exists())
            with armed(s, ("vm.pending", 1)):
                (s.control / "armed").replace(hit)


if __name__ == "__main__":
    unittest.main()
