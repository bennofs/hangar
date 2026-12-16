import unittest

from lifecycle_model import FAULTS, State, Violation, check, events, progress, safety, settled


class LifecycleTest(unittest.TestCase):
    def follow(self, *actions):
        state = State()
        for action in actions:
            choices = dict(events(state, None))
            self.assertIn(action, choices)
            state = choices[action]
            self.assertIsNone(safety(state))
        return state

    def test_graph(self):
        counts = check()
        # Two saved VMs, optionally a third. With a loan, donor must be stopped.
        # 2^2 + 1*2 + 2^3 + 2*4 distinct settled configurations.
        self.assertEqual(counts["settled"], 22)
        self.assertGreater(counts["edges"], counts["states"])

    def test_crashes_during_create_and_recovery(self):
        s = self.follow(
            "create new", "commit pending new", "configure network new",
            "submit start new", "broker crash", "restart broker",
            "broker crash", "systemd starts new", "restart broker",
            "submit stop new", "broker crash", "restart broker",
            "systemd releases new", "remove network new", "discard pending new",
            "broker crash", "restart broker", "collect new disk",
            "finish cleanup new", "finish cleanup peer", "finish cleanup donor",
        )
        self.assertEqual(s, State())

    def test_shutdown_survives_adoption(self):
        s = self.follow(
            "attach donor to peer", "start peer", "configure network peer",
            "submit start peer", "systemd starts peer", "commit running peer",
            "shutdown peer", "broker crash", "restart broker", "finish cleanup new",
            "adopt peer", "guest peer exits", "finish cleanup donor",
            "observe peer exit", "submit stop peer", "systemd releases peer",
            "remove network peer", "finish cleanup peer",
        )
        self.assertEqual(s, State().change(1, attached=True))
        self.assertFalse(list(progress(s, None)))
        self.assertIsNone(settled(s, None))
        self.assertNotIn("start donor", dict(events(s, None)))

    def test_negative_controls(self):
        expected = {
            "late-start": "orphaned unit after disk collection",
            "late-stop": "missing runtime",
            "forget-id": "lost VM or disk identity",
            "keep-uid": "stopped with VMM UID",
            "double-attach": "multiple receivers",
            "boot-donor": "donor in use while lent",
            "leak-network": "orphaned unit or network",
            "block-restart": "cannot restart with saved disk",
            "skip-gc": "abandoned creation",
            "retry-forever": "progress cycle",
        }
        self.assertCountEqual(expected, FAULTS)
        for fault, reason in expected.items():
            with self.subTest(fault=fault):
                with self.assertRaisesRegex(Violation, reason) as caught:
                    check(fault)
                state = State()
                for action, after in caught.exception.trace:
                    self.assertIn((action, after), list(events(state, fault)))
                    state = after
                if fault == "late-start":
                    self.assertRegex(str(caught.exception),
                                     r"(?s)broker crash.*restart broker.*collect new disk.*systemd starts new")


if __name__ == "__main__":
    unittest.main()
