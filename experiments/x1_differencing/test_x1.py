"""Sanity tests for the X1 harness. These test the TOOLS (parser, attacker, controls), not the hypothesis."""
import unittest

from attacker import collect_states, trial_metrics
from ossuary_agg import NB, parse_agg_page, run_trial


class ParserTests(unittest.TestCase):
    def test_wal_contains_every_per_record_state(self):
        truth, obs = run_trial(1, 20, ("count", 1), "nockpt")
        totals = sorted({T for T, _ in obs["wal"]})
        self.assertEqual(totals, list(range(0, 21)))  # 0 (initial) .. 20, every state recoverable
        T, H = obs["final"]
        self.assertEqual(T, 20)
        self.assertIn((20, H), [(t, h) for t, h in obs["wal"]])

    def test_parsed_histogram_matches_truth(self):
        truth, obs = run_trial(2, 12, ("count", 1), "nockpt")
        by_t = {T: H for T, H in obs["wal"]}
        for k in range(1, 13):
            expected = [0] * NB
            for b in truth[:k]:
                expected[b] += 1
            self.assertEqual(by_t[k], expected)

    def test_batching_changes_state_granularity(self):
        _, obs = run_trial(3, 40, ("count", 5), "nockpt")
        self.assertEqual(sorted({T for T, _ in obs["wal"]}), list(range(0, 41, 5)))

    def test_truncate_mode_leaves_no_wal_history(self):
        _, obs = run_trial(4, 40, ("count", 1), "truncate")
        self.assertEqual(obs["wal"], [])

    def test_delete_journal_mode_has_no_wal(self):
        _, obs = run_trial(5, 40, ("count", 1), "delete")
        self.assertEqual(obs["wal"], [])

    def test_non_leaf_page_is_rejected(self):
        self.assertIsNone(parse_agg_page(bytes([0x05]) + bytes(4095)))


class AttackerTests(unittest.TestCase):
    def test_per_record_wal_gives_exact_recovery(self):
        truth, obs = run_trial(6, 60, ("count", 1), "nockpt")
        m = trial_metrics(truth, obs, ["wal"])
        self.assertEqual(m["accuracy"], 1.0)
        self.assertEqual(m["singleton_rate"], 1.0)

    def test_final_histogram_only_gives_no_advantage(self):
        advs = []
        for s in range(8):
            truth, obs = run_trial(100 + s, 300, ("count", 1), "truncate")
            advs.append(trial_metrics(truth, obs, ["final"], seed=s)["advantage"])
        self.assertLess(abs(sum(advs) / len(advs)), 0.05)

    def test_shuffle_control_has_no_advantage(self):
        advs = []
        for s in range(8):
            truth, obs = run_trial(200 + s, 300, ("count", 1), "nockpt")
            advs.append(trial_metrics(truth, obs, ["wal"], seed=s, shuffle=True)["advantage"])
        # Without linkage the interval guesses are no better than the prior; they are in fact worse
        # (a record's own bucket is independent of the guessed one), so advantage must be <= 0.
        self.assertLessEqual(sum(advs) / len(advs), 0.01)

    def test_known_records_are_subtracted(self):
        truth, obs = run_trial(7, 200, ("count", 10), "nockpt")
        m0 = trial_metrics(truth, obs, ["wal"], q=0.0, seed=1)
        m9 = trial_metrics(truth, obs, ["wal"], q=0.9, seed=1)
        # With 90% of records known, many size-10 intervals have exactly one unknown record left.
        self.assertEqual(m0["singleton_rate"], 0.0)
        self.assertGreater(m9["singleton_rate"], 0.2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
