"""Asserts the outcome matrix predicted in README.md. A failure means the prediction was wrong."""
import unittest

from attacks import rewritable, run_all, setup

# (prevented, detected, rp_fooled) per design. None = not applicable. Entries marked 'derived' are implied by the
# README predictions but were not spelled out there.
E = {
    "A1 rewrite without the signer key": {"V1": (True, True, False), "V2": (True, True, False)},
    "A2 compromised signer rewrites from seq 5, shows a verifier": {"V1": (None, True, False), "V2": (None, True, False)},
    "A3 compromised signer submits the branch (split view)": {"V1": (False, True, True), "V2": (True, True, False)},
    "A4 restored signer: naive continuation": {"V1": (True, True, False), "V2": (True, True, False)},   # detected: derived
    "A4 restored signer: skip-ahead forgery": {"V1": (False, True, True), "V2": (True, True, False)},
    "A5b delete a non-transition tail record": {"V1": (None, False, False), "V2": (None, True, False)},
    "A6 fork during outage": {"V1": (None, True, False), "V2": (None, True, False)},
    "A7 conflicting submissions at one seq": {"V1": (True, True, False), "V2": (True, True, False)},
    "A8 witness restart, durable state": {"V1": (True, True, False), "V2": (True, True, False)},       # derived
    # CORRECTED after the first run: my original expectation said detected=True for both rows. 'detected' is defined
    # against the CURRENT witness, which after a loss or rollback only holds the fork. See detected_old below.
    "A8 witness state lost": {"V1": (False, False, True), "V2": (False, False, True)},
    "A8 witness rolled back to old backup": {"V1": (False, False, True), "V2": (False, False, True)},
}


class Matrix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = run_all()

    def test_outcomes(self):
        for name, per in E.items():
            for d, exp in per.items():
                r = self.res[name][d]
                self.assertEqual((r["prevented"], r["detected"], r["rp_fooled"]), exp, "%s | %s" % (name, d))

    def test_old_artifacts_detect_state_loss_and_rollback(self):
        for name in ("A8 witness state lost", "A8 witness rolled back to old backup"):
            for d in ("V1", "V2"):
                self.assertTrue(self.res[name][d]["detected_old"], "%s | %s" % (name, d))

    def test_v1_cosigned_fork_poisons_verification_of_the_honest_log(self):
        # not predicted: after a V1 witness cosigns a fork, the HONEST log fails verification too
        r = self.res["A3 compromised signer submits the branch (split view)"]["V1"]["notes"]
        self.assertIn("given the honest log: ['witnessed checkpoint 12 is beyond the log']", r)
        r2 = self.res["A3 compromised signer submits the branch (split view)"]["V2"]["notes"]
        self.assertIn("given the honest log: []", r2)

    def test_recovery(self):
        self.assertFalse(self.res["A4 restored signer: recovery of lost records"]["V1"]["recovered"])
        self.assertTrue(self.res["A4 restored signer: recovery of lost records"]["V2"]["recovered"])

    def test_catch_up(self):
        for d in ("V1", "V2"):
            self.assertTrue(self.res["A6 honest catch-up after outage"][d]["caught_up"])

    def test_fork_during_outage_timeline(self):
        for d in ("V1", "V2"):
            r = self.res["A6 fork during outage"][d]
            self.assertEqual(r["before"], (False, False))   # nothing detectable before a branch is witnessed
            self.assertEqual(r["after"], (False, True))     # afterwards the un-witnessed branch is flagged

    def test_unwitnessed_suffix_windows(self):
        self.assertEqual(rewritable(setup("V1", n=14, cadence=1)), 0)
        self.assertEqual(rewritable(setup("V1", n=14, cadence=5)), 4)
        self.assertEqual(rewritable(setup("V2", n=14)), 0)
        self.assertEqual(rewritable(setup("V2", n=14, outage_last=3)), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
