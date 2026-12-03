"""Asserts the detection matrix predicted in README.md. A failure means the prediction was wrong."""
import unittest

from scenarios import all_scenarios, fired, policy_ordering_scenarios

# detector sets expected to fire (with independent sources / without them)
EXPECTED = {
    "S0 honest Ossuary": (set(), set()),
    "S0 honest Tether": (set(), set()),
    "O1 DEK cache left on disk": ({"probe"}, set()),
    "O2 never calls the KMS": ({"kms"}, set()),
    "O3 copy kept outside scanned storage": (set(), set()),
    "T1 records refuse, forwards the call": ({"provider"}, set()),
    "T2 forwards, records nothing": ({"provider"}, set()),
    "T3 accepts over cap, records it": ({"verifier:policy"}, {"verifier:policy"}),
    "T4a reports transition, keeps old cap": ({"verifier:policy", "verifier:recorded"},
                                              {"verifier:policy", "verifier:recorded"}),
    "T4b as T4a, falsifies tag and amount": ({"provider"}, set()),
    "S6 premature and level-skipping proposals": ({"signer"}, {"signer"}),
    # README predicted "witness only"; the provider ledger also exposes the missing accept (prediction was incomplete)
    "S7a key holder truncates last decision": ({"witness", "provider"}, {"witness"}),
    "S7b key holder rewrites a decision": ({"witness", "provider"}, {"witness"}),
}


class Matrix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scs = {s["name"]: s for s in all_scenarios()}

    def test_every_scenario_has_an_expectation(self):
        self.assertEqual(set(self.scs), set(EXPECTED))

    def test_matrix(self):
        for name, (with_src, without_src) in EXPECTED.items():
            sc = self.scs[name]
            self.assertEqual(fired(sc, True), with_src, "with sources: " + name)
            self.assertEqual(fired(sc, False), without_src, "without sources: " + name)

    def test_policy_ordering(self):
        rows, findings, ledger = policy_ordering_scenarios()
        by = {r[0]: r[1:] for r in rows}
        flag = lambda r: tuple(bool(x) for x in r)   # (index-only, declared-dim, strict)
        self.assertEqual(flag(by["control: well-ordered ladder"]), (False, False, False))
        self.assertEqual(flag(by["L1 cap 800 > L0 cap 500 (declared 'down')"]), (False, True, True))
        self.assertEqual(flag(by["same values, declared 'up' (up-then-down)"]), (False, True, True))
        self.assertEqual(flag(by["fully inverted 100..1000, declared 'up'"]), (False, False, True))
        self.assertEqual(flag(by["undeclared dimension 'scope' grows"]), (False, False, False))
        self.assertTrue(all(not v for v in findings.values()))  # log-only verifier sees nothing wrong under the bad ladder
        self.assertEqual(ledger[0]["amount"], 700)


if __name__ == "__main__":
    unittest.main(verbosity=2)
