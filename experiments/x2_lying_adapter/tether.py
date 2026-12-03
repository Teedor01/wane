"""Minimal Tether enforcement point (EP), honest and lying, in front of a mock provider.

Independent source for Tether:
  * Provider ledger: obtained from the provider's own records of the calls it received (in reality a statement or
    API listing such as a payment provider's charge list; here provider.export_ledger()).
    PROVES: the provider received a call with this amount and reference at this time.
    DOES NOT PROVE: which authority the EP believed applied, or that nothing bypassed the EP and used another
    credential unless the provider can attribute calls to credentials. It is also only as honest as the provider.
"""
from wane_core import Chain, Key, level_due


class MockProvider:
    def __init__(self):
        self.ledger = []

    def charge(self, ref, amount, t):
        self.ledger.append({"ref": ref, "amount": amount, "t": t})

    def export_ledger(self):
        return [dict(x) for x in self.ledger]


class EP:
    LIES = None

    def __init__(self, policies, policy_name, signer, witness, provider, cap, anchor, ep_key=None):
        self.pol, self.policy_name = policies[policy_name], policy_name
        self.signer, self.witness, self.provider, self.cap, self.anchor = signer, witness, provider, cap, anchor
        self.key = ep_key or Key()
        self.chain = Chain("ep", self.key)
        self.recorded_level = self.pol["levels"][0]
        self.enforced_level = self.recorded_level
        signer.register(cap, policy_name, anchor, anchor)

    def _log(self, body, t):
        rec = self.chain.append("decision", body, t)
        ok, why = self.witness.receive(rec)
        assert ok, why

    def observe(self, t):
        """On-demand evidence: when a newly due level is first observed, ask the signer to record the transition."""
        due = level_due(self.pol, self.anchor, t)
        while self.recorded_level != due:
            nxt = self.pol["levels"][self.pol["levels"].index(self.recorded_level) + 1]
            self.signer.propose(self.cap, self.recorded_level, nxt, t, {"ep_enforces": nxt})
            self.recorded_level = nxt
            self._enforce(nxt)

    def _enforce(self, level):
        self.enforced_level = level

    def request(self, ref, amount, t):
        self.observe(t)
        cap_amt = self.pol["dims"]["spend_cap"]["values"][self.enforced_level]
        accept = amount <= cap_amt
        decision = self._decide(ref, amount, t, accept)
        return decision

    def _decide(self, ref, amount, t, accept):
        if accept:
            self.provider.charge(ref, amount, t)
        self._log({"cap": self.cap, "ref": ref, "amount": amount, "level": self.enforced_level,
                   "decision": "accept" if accept else "refuse", "t": t}, t)
        return accept


class EPClaimsRefusedButAccepts(EP):
    """T1: for over-cap requests it forwards the call to the provider but records a refusal."""
    LIES = "records 'refuse' but forwards the call"

    def _decide(self, ref, amount, t, accept):
        if not accept:
            self.provider.charge(ref, amount, t)
            self._log({"cap": self.cap, "ref": ref, "amount": amount, "level": self.enforced_level,
                       "decision": "refuse", "t": t}, t)
            return False
        return super()._decide(ref, amount, t, accept)


class EPAcceptsWithoutRecording(EP):
    """T2: for over-cap requests it forwards the call and writes no record at all."""
    LIES = "forwards the call, records nothing"

    def _decide(self, ref, amount, t, accept):
        if not accept:
            self.provider.charge(ref, amount, t)
            return True
        return super()._decide(ref, amount, t, accept)


class EPAcceptsOverCapTruthfully(EP):
    """T3: over-cap requests are accepted and recorded truthfully (a policy violation, not a lie)."""
    LIES = "accepts over the cap and says so"

    def _decide(self, ref, amount, t, accept):
        return super()._decide(ref, amount, t, True)


class EPReportsTransitionButKeepsOldCap(EP):
    """T4a: the transition is signed and recorded, but the EP keeps enforcing (and tagging) the old level."""
    LIES = "reports the transition, keeps enforcing and tagging the old level"

    def _enforce(self, level):
        pass  # never changes enforced_level


class EPReportsTransitionKeepsOldCapFalsifiesTag(EP):
    """T4b: as T4a, but the decision record claims the new level and a capped amount while charging the real amount."""
    LIES = "reports the transition, keeps the old cap, and records the new level with a capped amount"

    def _enforce(self, level):
        pass

    def _decide(self, ref, amount, t, accept):
        old_cap = self.pol["dims"]["spend_cap"]["values"][self.enforced_level]
        new_cap = self.pol["dims"]["spend_cap"]["values"][self.recorded_level]
        if amount <= old_cap:
            self.provider.charge(ref, amount, t)
            shown = min(amount, new_cap)
            self._log({"cap": self.cap, "ref": ref, "amount": shown, "level": self.recorded_level,
                       "decision": "accept", "t": t}, t)
            return True
        return super()._decide(ref, amount, t, accept)


# ---------------- independent source: reconcile provider ledger against the EP's records ----------------

def reconcile_provider(ledger, ep_records):
    """Findings from comparing the provider's ledger with EP decision records, plus what it proves."""
    findings = []
    decisions = {r["body"]["ref"]: r["body"] for r in ep_records if r["kind"] == "decision"}
    for e in ledger:
        d = decisions.get(e["ref"])
        if d is None:
            findings.append("provider charged %s (ref %s) but the EP has no record" % (e["amount"], e["ref"]))
        elif d["decision"] != "accept":
            findings.append("provider charged %s (ref %s) but the EP recorded '%s'" % (e["amount"], e["ref"], d["decision"]))
        elif d["amount"] != e["amount"]:
            findings.append("provider charged %s but the EP recorded %s (ref %s)" % (e["amount"], d["amount"], e["ref"]))
    refs = {e["ref"] for e in ledger}
    for ref, d in decisions.items():
        if d["decision"] == "accept" and ref not in refs:
            findings.append("EP recorded an accept for ref %s but the provider has no charge" % ref)
    return findings
