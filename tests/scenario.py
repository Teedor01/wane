"""Scenario builder for verifier tests: real keys, real ChainWriters, a real WitnessStore. No mocked evidence."""
import copy

from helpers import sample_policy_body
from wane.kernel.canonical import canonical_bytes
from wane.kernel.crypto import SigningKey
from wane.kernel.evaluator import effective_anchor, level_due
from wane.kernel.policy import Policy, sign_policy
from wane.kernel.records import CHAIN_RULES, build_record, record_ref
from wane.kernel.snapshot import build_snapshot
from wane.kernel.trustroot import ROLES, TrustRoot
from wane.verifier import VerifierInput, verify_bundle
from wane.witness.client import LocalWitnessClient
from wane.witness.store import WitnessConfig, WitnessStore
from wane.witness.writer import ChainWriter

ROLE_OF = {"transitions": "signer", "adapter": "adapter", "observations": "observer"}


class Scenario:
    def __init__(self, tmp_path=None, deterministic=False, policy_body=None, memory=False):
        self.keys = {r: (SigningKey.from_private_bytes(bytes([i + 1]) * 32) if deterministic else SigningKey.generate()) for i, r in enumerate(ROLES)}
        self.trust = TrustRoot.build({r: k.public_bytes() for r, k in self.keys.items()})
        self.policy_body = copy.deepcopy(policy_body or sample_policy_body())
        self.signed_policy = sign_policy(self.policy_body, self.keys["policy_authority"])
        self.policy = Policy.from_body(self.policy_body)
        self.t = [1000]
        mem = memory or tmp_path is None
        self.store = WitnessStore(":memory:" if mem else str(tmp_path / "witness.sqlite"), self.trust, self.keys["witness"],
                                  WitnessConfig(min_free_bytes=0, rate_limit_per_window=10**9), clock=lambda: self.t[0], free_bytes=lambda: 10**12)
        self.client = LocalWitnessClient(self.store)
        self.writers = {c: ChainWriter(":memory:" if mem else str(tmp_path / (c + ".sqlite")), c, self.keys[ROLE_OF[c]], self.trust.resolve_key)
                        for c in CHAIN_RULES}
        self.n, self.entries, self.eff_anchor, self.regs = 0, [], {}, {}

    # ---- low level
    def append(self, chain, kind, body, t, witnessed=True):
        self.t[0] = t
        w = self.writers[chain]
        if witnessed:
            rec, _ = w.append_witnessed(kind, body, t, self.client, chain)
        else:
            rec = w.append_local_unwitnessed(kind, body, t)
        return rec

    # ---- transitions chain
    def register(self, cap="cap-1", anchor=1000, t=None, policy_hash=None, witnessed=True):
        self.eff_anchor[cap] = anchor
        return self.append("transitions", "register", {"capability_id": cap, "policy_hash": policy_hash or self.policy.policy_hash, "anchor": anchor,
                                                       "run_id": "run-1"}, t if t is not None else anchor, witnessed)

    def decay(self, cap, frm, to, t, anchor=None, due=None, effective=None):
        a = self.eff_anchor[cap] if anchor is None else anchor
        return self.append("transitions", "decay_transition", {"capability_id": cap, "from_level": frm, "to_level": to,
                           "due_time": a + self.policy.offset(to) if due is None else due, "effective_time": t if effective is None else effective}, t)

    def approval(self, cap, target, nonce, t, expiry=10**6, sign_ok=True):
        body = {"capability_id": cap, "target_level": target, "scope": "restore", "expiry": expiry, "approver_id": self.keys["approver"].key_id,
                "evidence_digest": "e" * 64, "nonce": nonce}
        sig = self.keys["approver" if sign_ok else "signer"].sign("approval", canonical_bytes(body))
        return self.append("transitions", "approval", dict(body, approver_signature=sig), t)

    def restoration(self, cap, frm, target, approval_rec, t):
        rec = self.append("transitions", "restoration", {"capability_id": cap, "from_level": frm, "target_level": target,
                          "approval_ref": record_ref(approval_rec), "effective_time": t}, t)
        self.eff_anchor[cap] = effective_anchor(self.policy, target, t)
        return rec

    # ---- adapter chain
    def decision(self, action_id=None, amount=100, cls="charge", decision="accept", t=1010, level=None, nonce=None, cap="cap-1", idem=None,
                 agent="k_agent", effective=None, mark=None, witnessed=True):
        self.n += 1
        action_id = action_id or "act-%d" % self.n
        eff = t if effective is None else effective
        lv = level or level_due(self.policy, self.eff_anchor[cap], eff)
        body = {"capability_id": cap, "action_id": action_id, "amount": amount, "action_class": cls, "decision": decision,
                "request_nonce": nonce or "rn-" + action_id, "effective_time": eff, "idempotency_ref": idem or "idem-" + action_id,
                "policy_level": lv, "agent_key_id": agent, "grant_id": "g-1", "clock_mark": eff if mark is None else mark, "reasons": []}
        return self.append("adapter", "request_decision", body, t, witnessed)

    def result(self, dec, amount=None, state="committed", t=None, ledger=True, witnessed=True):
        b = dec["body"]
        amt = b["amount"] if amount is None else amount
        t = t if t is not None else dec["author_time"] + 1
        if ledger:
            self.ledger(b["idempotency_ref"], amt, "committed" if state == "committed" else "failed", t)
        return self.append("adapter", "provider_result", {"action_id": b["action_id"], "idempotency_ref": b["idempotency_ref"],
                           "provider_operation_id": "op-%d" % len(self.entries) if state == "committed" else None, "result_state": state,
                           "amount": amt, "provider_cursor": len(self.entries)}, t, witnessed)

    def ledger(self, idem, amount, status="committed", t=1011):
        self.entries.append({"cursor": len(self.entries) + 1, "idempotency_ref": idem, "operation_id": "op-%d" % (len(self.entries) + 1),
                             "amount": amount, "status": status, "time": t})

    # ---- independent evidence
    def snapshot(self, created_time=None, complete=True):
        return build_snapshot(self.keys["provider_statement"], "mock-provider", self.entries, created_time or self.t[0] + 1,
                              None if complete else max(0, len(self.entries) - 1))

    def observation(self, claim, verdict="CORROBORATED", t=None, snap=None, observer_id=None, claim_hash=None, witnessed=True):
        ref = record_ref(claim)
        if claim_hash:
            ref = dict(ref, record_hash=claim_hash)
        body = {"claim_ref": ref, "observer_id": observer_id or self.keys["observer"].key_id, "source_type": "provider_ledger",
                "source_id": "mock-provider", "snapshot_cursor": len(self.entries), "window": {"start": 1000, "end": (t or self.t[0]) + 1},
                "verdict": verdict, "scope": "provider ledger entry for this idempotency reference",
                "proves": "the provider ledger holds an entry for this reference with this amount",
                "does_not_prove": "that no other credential was used", "input_digest": snap["digest"] if snap else "9" * 64}
        return self.append("observations", "observation", body, t if t is not None else self.t[0] + 2, witnessed)

    def forge(self, chain, kind, body, key, t=2000):
        """A record signed with an arbitrary key, linked after the local chain head. Never submitted to the witness."""
        w = self.writers[chain]
        seq, prev = w.head()
        return build_record(key, chain, seq + 1, prev, kind, body, t)

    # ---- running the verifier
    def local_chains(self):
        return {c: w.records() for c, w in self.writers.items()}

    def bundle(self, **over):
        d = dict(trust_root=self.trust, signed_policy=self.signed_policy, local_chains=self.local_chains(), witness=self.client, now=5000,
                 snapshots=[], run_id="run-1")
        d.update(over)
        return VerifierInput(**d)

    def run(self, **over):
        return verify_bundle(self.bundle(**over))


def claim_for(report, action_id):
    return next(c for c in report["claims"] if c.get("subject", {}).get("action_id") == action_id)


def codes(report):
    return sorted({f["code"] for f in report["integrity"]["findings"]})
