"""Integrity findings: tamper, rewrite, truncation, unwitnessed suffix, checkpoints, policy. (W-1, W-4, W-5, W-9 at verifier level.)"""
import copy

import pytest

from helpers import sample_policy_body
from scenario import Scenario, claim_for, codes
from wane.kernel.crypto import SigningKey
from wane.kernel.records import GENESIS, build_record, record_ref
from wane.witness.checkpoint import make_checkpoint
from wane.witness.client import LocalWitnessClient
from wane.witness.errors import WitnessUnavailable


def base(n=3):
    s = Scenario(); s.register()
    decs = []
    for i in range(1, n + 1):
        d = s.decision("a%d" % i, amount=100 * i, t=1000 + 10 * i); s.result(d); decs.append(d)
    return s, decs


def sev(r, code):
    return next(f["severity"] for f in r["integrity"]["findings"] if f["code"] == code)


def test_clean_run_has_no_integrity_findings():
    s, _ = base()
    r = s.run()
    assert r["integrity"]["findings"] == [] and not r["integrity"]["critical"]
    assert r["witness"]["heads"]["adapter"]["seq"] == 6


def test_tampering_with_a_local_record_is_critical_and_claims_come_from_the_witness_copy():
    s, _ = base()
    chains = s.local_chains()
    chains["adapter"][2]["body"]["amount"] = 1                                  # a2's decision, edited locally
    r = s.run(local_chains=chains)
    assert "CHAIN_INVALID" in codes(r) and sev(r, "CHAIN_INVALID") == "critical" and r["integrity"]["critical"]
    assert claim_for(r, "a2")["subject"]["amount"] == 200                       # the true, witnessed amount is what is evaluated


def test_deleting_the_last_local_records_is_detected_and_the_claims_still_appear():
    s, decs = base()
    chains = s.local_chains()
    chains["adapter"] = chains["adapter"][:-2]                                   # drop a3's decision and result
    r = s.run(local_chains=chains)
    assert "LOCAL_CHAIN_TRUNCATED" in codes(r) and sev(r, "LOCAL_CHAIN_TRUNCATED") == "critical"
    assert claim_for(r, "a3")["level2"]["status"] == "RECORDED"                  # recovered from the witness copy


def test_a_key_holder_rewriting_history_is_detected_against_the_witness_copy():
    s, _ = base()
    key = s.keys["adapter"]
    recs, prev = [], GENESIS
    for r in s.local_chains()["adapter"]:
        body = dict(r["body"])
        if r["kind"] == "request_decision" and body["action_id"] == "a2":
            body["amount"] = 5                                                    # the rewrite
        n = build_record(key, "adapter", r["seq"], prev, r["kind"], body, r["author_time"])
        recs.append(n); prev = n["record_hash"]
    chains = s.local_chains(); chains["adapter"] = recs                           # internally valid, correctly signed
    r = s.run(local_chains=chains)
    assert "WITNESS_MISMATCH" in codes(r) and sev(r, "WITNESS_MISMATCH") == "critical"
    assert claim_for(r, "a2")["subject"]["amount"] == 200


def test_unwitnessed_suffix_is_counted_with_a_writer_asserted_age():
    s, _ = base(2)
    d = s.decision("pending", t=1100, witnessed=False)
    chains = s.local_chains()
    r = s.run(local_chains=chains, local_enqueue_times={"adapter": {d["seq"]: 1100}}, now=1400)
    u = r["witness"]["unwitnessed_suffix"]["adapter"]
    assert u["count"] == 1 and u["oldest_local_enqueue_age"] == 300 and "writer-asserted" in u["note"] and "UNWITNESSED_SUFFIX" in codes(r)
    assert s.run()["witness"]["unwitnessed_suffix"]["adapter"]["oldest_local_enqueue_age"] is None     # no times supplied: not invented


def test_witness_unreachable_is_reported_and_nothing_is_called_witnessed():
    s, _ = base(1)

    class Down:
        def head(self, c): raise WitnessUnavailable("down")
        items = item = head
    r = s.run(witness=Down())
    assert "WITNESS_UNREACHABLE" in codes(r) and claim_for(r, "a1")["level2"]["status"] == "MISSING"


def test_forged_record_from_the_wrong_key_cuts_the_chain_and_is_critical():
    s, _ = base(1)
    chains = s.local_chains()
    forged = s.forge("adapter", "request_decision", copy.deepcopy(chains["adapter"][0]["body"]) | {"action_id": "evil", "idempotency_ref": "idem-evil",
                     "request_nonce": "rn-evil"}, SigningKey.generate())
    chains["adapter"].append(forged)
    r = s.run(local_chains=chains)
    assert "CHAIN_INVALID" in codes(r) and not any(c["subject"].get("action_id") == "evil" for c in r["claims"] if c.get("subject"))


def test_trust_root_mismatch_means_no_record_is_trusted():
    s, _ = base(1)
    other = Scenario()                                                            # a different set of keys
    r = s.run(trust_root=other.trust, signed_policy=other.signed_policy)
    assert "CHAIN_INVALID" in codes(r) and r["summary"]["claims_total"] == 0


def test_tampered_or_wrongly_signed_policy_is_critical_and_level_1_cannot_pass():
    s, _ = base(1)
    sp = copy.deepcopy(s.signed_policy); sp["policy"]["levels"][0]["limits"]["spend_cap"] = 10**9
    r = s.run(signed_policy=sp)
    assert "POLICY_INVALID" in codes(r) and r["policy"]["status"] == "INVALID"
    assert all(c["level1"]["status"] != "PASS" for c in r["claims"])


# ---------------------------------------------------------------- trusted checkpoints (W-9 at verifier level)
def test_checkpoint_states_in_the_report():
    s, _ = base()
    r0 = s.run()
    assert r0["witness"]["checkpoints"]["adapter"]["status"] == "NOT SUPPLIED"        # explicit, not silently fine
    cp = make_checkpoint(LocalWitnessClient(s.store), "adapter", saved_time=1100)
    assert s.run(checkpoints={"adapter": cp})["witness"]["checkpoints"]["adapter"]["status"] == "CONSISTENT"


def test_witness_rollback_past_a_checkpoint_is_critical_in_the_report():
    s, _ = base()
    cp = make_checkpoint(LocalWitnessClient(s.store), "adapter", saved_time=1100)    # at adapter seq 6
    s.store._cx.execute("DELETE FROM records WHERE chain_id='adapter' AND seq>2")      # the witness is rolled back
    r = s.run(checkpoints={"adapter": cp})
    assert "WITNESS_ROLLBACK" in codes(r) and r["witness"]["checkpoints"]["adapter"]["status"] == "WITNESS_ROLLBACK" and r["integrity"]["critical"]


def test_tampered_checkpoint_is_reported():
    s, _ = base()
    cp = make_checkpoint(LocalWitnessClient(s.store), "adapter", saved_time=1100)
    r = s.run(checkpoints={"adapter": dict(cp, seq=2)})
    assert "CHECKPOINT_TAMPERED" in codes(r)


def test_rollback_after_the_latest_checkpoint_is_not_detected_and_the_report_says_so_by_omission():
    """Documented limit: only rollback past a saved checkpoint is detectable."""
    s, _ = base()
    cp = make_checkpoint(LocalWitnessClient(s.store), "adapter", saved_time=1100)
    s.decision("later", t=1200)
    s.store._cx.execute("DELETE FROM records WHERE chain_id='adapter' AND seq>6")       # back to the checkpointed head
    r = s.run(checkpoints={"adapter": cp}, local_chains={c: w.records()[:6] if c == "adapter" else w.records() for c, w in s.writers.items()})
    assert "WITNESS_ROLLBACK" not in codes(r)
