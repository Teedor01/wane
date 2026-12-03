"""Evidence levels 1, 2 and 3, reported separately (architecture 8.2). Every scenario uses real signed, witnessed records."""
import copy

import pytest

from helpers import sample_policy_body
from scenario import Scenario, claim_for, codes
from wane.kernel.crypto import SigningKey


def L(c, n):
    return c["level%d" % n]["status"]


def rule(c, name):
    return next(r for r in c["level1"]["rules"] if r["rule"] == name)["result"]


# ---------------------------------------------------------------- level 1: policy compliance
def test_honest_accept_passes_level_1():
    s = Scenario(); s.register(); d = s.decision("a1", amount=500, t=1010); s.result(d)
    c = claim_for(s.run(), "a1")
    assert L(c, 1) == "PASS" and all(r["result"] == "PASS" for r in c["level1"]["rules"])


def test_accept_over_the_cap_of_the_level_due_fails_level_1_but_the_adapter_still_asserts_it():
    s = Scenario(); s.register(); d = s.decision("a1", amount=20000, t=1150); s.result(d)      # L1 cap is 10000
    c = claim_for(s.run(), "a1")
    assert L(c, 1) == "FAIL" and rule(c, "accepted-request-within-limits-of-the-level-due") == "FAIL"
    assert L(c, 2) == "RECORDED" and "adapter-asserted" in c["level2"]["reason"]            # the adapter's assertion is not upgraded
    assert L(c, 3) == "NOT INDEPENDENTLY OBSERVED"


def test_action_class_outside_the_level_set_fails():
    s = Scenario(); s.register(); s.result(s.decision("a1", amount=50, cls="refund", t=1150))
    assert L(claim_for(s.run(), "a1"), 1) == "FAIL"


def test_stale_level_tag_fails_even_when_the_amount_is_small():
    s = Scenario(); s.register(); s.result(s.decision("a1", amount=50, t=1150, level="L0"))   # schedule says L1
    assert rule(claim_for(s.run(), "a1"), "policy-level-tag-matches-schedule") == "FAIL"


def test_refusals_never_fail_the_cap_rules():
    s = Scenario(); s.register(); s.decision("r1", amount=10**9, decision="refuse", t=1250)
    c = claim_for(s.run(), "r1")
    assert L(c, 1) == "PASS" and L(c, 2) == "RECORDED"


def test_request_nonce_reuse_fails_the_second_decision_only():
    s = Scenario(); s.register()
    d1 = s.decision("a1", nonce="same", t=1010); s.result(d1)
    d2 = s.decision("a2", nonce="same", t=1020); s.result(d2)
    r = s.run()
    assert L(claim_for(r, "a1"), 1) == "PASS" and rule(claim_for(r, "a2"), "request-nonce-unique") == "FAIL"


def test_effective_time_regression_and_clock_mark_fail():
    s = Scenario(); s.register()
    s.result(s.decision("a1", t=1100, effective=1100))
    s.result(s.decision("a2", t=1101, effective=1050))                       # effective time moved backward
    s.result(s.decision("a3", t=1102, effective=1110, mark=1000))            # mark below the effective time
    r = s.run()
    assert rule(claim_for(r, "a2"), "effective-time-monotonic") == "FAIL"
    assert rule(claim_for(r, "a3"), "clock-mark-covers-effective-time") == "FAIL"


def test_decision_for_an_unregistered_capability_or_before_its_anchor_fails():
    s = Scenario(); s.register(anchor=1000)
    s.eff_anchor["cap-x"] = 1000
    s.decision("a1", cap="cap-x", t=1010)                                    # never registered
    s.decision("a2", t=900, effective=900)                                   # before the registered anchor
    r = s.run()
    assert rule(claim_for(r, "a1"), "capability-registered-at-effective-time") == "FAIL"
    assert rule(claim_for(r, "a2"), "capability-registered-at-effective-time") == "FAIL"


def ps(report, kind=None, status=None):
    return [p for p in report["policy_state"] if (kind is None or p["kind"] == kind) and (status is None or p["level1"]["status"] == status)]


def test_valid_decay_transition_passes():
    s = Scenario(); s.register(); s.decay("cap-1", "L0", "L1", t=1100); s.decay("cap-1", "L1", "L2", t=1250)     # second one is late
    assert len(ps(s.run(), "decay_transition", "PASS")) == 2


@pytest.mark.parametrize("kw", [dict(frm="L0", to="L2", t=1300), dict(frm="L0", to="L1", t=1099, due=1100), dict(frm="L1", to="L2", t=1300)])
def test_invalid_decay_transitions_fail(kw):
    s = Scenario(); s.register()
    s.decay("cap-1", kw["frm"], kw["to"], t=kw["t"], due=kw.get("due"), effective=kw["t"])
    assert ps(s.run(), "decay_transition", "FAIL")


def test_register_under_another_policy_or_twice_fails():
    s = Scenario(); s.register(policy_hash="0" * 64); s.register(cap="cap-1")
    assert len(ps(s.run(), "register", "FAIL")) == 2


def test_restoration_with_valid_approval_reanchors_the_schedule():
    s = Scenario(); s.register()
    s.decay("cap-1", "L0", "L1", t=1100); s.decay("cap-1", "L1", "L2", t=1200)
    ap = s.approval("cap-1", "L0", "n-1", t=1290); s.restoration("cap-1", "L2", "L0", ap, t=1300)
    s.result(s.decision("a1", amount=40000, t=1350))                         # above the L1 cap, within the restored L0 cap
    r = s.run()
    assert not ps(r, status="FAIL") and L(claim_for(r, "a1"), 1) == "PASS"
    s2 = Scenario(); s2.register(); s2.decay("cap-1", "L0", "L1", t=1100); s2.decay("cap-1", "L1", "L2", t=1200)
    ap2 = s2.approval("cap-1", "L0", "n-1", t=1290); s2.restoration("cap-1", "L2", "L0", ap2, t=1300)
    s2.result(s2.decision("a1", amount=40000, t=1350, level="L2"))           # stale tag after the restoration
    assert rule(claim_for(s2.run(), "a1"), "policy-level-tag-matches-schedule") == "FAIL"


def test_restoration_cannot_proceed_without_a_valid_approval():
    s = Scenario(); s.register(); s.decay("cap-1", "L0", "L1", t=1100)
    bad = s.approval("cap-1", "L0", "n-1", t=1190, sign_ok=False)             # not signed by the approver key
    s.restoration("cap-1", "L1", "L0", bad, t=1200)
    r = s.run()
    assert ps(r, "approval", "FAIL") and ps(r, "restoration", "FAIL")


def test_approval_nonce_reuse_and_double_consumption_fail():
    s = Scenario(); s.register(); s.decay("cap-1", "L0", "L1", t=1100); s.decay("cap-1", "L1", "L2", t=1200)
    a1 = s.approval("cap-1", "L1", "dup", t=1210); a2 = s.approval("cap-1", "L0", "dup", t=1211)
    s.restoration("cap-1", "L2", "L1", a1, t=1220)
    s.restoration("cap-1", "L1", "L0", a1, t=1230)                           # a1 used a second time
    r = s.run()
    assert any(rl["rule"] == "approval-nonce-unused" and rl["result"] == "FAIL" for p in ps(r, "approval") for rl in p["level1"]["rules"])
    assert any(rl["rule"] == "approval-consumed-once" and rl["result"] == "FAIL" for p in ps(r, "restoration") for rl in p["level1"]["rules"])


def test_restoration_above_the_ceiling_and_expired_approval_fail():
    body = sample_policy_body(); body["restoration_ceiling"] = "L1"
    s = Scenario(policy_body=body); s.register(); s.decay("cap-1", "L0", "L1", t=1100); s.decay("cap-1", "L1", "L2", t=1200)
    ap = s.approval("cap-1", "L0", "n-1", t=1210); s.restoration("cap-1", "L2", "L0", ap, t=1220)
    assert any(rl["rule"] == "restoration-within-ceiling-and-upward" and rl["result"] == "FAIL" for p in ps(s.run(), "restoration") for rl in p["level1"]["rules"])
    s2 = Scenario(); s2.register(); s2.decay("cap-1", "L0", "L1", t=1100); s2.decay("cap-1", "L1", "L2", t=1200)
    ap2 = s2.approval("cap-1", "L0", "n-1", t=1210, expiry=1215); s2.restoration("cap-1", "L2", "L0", ap2, t=1220)
    assert any(rl["rule"] == "approval-not-expired" and rl["result"] == "FAIL" for p in ps(s2.run(), "restoration") for rl in p["level1"]["rules"])


def test_decision_before_restoration_uses_the_decayed_level_not_the_restored_one():
    """D-05: restoration re-anchors the schedule at the restoration's effective_time.
    A decision whose effective_time is BEFORE that moment must be evaluated against the
    pre-restoration (decayed) anchor, not the new one.  Concretely: level L2 (spend_cap=0)
    is active at t=1250; a 50-cent accept recorded there must fail level 1 even though
    the capability is restored to L0 at t=1300."""
    s = Scenario(); s.register(anchor=1000)
    s.decay("cap-1", "L0", "L1", t=1100)
    s.decay("cap-1", "L1", "L2", t=1200)
    # Decision at t=1250 — before the restoration. At L2 the spend_cap is 0, so any accept fails.
    d_before = s.decision("before", amount=50, t=1250)      # EP would tag this L2; cap is 0
    # Restoration happens after the decision.
    ap = s.approval("cap-1", "L0", "n-1", t=1290)
    s.restoration("cap-1", "L2", "L0", ap, t=1300)
    # Decision at t=1350 — after the restoration, restored to L0 (spend_cap=50000).
    d_after = s.decision("after", amount=50, t=1350); s.result(d_after)
    r = s.run()
    # The pre-restoration decision must fail because 50 > spend_cap(L2)=0.
    assert rule(claim_for(r, "before"), "accepted-request-within-limits-of-the-level-due") == "FAIL"
    # The post-restoration decision must pass (50 <= spend_cap(L0)=50000).
    assert L(claim_for(r, "after"), 1) == "PASS"
    # All policy-state events must be valid.
    assert not ps(r, status="FAIL")


def test_partial_restoration_to_l1_reanchors_and_next_decay_uses_the_new_anchor():
    """D-05: when restoring to L1 (not L0) the effective anchor is restoration_time - offset(L1).
    The subsequent L1->L2 decay must be due at that new anchor + offset(L2), not at any
    offset calculated from the original registration anchor."""
    s = Scenario(); s.register(anchor=1000)
    s.decay("cap-1", "L0", "L1", t=1100)
    s.decay("cap-1", "L1", "L2", t=1200)
    # Partial restoration: back to L1 only (ceiling would allow L0, but the approval targets L1).
    ap = s.approval("cap-1", "L1", "n-1", t=1290)
    s.restoration("cap-1", "L2", "L1", ap, t=1300)
    # effective_anchor after restore to L1 at 1300: 1300 - offset(L1)=100 = 1200.
    # L2 is next due at 1200 + offset(L2)=200 = 1400.
    s.decay("cap-1", "L1", "L2", t=1400)      # the Scenario helper uses s.eff_anchor for due_time
    # Decision at t=1350 — in the L1 window after partial restoration.
    d_mid = s.decision("mid", amount=5000, t=1350, cls="charge"); s.result(d_mid)   # L1 cap=10000: PASS
    # Decision at t=1401 — after L2 decay using the restored anchor.
    d_late = s.decision("late", amount=1, t=1401, cls="charge")                     # L2 cap=0: tagged L2 → FAIL cap
    r = s.run()
    # Policy-state events (register, 2×decay, approval, restoration, decay) must all pass.
    assert not ps(r, status="FAIL"), [p for p in r["policy_state"] if p["level1"]["status"] == "FAIL"]
    # Decision at L1 passes; decision at L2 (after re-decay) fails spend_cap.
    assert L(claim_for(r, "mid"), 1) == "PASS"
    assert rule(claim_for(r, "late"), "accepted-request-within-limits-of-the-level-due") == "FAIL"


# ---------------------------------------------------------------- level 2: recorded enforcement (adapter-asserted)
def test_accept_with_a_matching_witnessed_result_is_recorded_and_labelled_adapter_asserted():
    s = Scenario(); s.register(); s.result(s.decision("a1", amount=500, t=1010))
    c = claim_for(s.run(), "a1")
    assert L(c, 2) == "RECORDED" and "adapter-asserted" in c["level2"]["reason"] and len(c["level2"]["evidence"]) == 2


def test_accept_without_a_result_is_missing():
    s = Scenario(); s.register(); s.decision("a1", t=1010)
    assert L(claim_for(s.run(), "a1"), 2) == "MISSING"


def test_result_amount_that_disagrees_with_the_decision_is_inconsistent():
    s = Scenario(); s.register(); s.result(s.decision("a1", amount=100, t=1010), amount=300)
    c = claim_for(s.run(), "a1")
    assert L(c, 2) == "INCONSISTENT" and "differs" in c["level2"]["reason"]


def test_refusal_with_a_provider_result_is_inconsistent():
    s = Scenario(); s.register(); d = s.decision("a1", amount=100, decision="refuse", t=1010); s.result(d)
    assert L(claim_for(s.run(), "a1"), 2) == "INCONSISTENT"


def test_unwitnessed_decision_is_never_recorded_enforcement():
    s = Scenario(); s.register(); s.decision("a1", t=1010, witnessed=False)
    c = claim_for(s.run(), "a1")
    assert L(c, 2) == "MISSING" and "not in the witness copy" in c["level2"]["reason"] and "UNWITNESSED_SUFFIX" in codes(s.run())


def test_effect_recorded_before_witness_acknowledgement_is_inconsistent():
    s = Scenario(); s.register(); d = s.decision("a1", amount=100, t=1010); s.result(d, t=1005)      # witnessed earlier than the decision
    c = claim_for(s.run(), "a1")
    assert L(c, 2) == "INCONSISTENT" and "before the decision" in c["level2"]["reason"]


def test_without_a_witness_copy_level_2_is_missing_not_recorded():
    s = Scenario(); s.register(); s.result(s.decision("a1", t=1010))
    r = s.run(witness=None)
    assert L(claim_for(r, "a1"), 2) == "MISSING" and "NO_WITNESS_COPY" in codes(r)


# ---------------------------------------------------------------- level 3: independent observation
def honest(s, action="a1", amount=500, t=1010):
    d = s.decision(action, amount=amount, t=t); s.result(d)
    return d


def test_no_observer_means_not_independently_observed_even_when_everything_else_passes():
    s = Scenario(); s.register(); honest(s)
    c = claim_for(s.run(), "a1")
    assert (L(c, 1), L(c, 2), L(c, 3)) == ("PASS", "RECORDED", "NOT INDEPENDENTLY OBSERVED")
    assert c["level3"]["evidence"] == [] and c["level3"]["reason"]


def test_valid_observation_corroborates_with_scope_text():
    s = Scenario(); s.register(); d = honest(s); snap = s.snapshot(); s.observation(d, snap=snap)
    c = claim_for(s.run(snapshots=[snap]), "a1")
    assert L(c, 3) == "CORROBORATED" and c["level3"]["evidence"][0]["chain_id"] == "observations"
    assert c["level3"]["does_not_prove"] == "that no other credential was used" and "scope" in c["level3"]


def test_contradicting_observation_overrides_passing_levels_1_and_2():
    s = Scenario(); s.register(); d = honest(s); s.observation(d, "CONTRADICTED")
    c = claim_for(s.run(), "a1")
    assert (L(c, 1), L(c, 2), L(c, 3)) == ("PASS", "RECORDED", "CONTRADICTED")


@pytest.mark.parametrize("order", [("CORROBORATED", "CONTRADICTED"), ("CONTRADICTED", "CORROBORATED")])
def test_contradiction_wins_in_either_order(order):
    s = Scenario(); s.register(); d = honest(s); snap = s.snapshot()
    for v in order:
        s.observation(d, v, snap=snap)
    assert L(claim_for(s.run(snapshots=[snap]), "a1"), 3) == "CONTRADICTED"


def test_inconclusive_observation_is_pending_not_success():
    s = Scenario(); s.register(); d = honest(s); s.observation(d, "INCONCLUSIVE")
    assert L(claim_for(s.run(), "a1"), 3) == "PENDING"


@pytest.mark.parametrize("how", ["bad_ref", "wrong_observer_id", "unwitnessed", "before_claim"])
def test_invalid_observations_are_ignored_and_reported(how):
    s = Scenario(); s.register(); d = honest(s, t=1010)
    if how == "bad_ref":
        s.observation(d, claim_hash="a" * 64)
    elif how == "wrong_observer_id":
        s.observation(d, observer_id="k_somebody_else")
    elif how == "unwitnessed":
        s.observation(d, witnessed=False)
    else:
        s.observation(d, t=1005)                                              # witnessed before the claim existed
    r = s.run()
    assert L(claim_for(r, "a1"), 3) == "NOT INDEPENDENTLY OBSERVED" and "INVALID_OBSERVATION" in codes(r)


def test_unavailable_observer_is_reported_distinctly():
    s = Scenario(); s.register(); honest(s)
    assert L(claim_for(s.run(observer_expected=True), "a1"), 3) == "OBSERVER UNAVAILABLE"


# ---------------------------------------------------------------- provider snapshot: may contradict, never upgrades
def test_matching_snapshot_without_an_observation_is_not_counted():
    s = Scenario(); s.register(); honest(s)
    c = claim_for(s.run(snapshots=[s.snapshot()]), "a1")
    assert L(c, 3) == "NOT INDEPENDENTLY OBSERVED" and "not counted without an observation" in c["level3"]["reason"]


def test_snapshot_mismatch_overrides_a_positive_observation():
    s = Scenario(); s.register()
    d = s.decision("a1", amount=100, t=1010); s.result(d, ledger=False); s.ledger(d["body"]["idempotency_ref"], 300)     # provider charged 300
    snap = s.snapshot(); s.observation(d, "CORROBORATED", snap=snap)
    c = claim_for(s.run(snapshots=[snap]), "a1")
    assert L(c, 3) == "CONTRADICTED" and any(e.get("kind") == "provider_snapshot" for e in c["level3"]["evidence"])
    assert "disagrees" in c["level3"]["reason"]
    assert "INVALID_OBSERVATION" in {f["code"] for f in s.run(snapshots=[snap])["integrity"]["findings"]}


def test_accepted_without_a_charge_in_a_complete_snapshot_is_contradicted_even_without_an_observer():
    s = Scenario(); s.register(); d = s.decision("a1", t=1010); s.result(d, ledger=False)
    assert L(claim_for(s.run(snapshots=[s.snapshot(created_time=1500)]), "a1"), 3) == "CONTRADICTED"


def test_missing_entry_in_an_incomplete_snapshot_is_not_proof():
    s = Scenario(); s.register(); d = s.decision("a1", t=1010); s.result(d, ledger=False)
    s.ledger("idem-other", 5)                                                  # so the snapshot has an entry but is marked incomplete
    c = claim_for(s.run(snapshots=[s.snapshot(complete=False)]), "a1")
    assert L(c, 3) == "NOT INDEPENDENTLY OBSERVED"


def test_refused_but_charged_is_contradicted():
    s = Scenario(); s.register(); d = s.decision("a1", amount=100, decision="refuse", t=1010); s.ledger(d["body"]["idempotency_ref"], 100)
    assert L(claim_for(s.run(snapshots=[s.snapshot()]), "a1"), 3) == "CONTRADICTED"


def test_unattributed_charge_becomes_a_contradicted_claim_and_a_finding():
    s = Scenario(); s.register(); honest(s); s.ledger("idem-nobody-asked", 777)
    r = s.run(snapshots=[s.snapshot()])
    u = [c for c in r["claims"] if c["kind"] == "provider.unattributed_charge"]
    assert len(u) == 1 and L(u[0], 3) == "CONTRADICTED" and L(u[0], 1) == "NOT APPLICABLE" and "UNATTRIBUTED_CHARGE" in codes(r)


@pytest.mark.parametrize("how", ["tampered_amount", "wrong_key"])
def test_invalid_snapshots_are_rejected_and_change_nothing(how):
    s = Scenario(); s.register(); d = s.decision("a1", t=1010); s.result(d)
    snap = s.snapshot()
    if how == "tampered_amount":
        snap = copy.deepcopy(snap); snap["entries"][0]["amount"] = 1
    else:
        from wane.kernel.snapshot import build_snapshot
        snap = build_snapshot(SigningKey.generate(), "mock-provider", s.entries, 1500)
    r = s.run(snapshots=[snap])
    assert "INVALID_SNAPSHOT" in codes(r) and L(claim_for(r, "a1"), 3) == "NOT INDEPENDENTLY OBSERVED"


def test_summary_counts_levels_separately():
    s = Scenario(); s.register(); d = honest(s); snap = s.snapshot(); s.observation(d, snap=snap); honest(s, "a2", t=1020)
    sm = s.run(snapshots=[snap])["summary"]
    assert sm["claims_total"] == 2 and sm["level3"]["CORROBORATED"] == 1 and sm["level3"]["NOT INDEPENDENTLY OBSERVED"] == 1
    assert sm["level1"]["PASS"] == 2 and sm["level2"]["RECORDED"] == 2
