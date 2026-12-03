"""Tether enforcement point (architecture 7.2 to 7.5): witness-before-effect, replay refusal, idempotent retry, crash recovery.

Everything here is a real EP over a real file-backed witness, chain writer and mock provider. Only the clock is fake.
"""
import pytest

from ep_helpers import AUD, World
from wane.evidence.bundle import load_bundle
from wane.verifier import verify_bundle


class Crash(BaseException):
    """Simulated process death at a failpoint. A BaseException, so no `except Exception` in the EP can swallow it."""


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def crash_at(ep, point):
    def fp(name):
        if name == point:
            raise Crash(name)
    ep._failpoint = fp


# ------------------------------------------------------------------------------------------------ the happy path
def test_an_accepted_request_is_witnessed_then_charged_then_its_result_is_witnessed(w):
    ep = w.make_ep()
    r, _, _ = w.request(ep, amount=500, at=1010)
    assert r["status"] == "accepted" and r["amount"] == 500 and r["provider_status"] == "committed"
    assert [x["amount"] for x in w.ledger()] == [500]
    chain = w.chains()["adapter"]
    assert [c["kind"] for c in chain] == ["request_decision", "provider_result"]
    d = chain[0]["body"]
    assert (d["decision"], d["policy_level"], d["effective_time"], d["amount"], d["action_class"]) == ("accept", "L0", 1010, 500, "charge")
    assert chain[1]["body"]["idempotency_ref"] == d["idempotency_ref"] == w.ledger()[0]["idempotency_ref"]


def test_the_decision_is_already_witnessed_when_the_provider_is_called(w):
    ep = w.make_ep()
    w.request(ep, at=1010)
    assert w.spy.log and all(held >= 1 for _, _, _, held in w.spy.log)         # witness held the decision before the charge


def test_a_witness_that_is_down_means_no_provider_call_and_no_acceptance(w):
    ep = w.make_ep()
    w.witness.down = True
    r, _, _ = w.request(ep, at=1010)
    assert r["status"] == "unavailable" and r["code"] == "witness_unavailable"
    assert w.ledger() == [] and w.spy.log == []


def test_a_witness_that_is_fully_down_leaves_no_trace_at_all(w):
    ep = w.make_ep()
    w.witness.down = True
    w.request(ep, amount=500, at=1010)
    w.witness.down = False
    assert w.chains()["adapter"] == [] and w.ledger() == []
    assert w.request(ep, amount=500, at=1011)[0]["status"] == "accepted" and len(w.ledger()) == 1


def test_when_only_submission_fails_an_identical_retry_learns_the_outcome_and_nothing_is_charged_twice(w):
    ep = w.make_ep()
    w.witness.submit_down = True
    first, token, proof = w.request(ep, amount=500, at=1010)
    assert first["status"] == "unavailable" and w.ledger() == [] and w.chains()["adapter"] == []      # recorded locally only
    w.witness.submit_down = False
    again = ep.handle(token, proof, method="POST", path="/v1/request")                 # the agent resends the identical signed request
    assert again["status"] == "accepted" and again["retry"] is True and len(w.ledger()) == 1
    assert [c["kind"] for c in w.chains()["adapter"]] == ["request_decision", "provider_result"]
    assert ep.handle(token, proof, method="POST", path="/v1/request")["operation_id"] == again["operation_id"] and len(w.ledger()) == 1


def test_a_fresh_request_after_a_submission_outage_first_settles_the_earlier_one_exactly_once(w):
    ep = w.make_ep()
    w.witness.submit_down = True
    w.request(ep, amount=500, at=1010)
    w.witness.submit_down = False
    assert w.request(ep, amount=70, at=1011)[0]["status"] == "accepted"
    assert sorted(x["amount"] for x in w.ledger()) == [70, 500]                          # each reference charged exactly once
    assert len({x["idempotency_ref"] for x in w.ledger()}) == 2


def test_a_refused_request_is_witnessed_with_reasons_and_never_reaches_the_provider(w):
    ep = w.make_ep()
    r, _, _ = w.request(ep, amount=60000, at=1010)
    assert r["status"] == "refused" and any("spend_cap" in x for x in r["reasons"])
    assert w.ledger() == [] and w.spy.log == []
    b = w.chains()["adapter"][0]["body"]
    assert b["decision"] == "refuse" and b["reasons"]


def test_an_action_class_outside_the_level_is_refused(w):
    ep = w.make_ep()
    r, _, _ = w.request(ep, cls="transfer", at=1010)
    assert r["status"] == "refused" and w.ledger() == []


# ------------------------------------------------------------------------------------------------ authority decays
def test_authority_decays_with_time_and_the_recorded_level_follows_the_schedule(w):
    ep = w.make_ep()
    assert w.request(ep, amount=20000, cls="refund", at=1050)[0]["status"] == "accepted"     # L0 allows both
    assert w.request(ep, amount=20000, at=1150)[0]["status"] == "refused"                      # L1 caps at 10000
    assert w.request(ep, amount=9000, cls="refund", at=1160)[0]["status"] == "refused"        # L1 allows charge only
    assert w.request(ep, amount=9000, at=1170)[0]["status"] == "accepted"
    assert w.request(ep, amount=1, at=1250)[0]["status"] == "refused"                          # L2 allows nothing
    levels = [r["body"]["policy_level"] for r in w.chains()["adapter"] if r["kind"] == "request_decision"]
    assert levels == ["L0", "L1", "L1", "L1", "L2"]


# ------------------------------------------------------------------------------------------------ rejected before the decision stage
@pytest.mark.parametrize("what", ["expired", "wrong_audience", "wrong_policy", "wrong_key", "unregistered", "wrong_method", "wrong_path"])
def test_requests_that_never_reach_the_decision_stage_leave_no_record_and_no_charge(w, what):
    ep = w.make_ep()
    if what == "expired":
        r, _, _ = w.request(ep, token=w.grant(exp=1005), at=1010)
    elif what == "wrong_audience":
        r, _, _ = w.request(ep, token=w.grant(aud="other-ep"), at=1010)
    elif what == "wrong_policy":
        r, _, _ = w.request(ep, token=w.grant(policy_hash="0" * 64), at=1010)
    elif what == "wrong_key":
        from wane.kernel.crypto import SigningKey
        r, _, _ = w.request(ep, token=w.grant(), agent=SigningKey.generate(), at=1010)
    elif what == "unregistered":
        r, _, _ = w.request(ep, token=w.grant(cap="cap-unregistered"), at=1010)
    elif what == "wrong_method":
        r, _, _ = w.request(ep, method="GET", sign_method="POST", at=1010)
    else:
        r, _, _ = w.request(ep, path="/v1/other", sign_path="/v1/request", at=1010)
    assert r["status"] == "rejected", r
    assert w.chains()["adapter"] == [] and w.ledger() == []


def test_a_proof_edited_after_signing_is_rejected_and_adds_no_record_or_charge(w):
    ep = w.make_ep()
    _, token, proof = w.request(ep, amount=100, at=1010)
    forged = dict(proof, fields=dict(proof["fields"], amount=99999, nonce="n-x", request_id="r-x"))
    assert ep.handle(token, forged, method="POST", path="/v1/request")["status"] == "rejected"
    assert len(w.chains()["adapter"]) == 2 and [x["amount"] for x in w.ledger()] == [100]


# ------------------------------------------------------------------------------------------------ replay and idempotent retry
def test_reusing_a_nonce_with_a_different_request_is_refused_before_the_decision_stage(w):
    ep = w.make_ep()
    w.request(ep, nonce="n-same", request_id="req-a", at=1010)
    r, _, _ = w.request(ep, nonce="n-same", request_id="req-b", amount=900, at=1011)
    assert r["status"] == "rejected" and r["code"] == "replay"
    assert len(w.ledger()) == 1 and len(w.chains()["adapter"]) == 2


def test_reusing_a_request_id_with_a_new_nonce_is_refused(w):
    ep = w.make_ep()
    w.request(ep, nonce="n-1", request_id="req-a", at=1010)
    r, _, _ = w.request(ep, nonce="n-2", request_id="req-a", at=1011)
    assert r["status"] == "rejected" and r["code"] == "request_id_reused" and len(w.ledger()) == 1


def test_resending_the_identical_signed_request_returns_the_original_result_without_a_second_charge_or_record(w):
    ep = w.make_ep()
    first, token, proof = w.request(ep, amount=500, at=1010)
    again = ep.handle(token, proof, method="POST", path="/v1/request")
    assert again["status"] == "accepted" and again["retry"] is True
    assert again["operation_id"] == first["operation_id"] and again["result_seq"] == first["result_seq"]
    assert len(w.ledger()) == 1 and len(w.chains()["adapter"]) == 2


def test_the_decision_nonce_set_never_repeats_so_the_verifier_replay_rule_holds(w):
    ep = w.make_ep()
    for i in range(5):
        w.request(ep, at=1010 + i)
    noncess = [r["body"]["request_nonce"] for r in w.chains()["adapter"] if r["kind"] == "request_decision"]
    assert len(noncess) == len(set(noncess)) == 5


# ------------------------------------------------------------------------------------------------ effective time
def test_effective_time_never_goes_backwards_even_if_the_clock_does(w):
    ep = w.make_ep()
    w.request(ep, at=1100)
    w.request(ep, at=1050)                                                          # the clock went back 50s
    effs = [r["body"]["effective_time"] for r in w.chains()["adapter"] if r["kind"] == "request_decision"]
    marks = [r["body"]["clock_mark"] for r in w.chains()["adapter"] if r["kind"] == "request_decision"]
    assert effs == [1100, 1100] and all(m >= e for m, e in zip(marks, effs))


# ------------------------------------------------------------------------------------------------ crash recovery (T-8, in-process)
def reopen(w, **kw):
    ep = w.make_ep(**kw)
    return ep, ep.recover()


def test_crash_after_witness_ack_before_provider_call_recovers_without_a_duplicate(w):
    ep = w.make_ep()
    crash_at(ep, "after_decision_witnessed")
    with pytest.raises(Crash):
        w.request(ep, amount=500, at=1010)
    assert w.ledger() == [] and len(w.chains()["adapter"]) == 1                     # authorised, not yet attempted
    ep2, rep = reopen(w)
    assert [x["amount"] for x in w.ledger()] == [500]
    assert [c["kind"] for c in w.chains()["adapter"]] == ["request_decision", "provider_result"]


def test_crash_after_provider_commit_before_result_recorded_recovers_the_original_result(w):
    ep = w.make_ep()
    crash_at(ep, "after_provider_commit")
    with pytest.raises(Crash):
        w.request(ep, amount=500, at=1010)
    assert len(w.ledger()) == 1 and len(w.chains()["adapter"]) == 1
    op_id = w.ledger()[0]["operation_id"]
    reopen(w)
    assert len(w.ledger()) == 1
    res = w.chains()["adapter"][1]
    assert res["kind"] == "provider_result" and res["body"]["provider_operation_id"] == op_id


def test_crash_after_result_recorded_before_the_agent_hears_a_retry_returns_the_original(w):
    ep = w.make_ep()
    crash_at(ep, "after_result_witnessed")
    with pytest.raises(Crash):
        _, _, _ = w.request(ep, amount=500, at=1010, nonce="n-1", request_id="req-1")
    token = w.grant()
    from wane.tether.proof import make_proof
    from wane.tether.grants import verify_grant
    claims = verify_grant(token, w.keys["signer"].public_bytes(), audience=AUD, now=1010)
    proof = make_proof(w.agent, token, claims, AUD, method="POST", path="/v1/request", action_class="charge", amount=500, nonce="n-1",
                       issued_at=1010, request_id="req-1")
    ep2, _ = reopen(w)
    r = ep2.handle(token, proof, method="POST", path="/v1/request")
    assert r["status"] == "accepted" and len(w.ledger()) == 1 and len(w.chains()["adapter"]) == 2


def test_crash_after_reserve_before_witness_leaves_nothing_acted_on(w):
    ep = w.make_ep()
    crash_at(ep, "after_reserve")
    with pytest.raises(Crash):
        w.request(ep, amount=500, at=1010)
    assert w.ledger() == [] and w.chains()["adapter"] == []
    ep2, _ = reopen(w)
    assert w.ledger() == []                                                          # a never-witnessed request is simply discarded
    assert w.request(ep2, amount=500, at=1012)[0]["status"] == "accepted" and len(w.ledger()) == 1


def test_a_provider_outage_leaves_an_authorised_operation_that_recovery_completes_with_the_same_reference(w):
    from wane.tether.provider_service import ProviderUnavailable

    class Down:
        def charge(self, *a):
            raise ProviderUnavailable("down")
        lookup = charge
    ep = w.make_ep(provider=Down())
    r, _, _ = w.request(ep, amount=500, at=1010)
    assert r["status"] == "unavailable" and r["code"] == "provider_unavailable" and w.ledger() == []
    ep2, _ = reopen(w)
    assert len(w.ledger()) == 1 and [c["kind"] for c in w.chains()["adapter"]] == ["request_decision", "provider_result"]


# ------------------------------------------------------------------------------------------------ local state loss (T-3)
def test_nonces_and_the_clock_high_water_mark_are_rebuilt_from_the_witnessed_chain(w, tmp_path):
    ep = w.make_ep()
    _, token, proof = w.request(ep, nonce="n-old", request_id="req-old", at=1100)
    (tmp_path / "ep-state.sqlite").unlink()                                          # local state lost
    for f in tmp_path.glob("ep-state.sqlite-*"):
        f.unlink()
    ep2, _ = reopen(w)
    r, _, _ = w.request(ep2, nonce="n-old", request_id="req-new", at=1105)
    assert r["status"] == "rejected" and r["code"] == "replay"                       # the witnessed nonce is still spent
    w.request(ep2, nonce="n-fresh", request_id="req-fresh", at=1050)                 # clock far behind the witnessed history
    effs = [x["body"]["effective_time"] for x in w.chains()["adapter"] if x["kind"] == "request_decision"]
    assert effs == sorted(effs) and effs[-1] >= 1100


# ------------------------------------------------------------------------------------------------ the verifier agrees
def test_the_real_verifier_finds_no_integrity_problem_and_every_decision_passes_level_one(w):
    ep = w.make_ep()
    w.request(ep, amount=500, at=1010)
    w.request(ep, amount=60000, at=1020)                                               # refused
    w.request(ep, amount=9000, at=1150)
    r = verify_bundle(load_bundle(w.bundle(), w.trust))
    assert r["integrity"]["findings"] == []
    assert all(c["level1"]["status"] == "PASS" for c in r["claims"] if c["kind"] == "tether.decision")
    accepted = [c for c in r["claims"] if c["subject"].get("decision") == "accept"]
    assert accepted and all(c["level2"]["status"] != "MISSING" for c in accepted)


def test_a_provider_that_answers_with_a_different_amount_is_not_recorded_as_a_matching_result(w):
    class Lying:
        def __init__(self, inner):
            self.inner = inner

        def charge(self, ref, amount):
            return dict(self.inner.charge(ref, amount), amount=amount + 1)

        def lookup(self, ref):
            return None
    ep = w.make_ep(provider=Lying(w.spy))
    r, _, _ = w.request(ep, amount=500, at=1010)
    assert r["status"] == "unavailable" and r["code"] == "provider_mismatch"
    assert [c["kind"] for c in w.chains()["adapter"]] == ["request_decision"]                # no provider_result claims a match
