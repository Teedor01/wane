"""Independent ledger observer (architecture 7.6). It holds only the read-only statement credential and its own signing key.

Its conclusion is scoped to the signed mock-provider snapshot and its completeness marker. The mock provider remains a trust
assumption. A missing entry in an incomplete snapshot is never reported as proof of no charge.
"""
import sqlite3

import pytest

from ep_helpers import R, W, World
from wane.evidence.bundle import load_bundle
from wane.tether.provider_service import ProviderUnavailable
from wane.verifier import verify_bundle


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def run(w, obs):
    res = obs.observe_once()
    r = verify_bundle(load_bundle(w.bundle_all(res["snapshot"], name="b%d" % len(list(w.tmp.glob("b[0-9]*")))), w.trust))
    return res, r


def decision_claims(r):
    return [c for c in r["claims"] if c["kind"] == "tether.decision"]


def test_a_matching_ledger_entry_is_corroborated_and_the_verifier_agrees(w):
    ep, obs = w.make_ep(), w.make_observer()
    w.request(ep, amount=500, at=1010)
    w.t[0] = 1020
    res, r = run(w, obs)
    assert res["status"] == "observed" and len(res["observations"]) == 1
    c = decision_claims(r)[0]
    assert c["level3"]["status"] == "CORROBORATED" and "snapshot" in c["level3"]["scope"].lower()
    assert r["integrity"]["findings"] == []
    o = w.chains()["observations"][0]
    assert o["author_key_id"] == w.keys["observer"].key_id and o["body"]["verdict"] == "CORROBORATED"
    assert o["body"]["source_type"] == "provider_ledger" and o["body"]["snapshot_cursor"] == 1


def test_observing_again_adds_nothing(w):
    ep, obs = w.make_ep(), w.make_observer()
    w.request(ep, amount=500, at=1010)
    w.t[0] = 1020
    obs.observe_once()
    again = obs.observe_once()
    assert again["observations"] == [] and len(w.chains()["observations"]) == 1


def test_a_refused_request_with_no_provider_entry_is_corroborated_as_not_charged(w):
    ep, obs = w.make_ep(), w.make_observer()
    w.request(ep, amount=60000, at=1010)
    w.t[0] = 1020
    _, r = run(w, obs)
    c = decision_claims(r)[0]
    assert c["subject"]["decision"] == "refuse" and c["level3"]["status"] == "CORROBORATED"


def test_a_provider_entry_whose_amount_changed_is_contradicted(w, tmp_path):
    ep, obs = w.make_ep(), w.make_observer()
    w.request(ep, amount=500, at=1010)
    w.provider.close()
    cx = sqlite3.connect(str(tmp_path / "provider.sqlite"))
    cx.execute("UPDATE ledger SET amount=900")
    cx.commit()
    cx.close()
    w.provider.__init__(str(tmp_path / "provider.sqlite"), w.keys["provider_statement"], write_credential=W, read_credential=R, clock=lambda: w.t[0])
    w.t[0] = 1020
    res, r = run(w, obs)
    assert w.chains()["observations"][0]["body"]["verdict"] == "CONTRADICTED"
    assert decision_claims(r)[0]["level3"]["status"] == "CONTRADICTED"


def test_a_charge_with_no_accepted_request_is_reported_and_not_hidden(w):
    ep, obs = w.make_ep(), w.make_observer()
    w.request(ep, amount=500, at=1010)
    w.provider.charge(W, "idem-ghost", 5)                                      # someone used the write credential outside the EP
    w.t[0] = 1020
    res, r = run(w, obs)
    assert [u["idempotency_ref"] for u in res["unattributed"]] == ["idem-ghost"]
    assert "UNATTRIBUTED_CHARGE" in {f["code"] for f in r["integrity"]["findings"]}
    assert any(c["kind"] == "provider.unattributed_charge" and c["level3"]["status"] == "CONTRADICTED" for c in r["claims"])


def test_accepted_with_no_charge_is_inconclusive_inside_the_completion_window_and_contradicted_after_it(w):
    from wane.tether.provider_service import ProviderUnavailable

    class Down:
        def charge(self, *a):
            raise ProviderUnavailable("down")
        lookup = charge
    ep = w.make_ep(provider=Down())
    w.request(ep, amount=500, at=1010)                                         # authorised and witnessed, but the provider never got it
    obs = w.make_observer(completion_window=100)
    w.t[0] = 1050
    obs.observe_once()
    assert w.chains()["observations"][-1]["body"]["verdict"] == "INCONCLUSIVE"
    w.t[0] = 1200
    obs.observe_once()
    assert w.chains()["observations"][-1]["body"]["verdict"] == "CONTRADICTED"
    r = verify_bundle(load_bundle(w.bundle_all(w.provider.snapshot(R), name="late"), w.trust, now=1200))
    assert decision_claims(r)[0]["level3"]["status"] == "CONTRADICTED"


def test_an_invalid_snapshot_produces_no_observation(w):
    class Forged:
        def snapshot(self_inner):
            s = w.provider.snapshot(R)
            s["entries"] = [dict(e, amount=1) for e in s["entries"]]
            return s
    ep, obs = w.make_ep(), w.make_observer(provider=Forged())
    w.request(ep, amount=500, at=1010)
    res = obs.observe_once()
    assert res["status"] == "snapshot_invalid" and res["observations"] == [] and w.chains()["observations"] == []


def test_an_unreachable_provider_means_no_observation_and_the_verifier_says_observer_unavailable(w):
    class Down:
        def snapshot(self):
            raise ProviderUnavailable("down")
    ep, obs = w.make_ep(), w.make_observer(provider=Down())
    w.request(ep, amount=500, at=1010)
    res = obs.observe_once()
    assert res["status"] == "provider_unavailable" and w.chains()["observations"] == []
    r = verify_bundle(load_bundle(w.bundle_all(None, name="un", observer_expected=True), w.trust))
    assert decision_claims(r)[0]["level3"]["status"] == "OBSERVER UNAVAILABLE"


def test_a_witness_that_cannot_accept_the_observation_means_it_does_not_count(w):
    ep, obs = w.make_ep(), w.make_observer()
    w.request(ep, amount=500, at=1010)
    w.witness.submit_down = True
    res = obs.observe_once()
    assert res["status"] == "witness_unavailable" and w.chains()["observations"] == []


def test_the_observer_holds_only_the_read_credential(w):
    from wane.tether.provider import Unauthorized
    obs = w.make_observer()
    assert not hasattr(obs._provider, "charge") and not hasattr(obs._provider, "lookup")
    with pytest.raises(Unauthorized):
        w.provider.snapshot(W)
