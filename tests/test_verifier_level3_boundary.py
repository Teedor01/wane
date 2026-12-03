"""The Level 3 security boundary: CORROBORATED must be re-derived by the verifier from a signed provider snapshot the observation cites.

A pinned observer key that signs a positive verdict is not enough by itself: a lying or compromised observer must not be able to produce
CORROBORATED for a request the provider's own signed ledger does not back.
"""
import copy

import pytest

from scenario import Scenario, claim_for, codes
from wane.kernel.records import record_ref
from wane.kernel.snapshot import build_snapshot


def honest(s, amount=500, action="a1", t=1010):
    d = s.decision(action, amount=amount, t=t)
    s.result(d)                                   # also adds the provider ledger entry
    return d


def l3(report, action="a1"):
    return claim_for(report, action)["level3"]


def test_honest_observation_with_its_cited_snapshot_is_corroborated_and_cites_the_snapshot():
    s = Scenario(); s.register(); d = honest(s)
    snap = s.snapshot()
    s.observation(d, "CORROBORATED", snap=snap)
    r = s.run(snapshots=[snap])
    assert l3(r)["status"] == "CORROBORATED" and "INVALID_OBSERVATION" not in codes(r)
    assert any(e.get("digest") == snap["digest"] for e in l3(r)["evidence"])


def test_a_lying_observer_cannot_corroborate_when_no_snapshot_is_supplied():
    s = Scenario(); s.register(); d = s.decision("a1", amount=500, t=1010)          # accepted, but the provider never charged
    s.observation(d, "CORROBORATED")                                                # observer lies; cites a digest that exists nowhere
    r = s.run()
    assert l3(r)["status"] == "NOT INDEPENDENTLY OBSERVED" and l3(r)["evidence"] == []


def test_an_observation_citing_a_snapshot_that_is_not_in_the_bundle_is_not_counted():
    s = Scenario(); s.register(); d = honest(s)
    snap = s.snapshot()
    s.observation(d, "CORROBORATED", snap=snap)
    r = s.run(snapshots=[])                                                          # the cited snapshot was not preserved
    assert l3(r)["status"] == "NOT INDEPENDENTLY OBSERVED" and "cannot re-derive" in l3(r)["reason"]


def test_an_observation_citing_a_fabricated_digest_is_not_counted_even_with_an_honest_snapshot_present():
    s = Scenario(); s.register(); d = honest(s)
    s.observation(d, "CORROBORATED")                                                 # digest "9"*64
    r = s.run(snapshots=[s.snapshot()])
    assert l3(r)["status"] == "NOT INDEPENDENTLY OBSERVED"


def test_positive_verdict_against_a_cited_snapshot_that_does_not_back_it_is_rejected():
    s = Scenario(); s.register(); d = s.decision("a1", amount=500, t=1010)          # accepted; ledger holds nothing for it
    other = honest(s, amount=300, action="a2", t=1020)
    snap = s.snapshot()                                                              # complete, signed, has no entry for a1
    s.observation(d, "CORROBORATED", snap=snap)
    r = s.run(snapshots=[snap])
    assert l3(r)["status"] != "CORROBORATED" and "INVALID_OBSERVATION" in codes(r)
    assert l3(r)["status"] == "CONTRADICTED"                                         # the signed ledger itself contradicts the claim


def test_positive_verdict_with_the_wrong_amount_in_the_cited_snapshot_is_not_corroborated():
    s = Scenario(); s.register(); d = s.decision("a1", amount=500, t=1010)
    s.ledger(d["body"]["idempotency_ref"], 5)                                        # provider charged 5, the claim says 500
    snap = s.snapshot()
    s.observation(d, "CORROBORATED", snap=snap)
    r = s.run(snapshots=[snap])
    assert l3(r)["status"] == "CONTRADICTED" and "INVALID_OBSERVATION" in codes(r)


def test_refusal_cannot_be_corroborated_from_an_incomplete_snapshot():
    s = Scenario(); s.register(); d = s.decision("a1", amount=60000, decision="refuse", t=1010)
    snap = s.snapshot(complete=False)
    s.entries.append({"cursor": 1, "idempotency_ref": "idem-x", "operation_id": "op-1", "amount": 1, "status": "committed", "time": 1011})
    snap = build_snapshot(s.keys["provider_statement"], "mock-provider", s.entries, 1012, 0)      # complete_through_cursor 0 of 1
    s.observation(d, "CORROBORATED", snap=snap)
    r = s.run(snapshots=[snap])
    assert l3(r)["status"] != "CORROBORATED" and "INVALID_OBSERVATION" in codes(r)


def test_snapshot_cursor_in_the_observation_must_match_the_cited_snapshot():
    s = Scenario(); s.register(); d = honest(s)
    snap = s.snapshot()                                                              # cursor 1
    s.ledger("idem-other", 9)                                                        # the helper stamps snapshot_cursor = len(entries) = 2
    s.observation(d, "CORROBORATED", snap=snap)
    r = s.run(snapshots=[snap])
    assert l3(r)["status"] != "CORROBORATED" and "INVALID_OBSERVATION" in codes(r)


def test_a_snapshot_created_after_the_observation_that_cites_it_is_rejected():
    s = Scenario(); s.register(); d = honest(s)
    snap = s.snapshot(created_time=5000)
    s.observation(d, "CORROBORATED", snap=snap, t=1015)                              # observation authored at 1015, snapshot "created" at 5000
    r = s.run(snapshots=[snap])
    assert l3(r)["status"] != "CORROBORATED" and "INVALID_OBSERVATION" in codes(r)


def test_a_cited_snapshot_not_signed_by_the_pinned_provider_key_is_not_a_basis():
    s = Scenario(); s.register(); d = honest(s)
    snap = build_snapshot(s.keys["adapter"], "mock-provider", s.entries, 1012)        # signed by the wrong key
    s.observation(d, "CORROBORATED", snap=snap)
    r = s.run(snapshots=[snap])
    assert l3(r)["status"] != "CORROBORATED" and "INVALID_SNAPSHOT" in codes(r)


def test_a_tampered_cited_snapshot_is_not_a_basis():
    s = Scenario(); s.register(); d = honest(s)
    snap = s.snapshot()
    s.observation(d, "CORROBORATED", snap=snap)
    bad = copy.deepcopy(snap); bad["entries"][0]["amount"] = 999                      # digest no longer matches contents
    r = s.run(snapshots=[bad])
    assert l3(r)["status"] != "CORROBORATED" and "INVALID_SNAPSHOT" in codes(r)


def test_a_later_signed_snapshot_that_disagrees_overrides_an_earlier_valid_corroboration():
    """The provider ledger changing after the observation (a rewritten entry) must win over the earlier, once-valid corroboration."""
    s = Scenario(); s.register(); d = honest(s)
    first = s.snapshot(created_time=1100)
    s.observation(d, "CORROBORATED", snap=first, t=1101)
    assert l3(s.run(snapshots=[first]))["status"] == "CORROBORATED"
    s.entries[0]["amount"] = 999                                                      # provider later reports a different amount
    later = s.snapshot(created_time=1200)
    r = s.run(snapshots=[first, later])
    assert l3(r)["status"] == "CONTRADICTED" and "disagrees" in l3(r)["reason"]
