"""Restoration, end to end, as the code actually behaves today (decision D-24: the EP ignores restorations).

The VERIFIER validates and honors restorations found on the transitions chain (tests/test_verifier_levels.py). The ENFORCEMENT POINT
does not: it computes the level from the registration anchor only, and nothing in src/ writes approval or restoration records. These
tests pin that gap. If the EP is later taught to honor restorations, the first test must be rewritten, not deleted.
"""
import pytest

from ep_helpers import World
from wane.evidence.bundle import load_bundle
from wane.kernel.canonical import canonical_bytes
from wane.kernel.records import record_ref
from wane.verifier import verify_bundle


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def witnessed_restoration_to_l1(w, at):
    body = {"capability_id": "cap-1", "target_level": "L1", "scope": "restore", "expiry": 10**6, "approver_id": w.keys["approver"].key_id,
            "evidence_digest": "e" * 64, "nonce": "n-1"}
    sig = w.keys["approver"].sign("approval", canonical_bytes(body))
    ap, _ = w.tw.append_witnessed("approval", dict(body, approver_signature=sig), at, w.client, "transitions")
    w.tw.append_witnessed("restoration", {"capability_id": "cap-1", "from_level": "L2", "target_level": "L1", "approval_ref": record_ref(ap),
                                          "effective_time": at}, at, w.client, "transitions")


def decisions_report(w):
    return verify_bundle(load_bundle(w.bundle(), w.trust))


def test_current_limitation_the_ep_ignores_a_witnessed_restoration_and_the_verifier_does_not_honor_it_either(w):
    ep = w.make_ep()
    assert w.request(ep, amount=100, at=1250)[0]["status"] == "refused"                 # L2: nothing allowed
    witnessed_restoration_to_l1(w, at=1255)                                              # correctly signed, unexpired, witnessed restoration to L1
    r, _, _ = w.request(ep, amount=9000, at=1260)
    assert r["status"] == "refused"                                                       # EP did NOT raise authority (conservative)
    rep = decisions_report(w)
    last = [c for c in rep["claims"] if c["kind"] == "tether.decision"][-1]
    tag = next(x for x in last["level1"]["rules"] if x["rule"] == "policy-level-tag-matches-schedule")
    assert tag["result"] == "PASS" and "recorded L2, due L2" in tag["detail"]             # EP and verifier agree: neither honors it
    assert [p["level1"]["status"] for p in rep["policy_state"] if p["kind"] == "restoration"] == ["FAIL"]    # and the restoration check is visible


def test_current_limitation_a_restoration_from_a_scheduled_level_fails_because_no_decay_transition_was_ever_recorded(w):
    """The verifier's recorded level only advances on decay_transition records and the running system never writes any (decay is computed
    on read). So even a perfect approval cannot restore from L2 end to end today. This is a design gap, not only a missing EP feature."""
    witnessed_restoration_to_l1(w, at=1255)
    rep = decisions_report(w)
    res = next(p for p in rep["policy_state"] if p["kind"] == "restoration")
    failed = [x for x in res["level1"]["rules"] if x["result"] == "FAIL"]
    assert [x["rule"] for x in failed] == ["from-level-matches-recorded-state"] and "recorded level is L0" in failed[0]["detail"]
    assert all(x["result"] == "PASS" for x in next(p for p in rep["policy_state"] if p["kind"] == "approval")["level1"]["rules"])


def test_the_running_system_writes_only_these_record_kinds():
    """Pins what exists. Adding restoration, approval or decay_transition writers must change this list on purpose, with tests and docs."""
    import pathlib
    import re
    kinds = set()
    for p in (pathlib.Path(__file__).resolve().parents[1] / "src" / "wane").rglob("*.py"):
        kinds |= set(re.findall(r'append_witnessed\(\s*"([a-z_]+)"', p.read_text()))
    assert kinds == {"register", "request_decision", "provider_result", "observation"}
