"""K-7 (report separates levels, golden file), report invariants (architecture 8.2), and verifier isolation (K-11)."""
import ast
import copy
import json
import pathlib

import pytest

import wane.verifier as verifier_pkg
from scenario import Scenario, claim_for
from wane.verifier.report import ReportInvariantError, check_report

GOLDEN = pathlib.Path(__file__).parent / "golden" / "assurance_report.json"


def golden_scenario():
    """Deterministic keys and times; one claim for every interesting combination of the three levels."""
    s = Scenario(deterministic=True, memory=True); s.register(anchor=1000)
    a = s.decision("A-honest-corroborated", amount=500, t=1010); s.result(a)
    s.decision("B-refusal-unobserved", amount=900, decision="refuse", t=1020)
    c = s.decision("C-over-cap-asserted-not-upgraded", amount=20000, t=1150); s.result(c)
    d = s.decision("D-provider-disagrees", amount=100, t=1160); s.result(d, ledger=False); s.ledger(d["body"]["idempotency_ref"], 300, t=1161)
    s.decision("E-accepted-no-result", amount=50, t=1170)
    s.ledger("idem-nobody-asked", 777, t=1180)
    s.decay("cap-1", "L0", "L1", t=1100); s.decay("cap-1", "L1", "L2", t=1200)
    ap = s.approval("cap-1", "L1", "n-1", t=1210); s.restoration("cap-1", "L2", "L1", ap, t=1220)
    snap = s.snapshot(created_time=1300)
    s.observation(a, "CORROBORATED", t=1301, snap=snap)
    s.observation(d, "CORROBORATED", t=1302, snap=snap)                      # a positive observation the provider snapshot overrides
    return s, snap


def report():
    s, snap = golden_scenario()
    return s.run(snapshots=[snap], now=2000, run_id="golden")


def test_the_three_levels_are_reported_separately_for_every_claim():
    r = report()
    by = lambda action: claim_for(r, action)
    stat = lambda action: (by(action)["level1"]["status"], by(action)["level2"]["status"], by(action)["level3"]["status"])
    assert stat("A-honest-corroborated") == ("PASS", "RECORDED", "CORROBORATED")
    assert stat("B-refusal-unobserved") == ("PASS", "RECORDED", "NOT INDEPENDENTLY OBSERVED")
    assert stat("C-over-cap-asserted-not-upgraded") == ("FAIL", "RECORDED", "NOT INDEPENDENTLY OBSERVED")
    assert stat("D-provider-disagrees") == ("PASS", "RECORDED", "CONTRADICTED")
    # accepted, but the adapter recorded no result AND the complete signed provider snapshot holds no charge for it
    assert stat("E-accepted-no-result") == ("PASS", "MISSING", "CONTRADICTED")
    u = [c for c in r["claims"] if c["kind"] == "provider.unattributed_charge"]
    assert len(u) == 1 and u[0]["level3"]["status"] == "CONTRADICTED"
    assert r["policy_state"] and all(p["level1"]["status"] == "PASS" for p in r["policy_state"])


def test_summary_has_per_level_counts_and_no_combined_score():
    sm = report()["summary"]
    assert set(sm) == {"claims_total", "level1", "level2", "level3", "policy_state_checks"}
    for lv in ("level1", "level2", "level3"):
        assert sum(sm[lv].values()) == sm["claims_total"]
    assert sm["level3"]["CORROBORATED"] == 1 and sm["level3"]["CONTRADICTED"] == 3 and sm["level3"]["NOT INDEPENDENTLY OBSERVED"] == 2


def test_golden_report_is_stable():
    """Regenerate with: .venv/bin/python scripts/update_golden.py (review the diff; a change here is a change in what the verifier says)."""
    assert json.loads(json.dumps(report())) == json.loads(GOLDEN.read_text())


# ---------------------------------------------------------------- invariants
def mutated(fn):
    r = copy.deepcopy(report())
    fn(r)
    return r


def test_a_valid_report_passes_the_check():
    assert check_report(report()) is True


@pytest.mark.parametrize("name,fn", [
    ("status without evidence or reason", lambda r: r["claims"][0]["level1"].update(evidence=[], rules=[], status="PASS") or r["claims"][0]["level1"].pop("reason", None)),
    ("corroborated without an observation record", lambda r: r["claims"][0]["level3"].update(evidence=[{"chain_id": "adapter", "seq": 1, "record_hash": "a" * 64}])),
    ("not-observed carrying positive evidence", lambda r: r["claims"][1]["level3"].update(evidence=[{"chain_id": "observations", "seq": 1, "record_hash": "a" * 64}])),
    ("recorded not labelled adapter-asserted", lambda r: r["claims"][0]["level2"].update(reason="the enforcement point did it")),
    ("status outside the vocabulary", lambda r: r["claims"][0]["level3"].update(status="OK")),
    ("aggregate score", lambda r: r["summary"].update(overall_score=0.97)),
    ("the word verified", lambda r: r["claims"][0]["level2"].update(reason="adapter-asserted and verified")),
    ("policy-state check without evidence", lambda r: r["policy_state"][0]["level1"].update(evidence=[])),
    ("integrity finding without a reason", lambda r: r["integrity"]["findings"].append({"code": "X", "severity": "high", "reason": "", "evidence": []})),
    ("unknown report format", lambda r: r.update(report_format="other")),
])
def test_report_invariants_reject_violations(name, fn):
    with pytest.raises(ReportInvariantError):
        check_report(mutated(fn))


def test_the_verifier_refuses_to_emit_a_report_that_violates_an_invariant(monkeypatch):
    """verify_bundle must run the check on its own output."""
    import wane.verifier.verify as v
    monkeypatch.setattr(v, "check_report", lambda r: (_ for _ in ()).throw(ReportInvariantError("forced")))
    s = Scenario(); s.register()
    with pytest.raises(ReportInvariantError):
        s.run()


# ---------------------------------------------------------------- isolation (K-11)
def test_verifier_imports_no_adapter_code_and_cannot_run_one():
    forbidden_wane = ("wane.tether",)
    forbidden_std = {"subprocess", "socket", "importlib", "os", "sys", "ctypes", "pickle", "runpy"}
    offenders = []
    for path in pathlib.Path(verifier_pkg.__file__).parent.glob("*.py"):
        tree = ast.parse(path.read_text())
        for n in ast.walk(tree):
            mods = []
            if isinstance(n, ast.Import):
                mods = [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom):
                mods = [n.module or ""]
            for m in mods:
                if m.startswith(forbidden_wane) or m.split(".")[0] in forbidden_std:
                    offenders.append("%s imports %s" % (path.name, m))
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("exec", "eval", "__import__", "compile"):
                offenders.append("%s calls %s" % (path.name, n.func.id))
    assert offenders == []
