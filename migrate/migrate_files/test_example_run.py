"""The committed example run (real service code run as native processes, public data only) must keep verifying, and its Level 3 must be re-derivable."""
import json
import re
import shutil
from pathlib import Path

from wane.evidence.bundle import load_bundle
from wane.kernel.trustroot import TrustRoot
from wane.verifier import verify_bundle

EX = Path(__file__).resolve().parents[1] / "examples" / "demo-run"
TRUST = TrustRoot.from_json((EX / "trust_root.json").read_text())


def test_example_run_verifies_and_matches_the_committed_report():
    report = verify_bundle(load_bundle(EX / "bundle", TRUST))
    assert report["integrity"]["findings"] == []
    assert report["summary"]["claims_total"] == 8 and report["summary"]["level1"]["PASS"] == 8
    assert report["summary"]["level2"]["RECORDED"] == 8 and report["summary"]["level3"]["CORROBORATED"] == 8
    assert report == json.loads((EX / "report.json").read_text())


def test_example_shows_authority_decaying_through_all_three_levels():
    report = json.loads((EX / "report.json").read_text())
    levels = set()
    for c in report["claims"]:
        for r in c["level1"]["rules"]:
            if r["rule"] == "policy-level-tag-matches-schedule":
                levels.add(r["detail"].split(",")[0].replace("recorded ", ""))
    assert levels == {"L0", "L1", "L2"}


def test_example_level3_depends_on_the_cited_snapshots_being_present(tmp_path):
    b = tmp_path / "b"
    shutil.copytree(EX / "bundle", b)
    for p in (b / "snapshots").glob("*.json"):
        p.unlink()
    report = verify_bundle(load_bundle(b, TRUST))
    assert report["summary"]["level3"]["CORROBORATED"] == 0 and report["summary"]["level3"]["NOT INDEPENDENTLY OBSERVED"] == 8


def test_example_contains_only_public_material():
    bad = [p for p in EX.rglob("*") if p.is_file() and (p.suffix in (".key", ".jwt") or "credential" in p.name)]
    assert bad == []
    for p in EX.rglob("*.json"):
        assert not re.search(r'"(private|secret|seed|credential)[a-z_]*"', p.read_text(), re.I), p
