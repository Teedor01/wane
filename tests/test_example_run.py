"""The committed example run (a real Docker Compose run, public data only) must keep verifying with zero integrity findings."""
import json
from pathlib import Path

from wane.evidence.bundle import load_bundle
from wane.kernel.trustroot import TrustRoot
from wane.verifier import verify_bundle

EX = Path(__file__).resolve().parents[1] / "examples" / "demo-run"


def test_example_run_verifies_and_matches_the_committed_report():
    trust = TrustRoot.from_json((EX / "trust_root.json").read_text())
    report = verify_bundle(load_bundle(EX / "bundle", trust))
    assert report["integrity"]["findings"] == []
    assert report["summary"]["level1"]["PASS"] == 8
    assert report["summary"]["level2"]["RECORDED"] == 8
    assert report["summary"]["level3"]["CORROBORATED"] == 8
    assert report == json.loads((EX / "report.json").read_text())
