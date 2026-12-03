import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("render_report", ROOT / "scripts" / "render_report.py")
rr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rr)
REPORT = json.loads((ROOT / "examples/demo-run/report.json").read_text())


def test_renders_every_claim_with_all_three_levels_and_never_says_verified():
    page = rr.render(REPORT)
    assert page.count("CORROBORATED") == 8 and page.count("RECORDED") == 8 and "verified" not in page.lower()
    assert "NOT SUPPLIED" in page and "mock" in page


def test_report_text_is_escaped():
    r = json.loads(json.dumps(REPORT))
    r["claims"][0]["level3"]["proves"] = "<script>alert(1)</script>"
    r["integrity"]["findings"] = [{"code": "X<b>", "detail": "<img src=x onerror=1>", "severity": "high"}]
    page = rr.render(r)
    assert "<script>" not in page and "<img" not in page and "&lt;script&gt;" in page


def test_committed_page_is_current():
    assert (ROOT / "examples/demo-run/report.html").read_text() == rr.render(REPORT)
