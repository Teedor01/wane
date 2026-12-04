#!/usr/bin/env python3
"""Replace examples/demo-run with a NEW run's public evidence. Usage (from the checkout root): python3 migrate/refresh_example.py run-final-XXXX
Refuses unless the run's report has zero integrity findings and every decision claim is CORROBORATED. Copies public files only (never keys/credentials/grants)."""
import json, shutil, subprocess, sys
from pathlib import Path

ROOT, HERE = Path.cwd(), Path(__file__).resolve().parent / "migrate_files"
run = ROOT / (sys.argv[1] if len(sys.argv) > 1 else sys.exit("usage: refresh_example.py RUN_DIR"))
rep = json.loads((run / "report.json").read_text())
dec = [c for c in rep["claims"] if c["kind"] == "tether.decision"]
bad = [c["subject"]["action_id"] for c in dec if c["level3"]["status"] != "CORROBORATED" or c["level1"]["status"] != "PASS"]
if rep["integrity"]["findings"] or bad or not dec:
    sys.exit("REFUSED: findings=%s, claims not PASS/CORROBORATED=%s. Fix the run first." % ([f["code"] for f in rep["integrity"]["findings"]], bad))
ex = ROOT / "examples/demo-run"
if ex.exists():
    bk = ROOT / "examples/demo-run.old"
    shutil.rmtree(bk, ignore_errors=True); ex.rename(bk); print("old example kept at", bk, "(delete before committing)")
ex.mkdir(parents=True)
shutil.copytree(run / "bundle", ex / "bundle")
for src, name in ((run / "config/trust_root.json", "trust_root.json"), (run / "config/policy.json", "policy.json"), (run / "report.json", "report.json"),
                  (run / "agent/out/agent_log.json", "agent_log.json")):
    shutil.copy2(src, ex / name)
(ex / "README.md").write_text("# Example run (public evidence only)\n\nProduced by Docker Compose with `AGENT_DECAY_PHASE=1`. Contains the evidence bundle, pinned public trust root, signed policy, verifier `report.json`, `report.html` and the agent log. No keys, credentials or grants.\nVerify: `PYTHONPATH=src python -m wane.verifier --trust-root examples/demo-run/trust_root.json --bundle examples/demo-run/bundle`\n")
r = ROOT / "scripts/render_report.py"
if r.exists():
    subprocess.run([sys.executable, str(r), str(ex / "report.json"), str(ex / "report.html")], check=False)
t = ROOT / "tests/test_example_run.py"
if t.exists(): shutil.copy2(t, ROOT / "tests/test_example_run.py.old")
shutil.copy2(HERE / "test_example_run.py", t)
py = str(ROOT / ".venv/bin/python") if (ROOT / ".venv/bin/python").exists() else sys.executable
p = subprocess.run([py, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/test_example_run.py"], cwd=ROOT)
leaks = [str(f) for f in ex.rglob("*") if f.is_file() and (f.suffix in (".key", ".jwt") or "credential" in f.name)]
print("secret-looking files in example:", leaks or "none")
sys.exit(p.returncode or bool(leaks))
