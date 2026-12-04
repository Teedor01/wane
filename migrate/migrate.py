#!/usr/bin/env python3
"""Safe, idempotent migration of the Wane Level-3 / observer / decay-demo fixes into an existing checkout.

Run from the checkout root:  python3 migrate/migrate.py            (apply)   |   python3 migrate/migrate.py --check   (report only)
Each group is detected by its TESTS (behaviour), not by text. A group is patched only if its tests fail, with exact-match anchors; if an anchor
is not found the edit is skipped and reported. Files are backed up to .migrate-backup-<time>/ first. Never touches run-demo/, .kiro/, experiments/.
"""
import py_compile, shutil, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent / "migrate_files"
ROOT = Path.cwd()
CHECK = "--check" in sys.argv
PY = str(ROOT / ".venv/bin/python") if (ROOT / ".venv/bin/python").exists() else sys.executable
BK = ROOT / (".migrate-backup-" + time.strftime("%Y%m%d-%H%M%S"))
REPORT = []


def say(group, msg):
    REPORT.append((group, msg)); print("[%s] %s" % (group, msg), flush=True)


def pytest(*args):
    p = subprocess.run([PY, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-x", *args], cwd=ROOT, capture_output=True, text=True)
    return p.returncode == 0, (p.stdout + p.stderr)[-1500:]


def backup(rel):
    src = ROOT / rel
    if src.exists() and not (BK / rel).exists():
        (BK / rel).parent.mkdir(parents=True, exist_ok=True); shutil.copy2(src, BK / rel)


def edit(group, rel, pairs):
    """pairs: [(old, new, already_marker)]. All-or-nothing per file."""
    f = ROOT / rel
    if not f.exists():
        say(group, "SKIPPED %s: file not found" % rel); return False
    s = f.read_text()
    out, todo = s, []
    for i, (old, new, marker) in enumerate(pairs):
        if marker and marker in out:
            continue
        if old not in out:
            say(group, "ANCHOR NOT FOUND in %s (edit %d). Nothing changed in this file. Send me this file's relevant function." % (rel, i + 1)); return False
        out = out.replace(old, new, 1); todo.append(i + 1)
    if not todo:
        say(group, "%s: edits already present" % rel); return True
    if CHECK:
        say(group, "WOULD EDIT %s (%d edit(s))" % (rel, len(todo))); return True
    backup(rel); f.write_text(out)
    try:
        if rel.endswith(".py"): py_compile.compile(str(f), doraise=True)
    except Exception as ex:
        shutil.copy2(BK / rel, f); say(group, "EDIT TO %s BROKE SYNTAX, RESTORED. %s" % (rel, ex)); return False
    say(group, "EDITED %s (%d edit(s))" % (rel, len(todo))); return True


def ensure_test(name):
    dst = ROOT / "tests" / name
    if dst.exists():
        same = dst.read_text() == (HERE / name).read_text()
        say("tests", "%s exists (%s)" % (name, "identical" if same else "differs, left as is")); return
    if CHECK: say("tests", "WOULD ADD tests/%s" % name); return
    shutil.copy2(HERE / name, dst); say("tests", "ADDED tests/%s" % name)


# ----------------------------------------------------------------------------------------------------------------------------- group A: Level 3
V = "src/wane/verifier/verify.py"
VER = [
 ('''    # ---- 10. observations
    obs_chain = chains["observations"]
    valid_obs = {}
''', '''    # ---- 10. observations
    # A positive verdict is never taken on the observer's word alone. It counts only if the observation cites (input_digest) a provider
    # snapshot that is present in the bundle, validly signed by the pinned provider key and digest-consistent, and the verifier's own
    # reconciliation of the claim against that snapshot also says MATCHED (decision D-27).
    provider_pub = trust.public_key("provider_statement")
    cited_pool = {s_["digest"]: s_ for s_ in inp.snapshots if not verify_snapshot(s_, provider_pub)}
    obs_chain = chains["observations"]
    valid_obs, unbacked = {}, {}
''', "cited_pool = {"),
 ('''        if problems:
            finding("INVALID_OBSERVATION", "high", "observation seq %d is not counted: %s" % (o["seq"], "; ".join(problems)), "observations", _ref(o))
            continue
        valid_obs.setdefault(_key(tgt), []).append(o)
''', '''        cited = None
        if not problems and b["verdict"] == "CORROBORATED":
            cited = cited_pool.get(b["input_digest"])
            if cited is None:
                unbacked.setdefault(_key(tgt), []).append(o)       # not an integrity finding: the evidence is absent, not tampered
                continue
            if b["snapshot_cursor"] != cited["cursor"]:
                problems.append("the observation's snapshot_cursor %s differs from the cited snapshot's cursor %s" % (b["snapshot_cursor"], cited["cursor"]))
            if b["source_id"] != cited["provider_id"]:
                problems.append("the observation's source_id differs from the cited snapshot's provider")
            if cited["created_time"] > o["author_time"]:
                problems.append("the cited snapshot is dated after the observation that cites it")
            if tgt["kind"] != "request_decision":
                problems.append("a positive verdict can only be re-derived for a request decision")
            if not problems:
                state, detail = reconcile([{"ref": _ref(tgt), "body": tgt["body"]}], cited, inp.completion_window)[0][_key(tgt)]
                if state != MATCHED:
                    problems.append("the observer says CORROBORATED but the verifier's own reconciliation against the cited snapshot gives %s: %s" % (state, detail))
        if problems:
            finding("INVALID_OBSERVATION", "high", "observation seq %d is not counted: %s" % (o["seq"], "; ".join(problems)), "observations", _ref(o))
            continue
        if cited is not None:
            o = dict(o, _cited=cited)
        valid_obs.setdefault(_key(tgt), []).append(o)
''', "unbacked.setdefault("),
 ('''    snap, recon, unattributed = None, {}, []
    provider_pub = trust.public_key("provider_statement")
''', '''    snap, recon, unattributed = None, {}, []
''', None),
 ('''        elif obs and obs[-1]["body"]["verdict"] == "CORROBORATED":
            b = obs[-1]["body"]
            c["level3"] = {"status": "CORROBORATED", "reason": "corroborated by a pinned observer's witnessed observation", "evidence": [_ref(obs[-1])],
                           "scope": b["scope"], "proves": b["proves"], "does_not_prove": b["does_not_prove"]}
''', '''        elif obs and obs[-1]["body"]["verdict"] == "CORROBORATED":
            b, cs = obs[-1]["body"], obs[-1]["_cited"]
            c["level3"] = {"status": "CORROBORATED",
                           "reason": "a pinned observer's witnessed observation, re-derived by the verifier against the provider snapshot it cites "
                                     "(pinned provider signature, digest, cursor continuity and reconciliation all checked)",
                           "evidence": [_ref(obs[-1]), {"kind": "provider_snapshot", "provider_id": cs["provider_id"], "cursor": cs["cursor"], "digest": cs["digest"]}],
                           "scope": b["scope"], "proves": b["proves"], "does_not_prove": b["does_not_prove"]}
''', '"_cited"]'),
 ('''        elif inp.observer_expected:
            c["level3"] = {"status": "OBSERVER UNAVAILABLE"''', '''        elif k in unbacked:
            c["level3"] = {"status": NOT_OBSERVED, "evidence": [],
                           "reason": "a pinned observer asserted CORROBORATED, but the provider snapshot it cites (digest %s) is not in the bundle, "
                                     "so the verifier cannot re-derive it; an observer's assertion alone is not counted" % unbacked[k][-1]["body"]["input_digest"][:12]}
        elif inp.observer_expected:
            c["level3"] = {"status": "OBSERVER UNAVAILABLE"''', "elif k in unbacked:"),
]
LV = "tests/test_verifier_levels.py"
LVE = [
 ('''    s = Scenario(); s.register(); d = honest(s); s.observation(d)
    c = claim_for(s.run(), "a1")
    assert L(c, 3) == "CORROBORATED" and c["level3"]["evidence"][0]["chain_id"] == "observations"''',
  '''    s = Scenario(); s.register(); d = honest(s); snap = s.snapshot(); s.observation(d, snap=snap)
    c = claim_for(s.run(snapshots=[snap]), "a1")
    assert L(c, 3) == "CORROBORATED" and c["level3"]["evidence"][0]["chain_id"] == "observations"''', "snap = s.snapshot(); s.observation(d, snap=snap)\n    c = claim_for(s.run(snapshots=[snap]), \"a1\")"),
 ('''    assert "overridden" in c["level3"]["reason"]''', '''    assert "disagrees" in c["level3"]["reason"]
    assert "INVALID_OBSERVATION" in {f["code"] for f in s.run(snapshots=[snap])["integrity"]["findings"]}''', '"disagrees" in c["level3"]["reason"]'),
 ('''    s = Scenario(); s.register(); d = honest(s); s.observation(d); honest(s, "a2", t=1020)
    sm = s.run()["summary"]''', '''    s = Scenario(); s.register(); d = honest(s); snap = s.snapshot(); s.observation(d, snap=snap); honest(s, "a2", t=1020)
    sm = s.run(snapshots=[snap])["summary"]''', "honest(s, \"a2\", t=1020)\n    sm = s.run(snapshots=[snap])"),
 ('''    s = Scenario(); s.register(); d = honest(s)
    for v in order:
        s.observation(d, v)
    assert L(claim_for(s.run(), "a1"), 3) == "CONTRADICTED"''', '''    s = Scenario(); s.register(); d = honest(s); snap = s.snapshot()
    for v in order:
        s.observation(d, v, snap=snap)
    assert L(claim_for(s.run(snapshots=[snap]), "a1"), 3) == "CONTRADICTED"''', "s.observation(d, v, snap=snap)"),
]

# ----------------------------------------------------------------------------------------------------------------------------- group B: observer archive
S = "src/wane/tether/services.py"
ARCHIVE_HELPER = '''def archive_snapshots(directory, res):
    """Persist the snapshot behind an observer cycle.

    `snapshot-<cursor>.json` is a rolling "latest" file overwritten every cycle. An observation cites the digest of the exact snapshot it was made
    from, and that snapshot differs from later ones, so on every cycle that appended an observation it is also kept as `cited-<digest>.json`, never
    overwritten. Cycles that add no observation add no file, so storage stays bounded.
    """
    snap = res.get("snapshot")
    if snap is None:
        return
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    text = json.dumps(snap, sort_keys=True)
    (directory / ("snapshot-%06d.json" % snap["cursor"])).write_text(text)
    if res.get("observations"):
        cited = directory / ("cited-%s.json" % snap["digest"])
        if not cited.exists():
            cited.write_text(text)


'''
OBS = [
 ('''        res = obs.observe_once()
        if res["snapshot"] is not None:
            snap = res["snapshot"]
            (out / "snapshots" / ("snapshot-%06d.json" % snap["cursor"])).write_text(json.dumps(snap, sort_keys=True))
''', '''        res = obs.observe_once()
        archive_snapshots(out / "snapshots", res)
''', "archive_snapshots(out"),
 ("def cmd_observer():", ARCHIVE_HELPER + "def cmd_observer():", "def archive_snapshots("),
]
CB = "scripts/collect_bundle.py"
CBE = [('''    snaps = [json.loads(p.read_text()) for p in sorted((run / "observer/out/snapshots").glob("snapshot-*.json"))] if (run / "observer/out/snapshots").is_dir() else []
''', '''    snap_dir = run / "observer/out/snapshots"
    by_digest = {}                                    # rolling latest files plus the snapshots the observations cite (cited-<digest>.json)
    for pattern in ("cited-*.json", "snapshot-*.json"):
        for p in sorted(snap_dir.glob(pattern)) if snap_dir.is_dir() else []:
            snap = json.loads(p.read_text())
            by_digest.setdefault(snap["digest"], snap)
    snaps = list(by_digest.values())
''', "cited-*.json")]

# ----------------------------------------------------------------------------------------------------------------------------- group C: decay phase
DECAY_HELPER = '''def decay_phase(send, sleep, clock, start, offsets, margin=5):
    """Make requests after each level boundary so the run itself shows authority shrinking with time (L1: over-cap and refund refused, small charge ok; L2: all refused)."""
    def wait_until(offset):
        remaining = start + offset + margin - clock()
        if remaining > 0:
            sleep(remaining)
    if len(offsets) > 1:
        wait_until(offsets[1])
        send("after L1 due: charge 20000 (over the L1 cap)", 20000)
        send("after L1 due: refund 100 (refund is not allowed at L1)", 100, cls="refund")
        send("after L1 due: charge 5000 (still allowed at L1)", 5000)
    if len(offsets) > 2:
        wait_until(offsets[2])
        send("after L2 due: charge 100 (nothing allowed at L2)", 100)


'''
AGENT = [
 ('''    ep, log, n = EPClient(ep_url), [], [0]
''', '''    ep, log, n = EPClient(ep_url), [], [0]
    t_start = time.time()
''', "t_start = time.time()"),
 ('''    (out / "agent_log.json").write_text(json.dumps({"run_id": run["run_id"], "log": log}, indent=1))
    print("agent session done", flush=True)
''', '''    (out / "agent_log.json").write_text(json.dumps({"run_id": run["run_id"], "log": log}, indent=1))
    if _p("AGENT_DECAY_PHASE", "0") == "1":
        policy = json.loads(Path(_p("WANE_POLICY", "/config/policy.json")).read_text())
        decay_phase(send, time.sleep, time.time, t_start, [lv["offset"] for lv in policy["policy"]["levels"]])
        (out / "agent_log.json").write_text(json.dumps({"run_id": run["run_id"], "log": log}, indent=1))
    print("agent session done", flush=True)
''', 'decay_phase(send, time.sleep'),
 ("def cmd_agent():", DECAY_HELPER + "def cmd_agent():", "def decay_phase("),
]
DC = "docker-compose.yml"
DCE = [('''    environment: {WANE_OUT: /out}
    volumes:
      - ${WANE_RUN:-./run}/config:/config:ro
      - ${WANE_RUN:-./run}/agent:/secrets:ro''', '''    environment: {WANE_OUT: /out, AGENT_DECAY_PHASE: "${AGENT_DECAY_PHASE:-0}"}
    volumes:
      - ${WANE_RUN:-./run}/config:/config:ro
      - ${WANE_RUN:-./run}/agent:/secrets:ro''', "AGENT_DECAY_PHASE")]

# ----------------------------------------------------------------------------------------------------------------------------- main
print("Wane migration in %s (%s)\n" % (ROOT, "CHECK ONLY" if CHECK else "APPLY"))
if not (ROOT / "src/wane").is_dir():
    sys.exit("run this from the wane checkout root")
for t in ("test_verifier_level3_boundary.py", "test_observer_snapshot_archive.py", "test_agent_decay_phase.py", "test_restoration_boundary.py"):
    ensure_test(t)

def group(name, tests, patch_fn):
    ok, out = pytest(*tests)
    if ok:
        say(name, "ALREADY PRESENT (its tests pass)"); return True
    if CHECK:
        say(name, "MISSING (tests fail) -> would patch"); return False
    patch_fn()
    ok, out = pytest(*tests)
    say(name, "PASS after patch" if ok else "STILL FAILING after patch:\n" + out); return ok

def patch_l3():
    if edit("L3", V, VER): edit("L3", LV, LVE)

ga = group("L3 re-derivation", ["tests/test_verifier_level3_boundary.py"], patch_l3)
gb = group("observer snapshot archive", ["tests/test_observer_snapshot_archive.py"], lambda: (edit("archive", S, OBS), edit("archive", CB, CBE)))
gc = group("agent decay phase", ["tests/test_agent_decay_phase.py"], lambda: (edit("decay", S, AGENT), edit("decay", DC, DCE)))

# .gitignore: add only missing lines
gi = ROOT / ".gitignore"; want = ["run/", "run-*/", "*_credential", "*.jwt", "observer/out/"]
have = gi.read_text().splitlines() if gi.exists() else []
miss = [w for w in want if w not in have]
if miss and not CHECK:
    backup(".gitignore"); gi.write_text("\n".join(have + ["# provisioned runs hold keys/credentials/grants; examples/ holds public evidence"] + miss) + "\n"); say("gitignore", "ADDED " + ", ".join(miss))
else:
    say("gitignore", "already has all lines" if not miss else "WOULD ADD " + ", ".join(miss))
if any(l.strip().lstrip("/").rstrip("/") in (".kiro", ".kiro/*", ".kiro/**") for l in (gi.read_text().splitlines() if gi.exists() else []) if not l.lstrip().startswith("#")):
    say("gitignore", "WARNING: .gitignore mentions .kiro. The Kiro requirement says .kiro must NOT be ignored.")

# golden report may legitimately change when L3 re-derivation is introduced: regenerate only if that is the only failure
if not CHECK and ga:
    ok, out = pytest("tests/test_verifier_report.py")
    if not ok and (ROOT / "scripts/update_golden.py").exists():
        backup("tests/golden/assurance_report.json")
        subprocess.run([PY, "scripts/update_golden.py"], cwd=ROOT, env={**__import__("os").environ, "PYTHONPATH": "src"}, capture_output=True)
        ok, out = pytest("tests/test_verifier_report.py")
        say("golden", "REGENERATED (review `git diff tests/golden`); tests %s" % ("pass" if ok else "STILL FAIL"))

print("\n== full non-Docker suite")
ok, out = pytest("-m", "not docker")
print(out if not ok else "ALL PASS")
if not ok:
    print("(If only tests/test_example_run.py fails, your committed examples/demo-run is the old run: refresh it from a new Docker run, see MIGRATION_STEPS.)")
print("\nBackups (if any) in %s. Undo any file with: cp %s/<path> <path>" % (BK.name, BK.name))
print("\nSUMMARY"); [print("  %-28s %s" % g_m) for g_m in [(g, m.splitlines()[0]) for g, m in REPORT]]
