"""`python -m wane.verifier` (architecture 8.1).

Exit codes (documented in the CLI help):
  0  a report was produced and it has no integrity findings. This does NOT mean enforcement was proven; read the evidence levels.
  2  inputs could not be read (bad bundle, bad trust root, bad arguments). No report is produced.
  3  a report was produced and it contains integrity findings (it still contains the full evidence picture).
  4  the verifier refused to emit a report that violated a report invariant. No report is produced.
"""
import json
import os
import pathlib
import subprocess
import sys

import pytest

import wane.evidence.cli as cli
from scenario import Scenario
from wane.evidence.bundle import write_bundle
from wane.verifier.report import ReportInvariantError
from wane.witness.export import export_witness

SRC = str(pathlib.Path(__file__).resolve().parents[1] / "src")


def clean_scenario():
    s = Scenario()
    s.register()
    d = s.decision("a1", t=1010)
    s.result(d)
    snap = s.snapshot()
    s.observation(d, snap=snap)
    return s, snap


def make(tmp_path, s, snap=None, **over):
    kw = dict(run_id="cli-run", signed_policy=s.signed_policy, local_chains=s.local_chains(),
              witness_export=export_witness(s.client, exported_time=4000), snapshots=[snap] if snap else [], created_time=4000)
    kw.update(over)
    b = write_bundle(tmp_path / "bundle", **kw)
    (tmp_path / "trust_root.json").write_text(s.trust.to_json())
    return b, tmp_path / "trust_root.json"


def run_cli(args, capsys):
    code = cli.main([str(a) for a in args])
    out = capsys.readouterr()
    return code, out.out, out.err


def test_clean_bundle_produces_a_report_and_exit_zero(tmp_path, capsys):
    s, snap = clean_scenario()
    b, tr = make(tmp_path, s, snap)
    code, out, err = run_cli(["--trust-root", tr, "--bundle", b], capsys)
    assert code == 0, err
    r = json.loads(out)
    assert r["run_id"] == "cli-run" and r["generated_at"] == 4000
    assert r["summary"]["level3"]["CORROBORATED"] == 1
    assert r["integrity"]["findings"] == []


def test_output_is_deterministic_and_never_reads_the_clock(tmp_path, capsys):
    s, snap = clean_scenario()
    b, tr = make(tmp_path, s, snap)
    a = run_cli(["--trust-root", tr, "--bundle", b], capsys)[1]
    c = run_cli(["--trust-root", tr, "--bundle", b], capsys)[1]
    assert a == c


def test_out_file_is_written_and_stdout_is_quiet_and_existing_files_are_not_clobbered(tmp_path, capsys):
    s, snap = clean_scenario()
    b, tr = make(tmp_path, s, snap)
    o = tmp_path / "report.json"
    code, out, _ = run_cli(["--trust-root", tr, "--bundle", b, "--out", o], capsys)
    assert code == 0 and out == "" and json.loads(o.read_text())["run_id"] == "cli-run"
    code, _, err = run_cli(["--trust-root", tr, "--bundle", b, "--out", o], capsys)
    assert code == 2 and "exists" in err


def test_integrity_findings_give_exit_three_but_still_emit_the_full_report(tmp_path, capsys):
    s, snap = clean_scenario()
    chains = s.local_chains()
    chains["adapter"][0]["body"]["amount"] = 1                                      # a local edit
    b, tr = make(tmp_path, s, snap, local_chains=chains)
    code, out, _ = run_cli(["--trust-root", tr, "--bundle", b], capsys)
    r = json.loads(out)
    assert code == 3 and r["integrity"]["findings"]


def test_a_run_with_no_witness_copy_is_exit_three_not_a_quiet_pass(tmp_path, capsys):
    s, snap = clean_scenario()
    b, tr = make(tmp_path, s, snap, witness_export=None)
    code, out, _ = run_cli(["--trust-root", tr, "--bundle", b], capsys)
    r = json.loads(out)
    assert code == 3 and r["summary"]["level3"]["CORROBORATED"] == 0


def test_witness_export_flag_supplies_the_copy(tmp_path, capsys):
    s, snap = clean_scenario()
    b, tr = make(tmp_path, s, snap, witness_export=None)
    from wane.witness.export import save_export
    save_export(tmp_path / "w.json", export_witness(s.client, exported_time=4000))
    code, out, _ = run_cli(["--trust-root", tr, "--bundle", b, "--witness-export", tmp_path / "w.json"], capsys)
    assert code == 0 and json.loads(out)["summary"]["level3"]["CORROBORATED"] == 1


def test_now_flag_overrides_the_bundle_time(tmp_path, capsys):
    s, snap = clean_scenario()
    b, tr = make(tmp_path, s, snap)
    assert json.loads(run_cli(["--trust-root", tr, "--bundle", b, "--now", 4999], capsys)[1])["generated_at"] == 4999


def test_no_time_anywhere_is_an_input_error_not_a_wall_clock_read(tmp_path, capsys):
    s, snap = clean_scenario()
    b, tr = make(tmp_path, s, snap, created_time=None)
    code, out, err = run_cli(["--trust-root", tr, "--bundle", b], capsys)
    assert code == 2 and out == "" and "--now" in err


def test_the_trust_root_flag_is_required(tmp_path, capsys):
    s, snap = clean_scenario()
    b, _ = make(tmp_path, s, snap)
    with pytest.raises(SystemExit) as e:
        cli.main(["--bundle", str(b)])
    assert e.value.code == 2


@pytest.mark.parametrize("what", ["missing_trust_root", "bad_trust_root", "missing_bundle", "bad_manifest"])
def test_unreadable_inputs_are_exit_two_with_no_report(tmp_path, capsys, what):
    s, snap = clean_scenario()
    b, tr = make(tmp_path, s, snap)
    if what == "missing_trust_root":
        tr = tmp_path / "nope.json"
    elif what == "bad_trust_root":
        tr.write_text("{}")
    elif what == "missing_bundle":
        b = tmp_path / "nope"
    else:
        (b / "bundle.json").write_text("[]")
    code, out, err = run_cli(["--trust-root", tr, "--bundle", b], capsys)
    assert code == 2 and out == "" and err.strip()


def test_a_trust_root_inside_the_bundle_cannot_replace_the_pinned_one(tmp_path, capsys):
    s, snap = clean_scenario()
    b, tr = make(tmp_path, s, snap)
    other = Scenario()
    (b / "trust_root.json").write_text(other.trust.to_json())
    r = json.loads(run_cli(["--trust-root", tr, "--bundle", b], capsys)[1])
    assert r["trust_root_hash"] == s.trust.hash


def test_a_report_that_violates_an_invariant_is_refused_with_exit_four(tmp_path, capsys, monkeypatch):
    s, snap = clean_scenario()
    b, tr = make(tmp_path, s, snap)

    def boom(_inp):
        raise ReportInvariantError("simulated")
    monkeypatch.setattr(cli, "verify_bundle", boom)
    code, out, err = run_cli(["--trust-root", tr, "--bundle", b], capsys)
    assert code == 4 and out == "" and "simulated" in err


def test_module_entry_point_works_in_a_real_subprocess(tmp_path):
    s, snap = clean_scenario()
    b, tr = make(tmp_path, s, snap)
    p = subprocess.run([sys.executable, "-m", "wane.verifier", "--trust-root", str(tr), "--bundle", str(b)], capture_output=True, text=True,
                       env=dict(os.environ, PYTHONPATH=SRC), cwd=str(tmp_path))
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["summary"]["level3"]["CORROBORATED"] == 1


def test_subprocess_run_does_not_import_any_tether_adapter_code(tmp_path):
    """Runs the real CLI in a fresh interpreter and inspects sys.modules afterwards."""
    s, snap = clean_scenario()
    b, tr = make(tmp_path, s, snap)
    code = ("import sys, io, contextlib\n"
            "import wane.evidence.cli as c\n"
            "buf = io.StringIO()\n"
            "with contextlib.redirect_stdout(buf):\n"
            "    rc = c.main(['--trust-root', %r, '--bundle', %r])\n"
            "bad = sorted(m for m in sys.modules if m == 'wane.tether' or m.startswith('wane.tether.') or m.startswith('wane.conformance'))\n"
            "print(rc, bad)\n") % (str(tr), str(b))
    p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=SRC))
    assert p.stdout.strip() == "0 []", p.stdout + p.stderr


def test_help_documents_the_exit_codes_and_does_not_say_verified(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--help"])
    assert e.value.code == 0
    text = capsys.readouterr().out
    for line in ("0 ", "2 ", "3 ", "4 "):
        assert line in text
    assert "does not mean" in text.lower()
