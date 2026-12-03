"""Evidence bundle loader (architecture 8.1 steps 1 to 12, input side).

A bundle is a directory of evidence files. The pinned trust root is NEVER part of a bundle: it is supplied out of band
(architecture 2.4), so nothing inside a bundle can change who is trusted.
"""
import json

import pytest

from scenario import Scenario, codes
from wane.evidence.bundle import BUNDLE_FORMAT, BundleError, load_bundle, write_bundle
from wane.kernel.crypto import SigningKey
from wane.kernel.trustroot import ROLES, TrustRoot
from wane.verifier import verify_bundle
from wane.witness.checkpoint import make_checkpoint
from wane.witness.export import export_witness


def populated():
    s = Scenario()
    s.register()
    d = s.decision("a1", t=1010)
    s.result(d)
    d2 = s.decision("a2", t=1020)
    s.result(d2)
    s.observation(d, snap=s.snapshot())
    return s


def write(s, path, **over):
    kw = dict(run_id="run-1", signed_policy=s.signed_policy, local_chains=s.local_chains(),
              witness_export=export_witness(s.client, exported_time=4000), snapshots=[s.snapshot()], created_time=4000)
    kw.update(over)
    return write_bundle(path, **kw)


def load(s, path, **kw):
    return load_bundle(path, s.trust, **kw)


def test_round_trip_gives_the_same_report_as_running_the_verifier_in_process(tmp_path):
    s = populated()
    write(s, tmp_path / "b")
    inp = load(s, tmp_path / "b")
    assert verify_bundle(inp) == s.run(now=inp.now, snapshots=[s.snapshot()], witness=inp.witness)
    assert inp.run_id == "run-1"


def test_bundle_manifest_is_versioned(tmp_path):
    s = populated()
    write(s, tmp_path / "b")
    assert json.loads((tmp_path / "b" / "bundle.json").read_text())["format"] == BUNDLE_FORMAT


def test_the_trust_root_is_never_read_from_the_bundle(tmp_path):
    s = populated()
    write(s, tmp_path / "b")
    evil = TrustRoot.build({r: SigningKey.generate().public_bytes() for r in ROLES})
    (tmp_path / "b" / "trust_root.json").write_text(evil.to_json())          # planted by an attacker
    inp = load(s, tmp_path / "b")
    assert inp.trust_root.hash == s.trust.hash != evil.hash
    assert verify_bundle(inp)["trust_root_hash"] == s.trust.hash


def test_a_bundle_signed_for_another_trust_root_is_reported_not_trusted(tmp_path):
    s = populated()
    write(s, tmp_path / "b")
    other = TrustRoot.build({r: SigningKey.generate().public_bytes() for r in ROLES})
    r = verify_bundle(load_bundle(tmp_path / "b", other))
    assert codes(r)                                                               # integrity findings, not a quiet pass
    assert r["summary"]["level3"]["CORROBORATED"] == 0


def test_a_missing_chain_file_is_an_empty_chain_and_the_witness_exposes_the_truncation(tmp_path):
    s = populated()
    write(s, tmp_path / "b")
    (tmp_path / "b" / "chains" / "adapter.jsonl").unlink()
    r = verify_bundle(load(s, tmp_path / "b"))
    assert "LOCAL_CHAIN_TRUNCATED" in codes(r)


def test_chain_files_are_one_record_per_line(tmp_path):
    s = populated()
    write(s, tmp_path / "b")
    lines = (tmp_path / "b" / "chains" / "adapter.jsonl").read_text().splitlines()
    assert [json.loads(x)["seq"] for x in lines] == [1, 2, 3, 4]


def test_a_malformed_chain_line_refuses_to_load(tmp_path):
    s = populated()
    write(s, tmp_path / "b")
    with open(tmp_path / "b" / "chains" / "adapter.jsonl", "a") as f:
        f.write("{broken\n")
    with pytest.raises(BundleError):
        load(s, tmp_path / "b")


@pytest.mark.parametrize("mutate", [
    lambda m: m.update(format="wane-evidence-bundle-0"),
    lambda m: m.pop("run_id"),
    lambda m: m.update(run_id=5),
    lambda m: m.update(observer_expected="yes"),
    lambda m: m.update(completion_window=-1),
    lambda m: m.update(witness_export="../../etc/passwd"),                       # unknown key: no manifest-controlled paths
    lambda m: m.update(created_time="now"),
])
def test_manifest_is_strict(tmp_path, mutate):
    s = populated()
    write(s, tmp_path / "b")
    p = tmp_path / "b" / "bundle.json"
    m = json.loads(p.read_text())
    mutate(m)
    p.write_text(json.dumps(m))
    with pytest.raises(BundleError):
        load(s, tmp_path / "b")


def test_missing_manifest_or_policy_refuses_to_load(tmp_path):
    s = populated()
    write(s, tmp_path / "b")
    (tmp_path / "b" / "policy.json").unlink()
    with pytest.raises(BundleError):
        load(s, tmp_path / "b")
    with pytest.raises(BundleError):
        load(s, tmp_path / "does-not-exist")


def test_no_witness_export_means_no_witness_copy_and_the_verifier_says_so(tmp_path):
    s = populated()
    write(s, tmp_path / "b", witness_export=None)
    inp = load(s, tmp_path / "b")
    assert inp.witness is None
    r = verify_bundle(inp)
    assert "NO_WITNESS_COPY" in codes(r) and r["summary"]["level3"]["CORROBORATED"] == 0


def test_witness_export_override_path_is_used(tmp_path):
    s = populated()
    write(s, tmp_path / "b", witness_export=None)
    from wane.witness.export import save_export
    save_export(tmp_path / "elsewhere.json", export_witness(s.client, exported_time=4000))
    inp = load(s, tmp_path / "b", witness_export_path=tmp_path / "elsewhere.json")
    assert inp.witness is not None and "NO_WITNESS_COPY" not in codes(verify_bundle(inp))


def test_checkpoints_load_and_detect_rollback(tmp_path):
    s = populated()
    cp = make_checkpoint(s.client, "adapter", saved_time=3000)
    ex = export_witness(s.client, exported_time=4000)
    ex["chains"]["adapter"] = ex["chains"]["adapter"][:2]                         # a witness rolled back after the checkpoint
    write(s, tmp_path / "b", witness_export=ex, checkpoints={"adapter": cp})
    assert "WITNESS_ROLLBACK" in codes(verify_bundle(load(s, tmp_path / "b")))


def test_snapshots_load_in_name_order_and_a_tampered_one_is_reported_and_ignored(tmp_path):
    s = populated()
    good = s.snapshot()
    bad = json.loads(json.dumps(s.snapshot()))
    bad["entries"][0]["amount"] += 1
    write(s, tmp_path / "b", snapshots=[good, bad])
    inp = load(s, tmp_path / "b")
    assert inp.snapshots == [good, bad]
    r = verify_bundle(inp)
    assert "INVALID_SNAPSHOT" in codes(r)


def test_enqueue_times_come_back_with_integer_sequence_numbers(tmp_path):
    s = populated()
    write(s, tmp_path / "b", local_enqueue_times={"adapter": {3: 1100}})
    assert load(s, tmp_path / "b").local_enqueue_times == {"adapter": {3: 1100}}


def test_observer_expected_and_completion_window_pass_through(tmp_path):
    s = populated()
    write(s, tmp_path / "b", observer_expected=True, completion_window=60)
    inp = load(s, tmp_path / "b")
    assert (inp.observer_expected, inp.completion_window) == (True, 60)


def test_now_defaults_to_the_bundle_creation_time_and_can_be_overridden(tmp_path):
    s = populated()
    write(s, tmp_path / "b", created_time=4321)
    assert load(s, tmp_path / "b").now == 4321
    assert load(s, tmp_path / "b", now=9999).now == 9999


def test_a_bundle_with_no_creation_time_and_no_now_is_refused(tmp_path):
    s = populated()
    write(s, tmp_path / "b", created_time=None)
    with pytest.raises(BundleError):
        load(s, tmp_path / "b")                                                   # the loader never reads the wall clock
    assert load(s, tmp_path / "b", now=7).now == 7


def test_write_bundle_refuses_to_overwrite_an_existing_bundle(tmp_path):
    s = populated()
    write(s, tmp_path / "b")
    with pytest.raises(BundleError):
        write(s, tmp_path / "b")
