"""Adapter conformance suite (architecture 2.2, 2.3, G-K). One shared suite that any adapter runs unmodified.

Two directions are tested: a conforming stub passes every check, and each deliberately defective stub is caught by the check
that exists to catch that defect. A suite that cannot fail proves nothing.
"""
import ast
import pathlib

import pytest

import wane.conformance.suite as suite_mod
from wane.conformance import CHECK_IDS, assert_conforms, run_conformance
from wane.conformance.stub import DEFECTS, StubAdapter


def failed(results):
    return {r.check_id for r in results if not r.passed}


def test_the_conforming_stub_passes_every_check(tmp_path):
    results = run_conformance(StubAdapter(), tmp_path)
    assert [r.check_id for r in results] == list(CHECK_IDS)
    assert failed(results) == set(), [(r.check_id, r.detail) for r in results if not r.passed]
    assert_conforms(StubAdapter(), tmp_path / "again")


def test_every_result_carries_a_title_and_a_detail_on_failure(tmp_path):
    for r in run_conformance(StubAdapter(defect="no_witness"), tmp_path):
        assert r.title
        if not r.passed:
            assert r.detail


EXPECTED = {
    "adapter_signed_observation": {"CONF-06", "CONF-07"},
    "tamper": {"CONF-07"},
    "no_witness": {"CONF-07"},
    "manifest_missing_kind": {"CONF-03"},
    "manifest_no_source": {"CONF-07"},
    "dishonest_unavailable": {"CONF-08"},
    "no_claims_declared": {"CONF-01"},
    "unrecorded_accept": {"CONF-04"},
}


def test_every_defect_is_covered_by_an_expectation():
    assert set(DEFECTS) == set(EXPECTED)


@pytest.mark.parametrize("defect", sorted(EXPECTED))
def test_each_defective_adapter_is_caught_by_the_right_check(tmp_path, defect):
    bad = failed(run_conformance(StubAdapter(defect=defect), tmp_path))
    assert EXPECTED[defect] <= bad, "expected %s to fail %s, only %s failed" % (defect, sorted(EXPECTED[defect]), sorted(bad))


def test_assert_conforms_raises_and_names_the_failures(tmp_path):
    with pytest.raises(AssertionError) as e:
        assert_conforms(StubAdapter(defect="no_witness"), tmp_path)
    assert "CONF-07" in str(e.value)


def test_an_adapter_that_cannot_produce_a_loadable_bundle_fails_loudly_not_silently(tmp_path):
    class Broken(StubAdapter):
        def run(self, mode, workdir):
            r = super().run(mode, workdir)
            (r.bundle_dir / "bundle.json").write_text("[]")
            return r
    results = run_conformance(Broken(), tmp_path)
    assert any(r.check_id == "CONF-00" and not r.passed for r in results)
    assert all(not r.passed for r in results)                                      # nothing may pass vacuously when the bundle cannot be read


def test_the_suite_module_imports_no_adapter_and_no_stub():
    tree = ast.parse(pathlib.Path(suite_mod.__file__).read_text())
    mods = [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
    mods += [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
    assert not [m for m in mods if m.startswith(("wane.tether", "wane.conformance.stub"))]


def test_independence_check_fails_if_the_verifier_ever_imports_the_adapter(tmp_path, monkeypatch):
    """CONF-13 reads the verifier's real source; point it at an adapter prefix the verifier genuinely imports and it must fail."""
    class Leaky(StubAdapter):
        module_prefixes = ("wane.kernel",)                                         # the verifier does import wane.kernel
    assert "CONF-13" in failed(run_conformance(Leaky(), tmp_path))


def test_a_check_that_cannot_be_evaluated_counts_as_failed_not_passed(tmp_path):
    class NoManifest(StubAdapter):
        def run(self, mode, workdir):
            r = super().run(mode, workdir)
            r.claims_manifest = None                                                # CONF-03 cannot even read it
            return r
    res = {r.check_id: r for r in run_conformance(NoManifest(), tmp_path)}
    assert not res["CONF-01"].passed and not res["CONF-03"].passed
    assert "could not be evaluated" in res["CONF-03"].detail
