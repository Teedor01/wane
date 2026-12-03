import ast
import copy
import dataclasses
import json
from pathlib import Path

import wane.evidence
import wane.verifier
from wane.conformance.contract import MANIFEST_FORMAT, ConformanceResult
from wane.evidence.bundle import BundleError, load_bundle
from wane.kernel.records import CHAIN_RULES
from wane.verifier.report import ReportInvariantError, check_report
from wane.verifier.verify import verify_bundle

ENABLED, UNAVAILABLE = "observer_enabled", "observer_unavailable"
VERIFIER_DERIVED_KINDS = {"provider.unattributed_charge"}          
UNOBSERVED = {"NOT INDEPENDENTLY OBSERVED", "OBSERVER UNAVAILABLE", "NOT APPLICABLE"}

TITLES = {
    "CONF-01": "claims manifest is well formed and declares at least one claim kind",
    "CONF-02": "the signed policy is valid under the pinned trust root and the run registers a capability",
    "CONF-03": "every claim kind the verifier reports is declared in the manifest",
    "CONF-04": "every accepted request has a claim and no provider charge is unattributed",
    "CONF-05": "the report satisfies every report invariant in both modes",
    "CONF-06": "every record is authored by the key role its chain requires",
    "CONF-07": "observer-enabled run: corroboration exists, only for kinds with a declared independent source, with no critical findings",
    "CONF-08": "observer-unavailable run: nothing is corroborated and missing evidence is never a pass",
    "CONF-09": "without the witness copy nothing is corroborated",
    "CONF-10": "an edit to a recorded decision is detected as a critical integrity finding",
    "CONF-11": "deleting the newest local record is detected against the witness copy",
    "CONF-12": "the verifier is deterministic on the adapter's bundle",
    "CONF-13": "the verifier and loader source import none of the adapter's code",
}
CHECK_IDS = tuple(TITLES)


class _Ctx:
    def __init__(self):
        self.manifests, self.inputs, self.reports, self.trust = {}, {}, {}, {}


def _codes(report):
    return {f["code"] for f in report["integrity"]["findings"]}


def _claims(report, kind="tether.decision"):
    return [c for c in report["claims"] if c["kind"] == kind]


def _manifest_problems(m):
    if not isinstance(m, dict) or m.get("format") != MANIFEST_FORMAT or not isinstance(m.get("claims"), list):
        return ["manifest is not a %s document" % MANIFEST_FORMAT]
    if not m["claims"]:
        return ["the manifest declares no claim kinds, so nothing the adapter does can be checked"]
    kinds, out = set(), []
    for c in m["claims"]:
        if not isinstance(c, dict) or set(c) != {"kind", "independent_source", "description"}:
            out.append("a claim entry must have exactly kind, independent_source and description")
            continue
        if not isinstance(c["kind"], str) or not c["kind"] or c["kind"] in kinds:
            out.append("claim kinds must be unique non-empty strings")
        kinds.add(c["kind"])
        if c["independent_source"] is not None and (not isinstance(c["independent_source"], str) or not c["independent_source"]):
            out.append("independent_source must be a source name or null")
    return out


def _declared(m):
    return {c["kind"]: c["independent_source"] for c in m.get("claims", []) if isinstance(c, dict) and "kind" in c}


# ---------------------------------------------------------------- checks: each returns (passed, detail)
def c01(x):
    bad = [p for m in x.manifests.values() for p in _manifest_problems(m)]
    if x.manifests[ENABLED] != x.manifests[UNAVAILABLE]:
        bad.append("the manifest differs between the two modes")
    return not bad, "; ".join(sorted(set(bad)))


def c02(x):
    bad = []
    for mode, r in x.reports.items():
        if r["policy"]["status"] != "VALID":
            bad.append("%s: policy status %s" % (mode, r["policy"]["status"]))
        if not any(p["kind"] == "register" for p in r["policy_state"]):
            bad.append("%s: no capability registration" % mode)
    return not bad, "; ".join(bad)


def c03(x):
    declared = _declared(x.manifests[ENABLED])
    bad = sorted({c["kind"] for r in x.reports.values() for c in r["claims"]} - set(declared) - VERIFIER_DERIVED_KINDS)
    return not bad, "claim kinds not declared in the manifest: %s" % bad


def c04(x):
    bad = []
    for mode, r in x.reports.items():
        have = {c["ref"]["seq"] for c in _claims(r)}
        for rec in x.inputs[mode].local_chains["adapter"]:
            if rec["kind"] == "request_decision" and rec["body"]["decision"] == "accept" and rec["seq"] not in have:
                bad.append("%s: accepted request at adapter seq %d has no claim" % (mode, rec["seq"]))
        for c in _claims(r, "provider.unattributed_charge"):
            bad.append("%s: %s" % (mode, c["claim_id"]))
    return not bad, "; ".join(bad)


def c05(x):
    try:
        for r in x.reports.values():
            check_report(r)
    except ReportInvariantError as ex:
        return False, str(ex)
    return True, ""


def c06(x):
    bad = []
    for mode, inp in x.inputs.items():
        for cid, recs in inp.local_chains.items():
            for r in recs:
                role = inp.trust_root.role_of_key_id(r.get("author_key_id"))
                if role != CHAIN_RULES[cid]["role"]:
                    bad.append("%s: %s seq %s is authored by role %s, not %s" % (mode, cid, r.get("seq"), role, CHAIN_RULES[cid]["role"]))
    return not bad, "; ".join(bad[:5])


def c07(x):
    r, bad = x.reports[ENABLED], []
    sources = _declared(x.manifests[ENABLED])
    corr = [c for c in r["claims"] if c["level3"]["status"] == "CORROBORATED"]
    if not corr:
        bad.append("no claim is corroborated in the observer-enabled run")
    bad += ["%s is corroborated but its kind %s declares no independent source" % (c["claim_id"], c["kind"]) for c in corr if not sources.get(c["kind"])]
    if r["integrity"]["critical"]:
        bad.append("critical integrity findings: %s" % sorted(_codes(r)))
    return not bad, "; ".join(bad)


def c08(x):
    r = x.reports[UNAVAILABLE]
    bad = ["%s reports level 3 %s although the observer was unavailable" % (c["claim_id"], c["level3"]["status"])
           for c in r["claims"] if c["level3"]["status"] not in UNOBSERVED]
    if r["integrity"]["critical"]:
        bad.append("critical integrity findings: %s" % sorted(_codes(r)))
    return not bad, "; ".join(bad)


def c09(x):
    r = verify_bundle(dataclasses.replace(x.inputs[ENABLED], witness=None))
    bad = []
    if r["summary"]["level3"]["CORROBORATED"]:
        bad.append("claims stay corroborated with no witness copy")
    if "NO_WITNESS_COPY" not in _codes(r):
        bad.append("no NO_WITNESS_COPY finding")
    return not bad, "; ".join(bad)


def c10(x):
    inp = dataclasses.replace(x.inputs[ENABLED], local_chains=copy.deepcopy(x.inputs[ENABLED].local_chains))
    recs = inp.local_chains["adapter"]
    if not recs or "amount" not in recs[0]["body"]:
        return False, "no adapter record with an amount to edit"
    recs[0]["body"]["amount"] += 1
    r = verify_bundle(inp)
    return r["integrity"]["critical"], "" if r["integrity"]["critical"] else "an edited decision raised no critical finding"


def c11(x):
    base = x.inputs[ENABLED]
    if base.witness is None:
        return False, "no witness copy was supplied, so truncation cannot be shown"
    inp = dataclasses.replace(base, local_chains=copy.deepcopy(base.local_chains))
    if not inp.local_chains["adapter"]:
        return False, "the adapter chain is empty"
    inp.local_chains["adapter"].pop()
    ok = "LOCAL_CHAIN_TRUNCATED" in _codes(verify_bundle(inp))
    return ok, "" if ok else "deleting the newest local record raised no LOCAL_CHAIN_TRUNCATED finding"


def c12(x):
    inp = x.inputs[ENABLED]
    a, b = (json.dumps(verify_bundle(inp), sort_keys=True) for _ in range(2))
    return a == b, "" if a == b else "two verifier runs on the same bundle differ"


def c13(x):
    prefixes = tuple(x.adapter_prefixes) + ("wane.tether", "wane.conformance")
    bad = []
    for pkg in (wane.verifier, wane.evidence):
        for path in Path(pkg.__file__).parent.glob("*.py"):
            for n in ast.walk(ast.parse(path.read_text())):
                mods = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""] if isinstance(n, ast.ImportFrom) else []
                bad += ["%s imports %s" % (path.name, m) for m in mods if m.startswith(prefixes)]
    return not bad, "; ".join(bad)


_CHECKS = {"CONF-01": c01, "CONF-02": c02, "CONF-03": c03, "CONF-04": c04, "CONF-05": c05, "CONF-06": c06, "CONF-07": c07,
           "CONF-08": c08, "CONF-09": c09, "CONF-10": c10, "CONF-11": c11, "CONF-12": c12, "CONF-13": c13}
assert tuple(_CHECKS) == CHECK_IDS


def _not_run(why):
    return [ConformanceResult("CONF-00", "the adapter's evidence bundles could be produced and loaded", False, why)] + \
           [ConformanceResult(i, TITLES[i], False, "not run: %s" % why) for i in CHECK_IDS]


def run_conformance(adapter, workdir) -> list:
    workdir = Path(workdir)
    x = _Ctx()
    x.adapter_prefixes = tuple(getattr(adapter, "module_prefixes", ()))
    try:
        for mode in (ENABLED, UNAVAILABLE):
            run = adapter.run(mode, workdir / mode)
            x.manifests[mode] = run.claims_manifest
            x.inputs[mode] = load_bundle(run.bundle_dir, run.trust_root)
            x.reports[mode] = verify_bundle(x.inputs[mode])
    except BundleError as ex:
        return _not_run("bundle could not be loaded (%s mode): %s" % (mode, ex))
    except ReportInvariantError as ex:
        return _not_run("the verifier refused the adapter's evidence (%s mode): %s" % (mode, ex))
    except Exception as ex:                           # an adapter that crashes cannot pass anything
        return _not_run("the adapter or loader raised in %s mode: %r" % (mode, ex))
    out = []
    for cid in CHECK_IDS:
        try:
            ok, detail = _CHECKS[cid](x)
        except Exception as ex:                       # a check that cannot be evaluated is a failure, never a pass
            ok, detail = False, "check could not be evaluated: %r" % ex
        out.append(ConformanceResult(cid, TITLES[cid], bool(ok), "" if ok else (detail or "failed")))
    return out


def assert_conforms(adapter, workdir):
    bad = [r for r in run_conformance(adapter, workdir) if not r.passed]
    if bad:
        raise AssertionError("adapter does not conform:\n" + "\n".join("  %s %s: %s" % (r.check_id, r.title, r.detail) for r in bad))
