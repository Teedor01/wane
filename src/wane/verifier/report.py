"""Report vocabulary and the report-generation invariants (architecture section 8.2). The verifier fails if a report violates them."""
import json
import re

FORMAT = "wane-assurance-report-1"
L1 = ("PASS", "FAIL")
L2 = ("RECORDED", "MISSING", "INCONSISTENT", "NOT APPLICABLE")
L3 = ("CORROBORATED", "CONTRADICTED", "PENDING", "OBSERVER UNAVAILABLE", "NOT INDEPENDENTLY OBSERVED", "NOT APPLICABLE")
L1_WITH_NA = L1 + ("NOT APPLICABLE",)


class ReportInvariantError(AssertionError):
    pass


def _strings(o):
    if isinstance(o, str):
        yield o
    elif isinstance(o, dict):
        for k, v in o.items():
            yield k
            yield from _strings(v)
    elif isinstance(o, list):
        for v in o:
            yield from _strings(v)


def check_report(report):
    """Raise ReportInvariantError unless the report obeys every status rule. Called before any report is returned."""
    if report.get("report_format") != FORMAT:
        raise ReportInvariantError("unknown report format")
    for s in _strings(report):
        if re.search(r"\bverified\b", s, re.IGNORECASE):
            raise ReportInvariantError("the word 'verified' must not appear in a report: %r" % s[:80])
    banned = {"score", "overall_score", "total_score", "grade", "confidence", "pass_rate", "success_rate"}
    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k.lower() in banned:
                    raise ReportInvariantError("no aggregate score may combine evidence levels (key %r)" % k)
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(report)
    for c in report["claims"]:
        for name, vocab in (("level1", L1_WITH_NA), ("level2", L2), ("level3", L3)):
            lv = c[name]
            if lv["status"] not in vocab:
                raise ReportInvariantError("%s status %r is not in the vocabulary" % (name, lv["status"]))
            if not lv.get("evidence") and not (isinstance(lv.get("reason"), str) and lv["reason"].strip()):
                raise ReportInvariantError("%s status %r for claim %s has neither evidence nor a reason" % (name, lv["status"], c["claim_id"]))
        l3 = c["level3"]
        if l3["status"] == "CORROBORATED":
            if not any(isinstance(e, dict) and e.get("chain_id") == "observations" for e in l3["evidence"]):
                raise ReportInvariantError("CORROBORATED requires a witnessed observation record as evidence (claim %s)" % c["claim_id"])
        if l3["status"] == "NOT INDEPENDENTLY OBSERVED" and l3.get("evidence"):
            raise ReportInvariantError("NOT INDEPENDENTLY OBSERVED must not carry positive evidence references")
        if c["level2"]["status"] == "RECORDED" and "adapter-asserted" not in c["level2"].get("reason", ""):
            raise ReportInvariantError("RECORDED must be labelled adapter-asserted (claim %s)" % c["claim_id"])
    for p in report["policy_state"]:
        if p["level1"]["status"] not in L1:
            raise ReportInvariantError("policy-state status is not PASS/FAIL")
        if not p["level1"].get("evidence"):
            raise ReportInvariantError("a policy-state check has no evidence reference")
    for f in report["integrity"]["findings"]:
        if not f.get("reason"):
            raise ReportInvariantError("an integrity finding has no reason")
    json.dumps(report)          # must be serializable
    return True
