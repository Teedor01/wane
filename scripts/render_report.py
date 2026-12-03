"""Render a verifier report (JSON from `python -m wane.verifier`) as one self-contained static HTML page. Standard library only.

It displays what the report says and nothing more: the three evidence levels stay separate, the limits text comes from the report,
and anything the report marks as not supplied is shown as such.
"""
import html
import json
import sys
from pathlib import Path

H = html.escape
CSS = ("body{font:16px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;background:#14111a;color:#e8e3ef}"
       "h1{margin:.2rem 0}.lead{font-size:1.25rem;color:#cfc6dd}table{border-collapse:collapse;width:100%;margin:1rem 0}"
       "td,th{border:1px solid #3a3347;padding:.4rem .6rem;text-align:left;vertical-align:top}th{background:#211c2b}"
       ".ok{color:#7ee0a1}.warn{color:#f0c36d}.bad{color:#ff7b7b}code{color:#b9a7ff;word-break:break-all}small{color:#a79db8}"
       "details{margin:.4rem 0}.box{border:1px solid #3a3347;padding:.6rem 1rem;margin:1rem 0;background:#1b1624}")
COLOR = {"PASS": "ok", "RECORDED": "warn", "CORROBORATED": "ok"}


def cell(level):
    st = level["status"]
    return '<span class="%s">%s</span>' % (COLOR.get(st, "bad"), H(st))


def render(report) -> str:
    claims = [c for c in report["claims"] if c["kind"] == "tether.decision"]
    findings = report["integrity"]["findings"]
    rows = []
    for c in claims:
        s = c["subject"]
        l3 = c["level3"]
        rows.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s<details><summary>scope and limits</summary><small>%s<br>"
                    "Scope: %s<br>Does not prove: %s</small></details></td></tr>" % (
                        H(str(s.get("action_id"))), H(str(s.get("decision"))), H(str(s.get("amount"))), cell(c["level1"]), cell(c["level2"]), cell(l3),
                        H(l3.get("proves", l3.get("reason", ""))), H(l3.get("scope", "")), H(l3.get("does_not_prove", ""))))
    cps = report["witness"]["checkpoints"]
    cp_text = ", ".join("%s: %s" % (k, v["status"]) for k, v in sorted(cps.items()))
    findings_html = "".join("<li class='bad'>%s: %s</li>" % (H(f["code"]), H(f["detail"])) for f in findings) or "<li class='ok'>none</li>"
    return """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Wane assurance report</title><style>%s</style></head><body>
<h1>Wane assurance report</h1>
<p class="lead">An AI agent's spending authority shrinks on a schedule. Each request is checked three ways, and the report keeps the three apart.</p>
<p><small>Run %s &middot; policy <code>%s</code> &middot; report format %s &middot; the provider is a simulated mock, not a real payment system</small></p>
<table><tr><th>Request</th><th>Decision</th><th>Amount</th><th>1. Consistent with signed policy</th><th>2. Recorded by the enforcement point</th><th>3. Observed independently (mock ledger)</th></tr>%s</table>
<div class="box"><b>Integrity findings</b><ul>%s</ul>
<b>Witness checkpoints</b> (saved trusted references used to detect rollback): %s.
<br><small>Level 2 is the enforcement point's own record (adapter-asserted). Level 3 is a separately keyed observer comparing against the mock provider's signed ledger snapshot; it does not cover any other provider or credential.</small></div>
</body></html>
""" % (CSS, H(str(report["run_id"])), H(report["policy"]["policy_hash"][:16]), H(report["report_format"]), "".join(rows), findings_html, H(cp_text))


def main(argv=None):
    a = sys.argv[1:] if argv is None else argv
    if len(a) != 2:
        print("usage: render_report.py REPORT.json OUT.html", file=sys.stderr)
        return 2
    out = Path(a[1])
    if out.exists():
        print("%s exists; refusing to overwrite" % out, file=sys.stderr)
        return 2
    out.write_text(render(json.loads(Path(a[0]).read_text())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
