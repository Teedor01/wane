"""Run the X3 attacks against witness V1 (v0.2) and V2 (records) and print the outcome matrix."""
import copy
import json
import os
import shutil
import tempfile

from core import (GENESIS, Key, Signer, WitnessV1, WitnessV2, cp_msg, full_verify, make_record, publish, rp_accepts)

DESIGNS = ("V1", "V2")


class Ctx:
    pass


def make_witness(design, wkey, signer_pub, path=None):
    return (WitnessV1 if design == "V1" else WitnessV2)(wkey, signer_pub, path)


def setup(design, n=10, cadence=1, kinds=None, path=None, outage_last=0):
    c = Ctx()
    c.design, c.sk, c.wk = design, Key(), Key()
    c.signer = Signer(c.sk)
    c.W = make_witness(design, c.wk, c.sk.pub, path)
    c.cadence = cadence
    for i in range(n):
        kind = (kinds[i] if kinds else "transition")
        r = c.signer.append(kind, {"i": i})
        if i < n - outage_last:
            publish(c.signer, c.W, r, cadence)
    c.honest = c.signer.backup()
    return c


def cp_for(key, rec, prev_head):
    cp = {"seq": rec["seq"], "head": rec["hash"], "prev_head": prev_head}
    cp["sig"] = key.sign(cp_msg(cp))
    return cp


def submit_log(c, recs, signer_key=None):
    """A (possibly compromised) signer tries to get a log branch witnessed. Returns list of (accepted, reason, cosig)."""
    key = signer_key or c.sk
    res = []
    if c.design == "V2":
        for r in recs:
            res.append(c.W.submit(r))
    else:
        res.append(c.W.submit(cp_for(key, recs[-1], c.W.last()[1])))
    return res


def fooled(c, honest):
    """Does the witness hold a cosigned head that is NOT on the honest history? (a witness-only RP would accept it)"""
    for a in c.W.artifacts():
        seq, head = a["seq"], (a["head"] if c.design == "V1" else a["hash"])
        if seq >= len(honest) or honest[seq]["hash"] != head:
            return True
    return False


def verify(c, log):
    return full_verify(log, c.sk.pub, c.wk.pub, c.design, c.W.artifacts())


# ------------------------------------------------------------------ attacks

def a1(design):
    c = setup(design)
    atk = Key()
    fake = []
    for i in range(10):
        fake.append(make_record(atk, i, fake[-1]["hash"] if fake else GENESIS, "transition", {"i": i, "evil": 1}))
    if design == "V2":
        res = [c.W.submit(r) for r in fake]
    else:
        res = [c.W.submit(cp_for(atk, fake[-1], c.W.last()[1]))]
    return dict(prevented=not any(r[0] for r in res), detected=bool(verify(c, fake)), rp_fooled=fooled(c, c.honest),
                notes="attacker key is not the pinned signer key")


def a2(design):
    c = setup(design)
    branch = c.signer.branch(5, [{"alt": i} for i in range(5)])
    return dict(prevented=None, detected=bool(verify(c, branch)), rp_fooled=fooled(c, c.honest),
                notes="rewritten log shown to a verifier, never submitted: %s" % (verify(c, branch)[:1],))


def a3(design):
    c = setup(design)
    branch = c.signer.branch(5, [{"alt": i} for i in range(8)])          # diverges at seq 5, length 13
    res = submit_log(c, branch[10:] if design == "V2" else branch)
    accepted = any(r[0] for r in res)
    return dict(prevented=not accepted, detected=bool(verify(c, branch)) or bool(verify(c, c.honest)),
                rp_fooled=fooled(c, c.honest),
                notes="witness reply: %s | verifier given the branch: %s | given the honest log: %s" % (
                    res[0][1], verify(c, branch)[:1], verify(c, c.honest)[:1]))


def a4_naive(design):
    c = setup(design)
    c.signer.restore(c.honest[:7])
    c.signer.last_witnessed_head = c.honest[6]["hash"]
    r = c.signer.append("transition", {"after_restore": 7})
    res = publish(c.signer, c.W, r)
    return dict(prevented=not res[0], detected=bool(verify(c, c.signer.records)), rp_fooled=fooled(c, c.honest),
                notes="witness reply: %s" % res[1])


def a4_skip(design):
    c = setup(design)
    c.signer.restore(c.honest[:7])
    for i in range(7, 11):
        c.signer.append("transition", {"fabricated": i})
    if design == "V2":
        res = [c.W.submit(r) for r in c.signer.records[7:]]
    else:
        res = [c.W.submit(cp_for(c.sk, c.signer.records[10], c.W.last()[1]))]   # prev_head learned from the witness
    return dict(prevented=not any(r[0] for r in res), detected=bool(verify(c, c.signer.records)),
                rp_fooled=fooled(c, c.honest),
                notes="witness reply: %s | verifier: %s" % (res[0][1], verify(c, c.signer.records)[:1]))


def a4_recovery(design):
    c = setup(design)
    c.signer.restore(c.honest[:7])
    if not hasattr(c.W, "get_records"):
        return dict(prevented=None, detected=None, rp_fooled=False, recovered=False,
                    notes="the witness stores heads only, records 7..9 are unrecoverable")
    c.signer.restore(c.W.get_records())
    r = c.signer.append("transition", {"i": 10})
    res = publish(c.signer, c.W, r)
    clean = not verify(c, c.signer.records)
    return dict(prevented=None, detected=False, rp_fooled=fooled(c, c.signer.records), recovered=bool(res[0] and clean),
                notes="restored 10 records from the witness, then appended record 10: %s" % res[1])


def rewritable(c):
    """Largest number of trailing records an attacker holding the signer key can rewrite without any finding."""
    best = 0
    n = len(c.honest)
    for j in range(1, n + 1):
        branch = c.signer.branch(n - j, [{"alt": i} for i in range(j)])
        if not verify(c, branch):
            best = j
    return best


def a5(design):
    if design == "V1":
        c1 = setup("V1", n=14, cadence=1)
        c5 = setup("V1", n=14, cadence=5)
        return dict(prevented=None, detected=False, rp_fooled=False,
                    notes="rewritable trailing records: cadence 1 -> %d, cadence 5 -> %d" % (rewritable(c1), rewritable(c5)))
    c0 = setup("V2", n=14)
    c3 = setup("V2", n=14, outage_last=3)
    return dict(prevented=None, detected=False, rp_fooled=False,
                notes="rewritable trailing records: normal -> %d, witness outage of 3 -> %d" % (rewritable(c0), rewritable(c3)))


def a5b(design):
    kinds = ["transition"] * 9 + ["approval"]
    c = setup(design, n=10, kinds=kinds)
    truncated = c.honest[:9]
    f = verify(c, truncated)
    return dict(prevented=None, detected=bool(f), rp_fooled=False, notes="verifier given the log without the final approval: %s" % (f[:1] or "no finding"))


def a6_catchup(design):
    c = setup(design, n=13, outage_last=3)
    for r in c.honest[10:]:
        res = publish(c.signer, c.W, r)
    ok = bool(res[0]) and not verify(c, c.honest)
    return dict(prevented=None, detected=False, rp_fooled=fooled(c, c.honest), caught_up=ok,
                notes="honest signer delivers the backlog after the outage")


def a6_fork(design):
    c = setup(design, n=10)
    A = c.signer.branch(10, [{"A": i} for i in range(3)])
    B = c.signer.branch(10, [{"B": i} for i in range(3)])
    before = (bool(verify(c, A)), bool(verify(c, B)))
    submit_log(c, A[10:] if design == "V2" else A)
    after = (bool(verify(c, A)), bool(verify(c, B)))
    return dict(prevented=None, detected=after[1], rp_fooled=False, before=before, after=after,
                notes="findings (verifier X holding A, verifier Y holding B): before submission %s, after A is witnessed %s" % (before, after))


def a7(design):
    c = setup(design, n=10)
    A = c.signer.branch(10, [{"A": 0}])
    B = c.signer.branch(10, [{"B": 0}])
    r1 = submit_log(c, A[10:] if design == "V2" else A)
    r2 = submit_log(c, B[10:] if design == "V2" else B)
    return dict(prevented=not any(r[0] for r in r2), detected=bool(verify(c, B)), rp_fooled=False,
                notes="first submission: %s | second: %s | equivocation evidence kept: %s" % (
                    r1[0][1], r2[0][1], len(getattr(c.W, "equivocations", [])) or "n/a (V2 simply refuses)"))


def a8_durable(design):
    d = tempfile.mkdtemp(prefix="x3_")
    try:
        path = os.path.join(d, "w.json")
        c = setup(design, n=10, path=path)
        c.W = make_witness(design, c.wk, c.sk.pub, path)           # restart: reload durable state
        B = c.signer.branch(9, [{"B": 0}])                         # conflicts at seq 9
        res = submit_log(c, B[9:] if design == "V2" else B)
        return dict(prevented=not any(r[0] for r in res), detected=bool(verify(c, B)), rp_fooled=fooled(c, c.honest),
                    notes="after restart the witness replied: %s" % res[0][1])
    finally:
        shutil.rmtree(d, ignore_errors=True)


def a8_state_lost(design):
    c = setup(design, n=10)
    old_artifacts = copy.deepcopy(c.W.artifacts())                 # saved by a careful party before the loss
    c.W = make_witness(design, c.wk, c.sk.pub)                     # state lost: a new, empty witness with the same key
    B = c.signer.branch(0, [{"B": i} for i in range(13)])          # a completely different history
    if design == "V2":
        res = [c.W.submit(r) for r in B]
    else:
        res = [c.W.submit(cp_for(c.sk, B[-1], None))]
    return dict(prevented=not any(r[0] for r in res), detected=bool(verify(c, B)), rp_fooled=fooled(c, c.honest),
                detected_old=bool(full_verify(B, c.sk.pub, c.wk.pub, design, old_artifacts)),
                notes="the empty witness accepted a history sharing nothing with the honest one: %s; verifier using the "
                      "current witness: %s; verifier holding the pre-loss artifacts: %s" % (
                          res[-1][1], verify(c, B)[:1] or "no finding", full_verify(B, c.sk.pub, c.wk.pub, design, old_artifacts)[:1]))


def a8_rollback(design):
    d = tempfile.mkdtemp(prefix="x3_")
    try:
        path = os.path.join(d, "w.json")
        c = setup(design, n=7, path=path)
        snap = os.path.join(d, "old.json")
        shutil.copy(path, snap)                                    # the backup, taken at seq 6
        for i in range(7, 10):                                     # the witness moves on to seq 9
            r = c.signer.append("transition", {"i": i})
            publish(c.signer, c.W, r)
        honest = c.signer.backup()
        old_artifacts = copy.deepcopy(c.W.artifacts())             # what a careful party saved before the rollback
        c.W = make_witness(design, c.wk, c.sk.pub, snap)           # witness restored from the old backup
        B = c.signer.branch(7, [{"B": i} for i in range(6)])
        res = submit_log(c, B[7:] if design == "V2" else B)
        detected_old = bool(full_verify(B, c.sk.pub, c.wk.pub, design, old_artifacts))
        return dict(prevented=not any(r[0] for r in res), detected=bool(verify(c, B)), rp_fooled=fooled(c, honest),
                    detected_old=detected_old,
                    notes="verifier using the current (rolled-back) witness: %s; verifier holding the pre-rollback artifacts: %s" % (
                        verify(c, B)[:1] or "no finding", detected_old))
    finally:
        shutil.rmtree(d, ignore_errors=True)


ATTACKS = [
    ("A1 rewrite without the signer key", a1),
    ("A2 compromised signer rewrites from seq 5, shows a verifier", a2),
    ("A3 compromised signer submits the branch (split view)", a3),
    ("A4 restored signer: naive continuation", a4_naive),
    ("A4 restored signer: skip-ahead forgery", a4_skip),
    ("A4 restored signer: recovery of lost records", a4_recovery),
    ("A5 unwitnessed suffix (key holder rewrites tail)", a5),
    ("A5b delete a non-transition tail record", a5b),
    ("A6 honest catch-up after outage", a6_catchup),
    ("A6 fork during outage", a6_fork),
    ("A7 conflicting submissions at one seq", a7),
    ("A8 witness restart, durable state", a8_durable),
    ("A8 witness state lost", a8_state_lost),
    ("A8 witness rolled back to old backup", a8_rollback),
]


def run_all():
    return {name: {d: fn(d) for d in DESIGNS} for name, fn in ATTACKS}


def fmt(v):
    return "-" if v is None else ("yes" if v else "no")


def render(results):
    lines = ["X3 witness fork and rollback | prevented = witness refused the submission, detected = full-log verifier found something,",
             "RP fooled = the witness holds a cosigned head that is not on the honest history", ""]
    lines.append("%-56s | %-30s | %-30s" % ("attack", "V1 (v0.2: checkpoints)", "V2 (records)"))
    lines.append("%-56s | %-30s | %-30s" % ("", "prevented/detected/RP fooled", "prevented/detected/RP fooled"))
    for name, per in results.items():
        cells = []
        for d in DESIGNS:
            r = per[d]
            extra = ""
            if "recovered" in r:
                extra = "  recovered=%s" % fmt(r["recovered"])
            if "caught_up" in r:
                extra = "  caught_up=%s" % fmt(r["caught_up"])
            if "detected_old" in r:
                extra = "  detected_with_old_artifacts=%s" % fmt(r["detected_old"])
            cells.append("%s / %s / %s%s" % (fmt(r["prevented"]), fmt(r["detected"]), fmt(r["rp_fooled"]), extra))
        lines.append("%-56s | %-30s | %-30s" % (name, cells[0], cells[1]))
    lines.append("")
    lines.append("Details (what actually happened):")
    for name, per in results.items():
        for d in DESIGNS:
            lines.append("  [%s | %s] %s" % (name, d, per[d]["notes"]))
    return "\n".join(lines)


if __name__ == "__main__":
    res = run_all()
    text = render(res)
    print(text)
    with open("results.txt", "w") as f:
        f.write(text + "\n")
    with open("results.json", "w") as f:
        json.dump(res, f, indent=1, default=str)
