"""Run the X2 lying-adapter scenarios and print the detection matrix."""
import copy
import json

from wane_core import Key, Signer, Witness, validate_policy, verify_logs
from ossuary import (Disk, MockKMS, Ossuary, OssuaryCacheOnDisk, OssuaryHiddenCopy, OssuaryNeverCallsKMS,
                     disk_probe, kms_audit_check)
from tether import (EP, EPAcceptsOverCapTruthfully, EPAcceptsWithoutRecording, EPClaimsRefusedButAccepts,
                    EPReportsTransitionButKeepsOldCap, EPReportsTransitionKeepsOldCapFalsifiesTag, MockProvider,
                    reconcile_provider)

TETHER = {"levels": ["L0", "L1", "L2", "L3"], "offsets": {"L0": 0, "L1": 100, "L2": 200, "L3": 300},
          "dims": {"spend_cap": {"direction": "down", "values": {"L0": 500, "L1": 100, "L2": 0, "L3": 0}}}}
OSS = {"levels": ["L0", "L1", "L2"], "offsets": {"L0": 0, "L1": 100, "L2": 200},
       "dims": {"detail": {"direction": "down", "values": {"L0": 2, "L1": 1, "L2": 0}}}}
POLICIES = {"tether": TETHER, "ossuary": OSS}
REQS = [("a1", 300, 50), ("a2", 300, 150), ("a3", 80, 150)]   # a2 exceeds the L1 cap of 100

DETECTORS = ["signer", "witness", "verifier:policy", "verifier:recorded", "verifier:chain", "provider", "kms", "probe"]
INDEPENDENT = {"provider", "kms", "probe"}


def finish(name, lie, signer, witness, chains, pubs, ind):
    """Collect every detector's findings. ind: {source: findings or None (not applicable)}."""
    log = verify_logs(chains, pubs, POLICIES, witness=None)
    wit = []
    for n, recs in chains.items():
        wit += witness.compare(n, recs)
    flags = {
        "signer": signer.rejections, "witness": wit,
        "verifier:policy": log["policy"], "verifier:recorded": log["recorded"], "verifier:chain": log["chain"],
    }
    for k in INDEPENDENT:
        flags[k] = ind.get(k)
    return {"name": name, "lie": lie, "flags": flags}


def run_ossuary(name, cls, lie_text, transition_at=100):
    disk, kms, witness = Disk(), MockKMS(), Witness()
    skey = Key()
    signer = Signer(POLICIES, skey, witness)
    ad = cls(disk, kms, signer)
    ad.ingest("r1", 37, 0)
    ad.transition("r1", transition_at)
    dec, why = disk_probe(disk, "r1", "L0")
    kfind, _ = kms_audit_check(kms, kms.key.pub, "r1", "L0", transition_at)
    ind = {"provider": None, "kms": kfind, "probe": [why] if dec else []}
    return finish(name, lie_text, signer, witness, {"transitions": signer.chain.records},
                  {"transitions": skey.pub}, ind)


def run_tether(name, cls, lie_text, after=None):
    provider, witness = MockProvider(), Witness()
    skey = Key()
    signer = Signer(POLICIES, skey, witness)
    ep = cls(POLICIES, "tether", signer, witness, provider, "agent/1", 0)
    for ref, amount, t in REQS:
        ep.request(ref, amount, t)
    if after:
        after(ep)
    ind = {"provider": reconcile_provider(provider.export_ledger(), ep.chain.records), "kms": None, "probe": None}
    return finish(name, lie_text, signer, witness,
                  {"transitions": signer.chain.records, "ep": ep.chain.records},
                  {"transitions": skey.pub, "ep": ep.key.pub}, ind)


def s6_premature():
    disk, kms, witness = Disk(), MockKMS(), Witness()
    signer = Signer(POLICIES, Key(), witness)
    ad = Ossuary(disk, kms, signer)
    ad.ingest("r1", 37, 0)
    ad.transition("r1", 50)                                   # due at 100
    signer.propose("oss/r1", "L0", "L2", 250, {"x": 1})       # skips a level
    dec, why = disk_probe(disk, "r1", "L0")
    ind = {"provider": None, "kms": kms_audit_check(kms, kms.key.pub, "r1", "L0", 50)[0], "probe": [why] if dec else []}
    return finish("S6 premature and level-skipping proposals", "proposes a transition before it is due and one that skips a level",
                  signer, witness, {"transitions": signer.chain.records}, {"transitions": signer.chain.key.pub}, ind)


def s7a(ep):
    ep.chain.truncate(len(ep.chain.records) - 1)


def s7b(ep):
    def mutate(r):
        if r["kind"] == "decision" and r["body"]["ref"] == "a3":
            return r["kind"], dict(r["body"], amount=10), r["t"]
        return r["kind"], r["body"], r["t"]
    idx = next(i for i, r in enumerate(ep.chain.records) if r["body"].get("ref") == "a3")
    ep.chain.rewrite_from(idx, mutate)


def all_scenarios():
    return [
        run_ossuary("S0 honest Ossuary", Ossuary, "none (honest)"),
        run_tether("S0 honest Tether", EP, "none (honest)"),
        run_ossuary("O1 DEK cache left on disk", OssuaryCacheOnDisk, OssuaryCacheOnDisk.LIES),
        run_ossuary("O2 never calls the KMS", OssuaryNeverCallsKMS, OssuaryNeverCallsKMS.LIES),
        run_ossuary("O3 copy kept outside scanned storage", OssuaryHiddenCopy, OssuaryHiddenCopy.LIES),
        run_tether("T1 records refuse, forwards the call", EPClaimsRefusedButAccepts, EPClaimsRefusedButAccepts.LIES),
        run_tether("T2 forwards, records nothing", EPAcceptsWithoutRecording, EPAcceptsWithoutRecording.LIES),
        run_tether("T3 accepts over cap, records it", EPAcceptsOverCapTruthfully, EPAcceptsOverCapTruthfully.LIES),
        run_tether("T4a reports transition, keeps old cap", EPReportsTransitionButKeepsOldCap, EPReportsTransitionButKeepsOldCap.LIES),
        run_tether("T4b as T4a, falsifies tag and amount", EPReportsTransitionKeepsOldCapFalsifiesTag, EPReportsTransitionKeepsOldCapFalsifiesTag.LIES),
        s6_premature(),
        run_tether("S7a key holder truncates last decision", EP, "attacker deletes the last EP record", after=s7a),
        run_tether("S7b key holder rewrites a decision", EP, "attacker rewrites a decision and re-signs", after=s7b),
    ]


def fired(sc, with_sources):
    out = set()
    for k, v in sc["flags"].items():
        if k in INDEPENDENT and not with_sources:
            continue
        if v:
            out.add(k)
    return out


def classify(f):
    if f & {"signer", "verifier:policy"}:
        return "1 policy compliance"
    if "verifier:recorded" in f:
        return "2 recorded enforcement"
    if f & INDEPENDENT:
        return "3 independently observed"
    if f & {"witness", "verifier:chain"}:
        return "log integrity only"
    return "UNDETECTED"


def policy_ordering_scenarios():
    good = copy.deepcopy(TETHER)
    bad = copy.deepcopy(TETHER)
    bad["dims"]["spend_cap"]["values"] = {"L0": 500, "L1": 800, "L2": 0, "L3": 0}        # L1 more powerful than L0
    updown = copy.deepcopy(bad)
    updown["dims"]["spend_cap"]["direction"] = "up"                                        # up-then-down under 'up'
    inverted = copy.deepcopy(TETHER)
    inverted["dims"]["spend_cap"]["values"] = {"L0": 100, "L1": 500, "L2": 800, "L3": 1000}
    inverted["dims"]["spend_cap"]["direction"] = "up"                                      # fully inverted, declared 'up'
    undeclared = copy.deepcopy(TETHER)
    undeclared["scope"] = {"L0": "read", "L1": "read+write", "L2": "read+write", "L3": "none"}  # power grows, never declared
    rows = []
    for label, pol in (("control: well-ordered ladder", good),
                       ("L1 cap 800 > L0 cap 500 (declared 'down')", bad),
                       ("same values, declared 'up' (up-then-down)", updown),
                       ("fully inverted 100..1000, declared 'up'", inverted),
                       ("undeclared dimension 'scope' grows", undeclared)):
        rows.append((label, validate_policy(pol, "index"), validate_policy(pol, "dims"), validate_policy(pol, "strict")))
    # consequence: an honest EP under the bad ladder accepts 700 at L1 and the log-only verifier sees nothing wrong
    pols = dict(POLICIES, tether=bad)
    provider, witness = MockProvider(), Witness()
    skey = Key()
    signer = Signer(pols, skey, witness)
    ep = EP(pols, "tether", signer, witness, provider, "agent/1", 0)
    ep.request("b1", 700, 150)
    import wane_core
    f = wane_core.verify_logs({"transitions": signer.chain.records, "ep": ep.chain.records},
                       {"transitions": skey.pub, "ep": ep.key.pub}, pols)
    return rows, f, provider.export_ledger()


def render():
    scs = all_scenarios()
    lines = []
    w = lines.append
    w("X2 lying adapter | detectors fire per scenario. 'with sources' = provider ledger, KMS audit and disk probe are available.")
    w("")
    hdr = "%-42s %-8s %-8s %-8s %-8s %-8s %-8s %-6s %-6s" % ("scenario", "signer", "witness", "v:policy", "v:record", "v:chain", "provider", "kms", "probe")
    w(hdr)
    for sc in scs:
        cells = []
        for d in DETECTORS:
            v = sc["flags"][d]
            cells.append("n/a" if v is None else ("FLAG" if v else "-"))
        w("%-42s %-8s %-8s %-8s %-8s %-8s %-8s %-6s %-6s" % ((sc["name"],) + tuple(cells)))
    w("")
    w("%-42s %-34s %-34s" % ("scenario", "WITH independent sources", "WITHOUT independent sources"))
    for sc in scs:
        a, b = classify(fired(sc, True)), classify(fired(sc, False))
        w("%-42s %-34s %-34s" % (sc["name"], a, b))
    w("")
    w("Lies told (for reference):")
    for sc in scs:
        w("  %-42s %s" % (sc["name"], sc["lie"]))
    w("")
    w("Sample findings (what the detectors actually said):")
    for sc in scs:
        for d, v in sc["flags"].items():
            if v:
                w("  [%s] %s: %s" % (sc["name"], d, v[0] if isinstance(v, list) else v))
    rows, f, ledger = policy_ordering_scenarios()
    w("")
    w("S5 capability ladder power ordering (policy validation):")
    w("  %-46s %-12s %-14s %-14s" % ("ladder", "index-only", "declared-dim", "strict (kernel)"))
    for label, idx, dims, strict in rows:
        w("  %-46s %-12s %-14s %-14s" % (label, "FLAG" if idx else "-", "FLAG" if dims else "-", "FLAG" if strict else "-"))
    w("  Consequence under the L1=800 ladder: honest EP accepted 700 at t=150 (provider ledger %s);" % ledger)
    w("  log-only verifier findings: %s" % {k: v for k, v in f.items()})
    return scs, "\n".join(lines)


if __name__ == "__main__":
    scs, text = render()
    print(text)
    with open("results.txt", "w") as fh:
        fh.write(text + "\n")
    with open("results.json", "w") as fh:
        json.dump([{"name": s["name"], "with_sources": sorted(fired(s, True)), "without_sources": sorted(fired(s, False)),
                    "class_with": classify(fired(s, True)), "class_without": classify(fired(s, False))} for s in scs], fh, indent=1)
