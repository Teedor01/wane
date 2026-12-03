"""Run the X1 experiment matrix. Prints tables and writes results.json / results.txt."""
import json
import sys
import time

from attacker import summarize, trial_metrics, verdict
from ossuary_agg import run_trial

N = 800
SEEDS = list(range(16))
THRESHOLDS = (0.02, 0.05, 0.10)
OUT = []


def emit(line=""):
    print(line, flush=True)
    OUT.append(line)


def collect(policy, wal, snaps=(), releases=()):
    return [run_trial(1000 + s, N, policy, wal, snaps, releases) for s in SEEDS]


def evaluate(trials, channels, q=0.0, shuffle=False):
    rows = [trial_metrics(t, o, channels, q=q, seed=s, shuffle=shuffle) for s, (t, o) in zip(SEEDS, trials)]
    return summarize(rows)


def row(label, s):
    if s is None:
        emit("%-44s  (no usable observations)" % label)
        return
    v = " ".join("%s@%.2f" % (verdict(s, t), t) for t in THRESHOLDS)
    emit("%-44s states=%6.1f cov=%.2f interval=%6.1f single=%.3f(max %.3f) acc=%.3f base=%.3f adv=%+.3f+-%.3f  %s" % (
        label, s["states"], s["coverage"], s["mean_interval"], s["singleton_mean"], s["singleton_max"],
        s["accuracy"], s["baseline"], s["advantage"], s["ci"], v))
    RESULTS[label] = {k: (None if isinstance(x, float) and x != x else x) for k, x in s.items()}


RESULTS = {}


def main():
    t0 = time.time()
    emit("X1 aggregate differencing | records per trial=%d seeds=%d thresholds=%s" % (N, len(SEEDS), THRESHOLDS))
    emit("columns: states=distinct aggregate states observed, cov=fraction of records covered by an interval,")
    emit("interval=mean unknown records per interval, single=singleton rate, adv=advantage over the prior-only baseline")

    emit("\n=== E1: channels, per-record updates (B=1), default WAL settings ===")
    tr = collect(("count", 1), "default", snaps=(15, 50), releases=(10, 100))
    for label, ch in [
        ("final histogram only (control)", ["final"]),
        ("release every 100", [("release", 100)]),
        ("release every 10", [("release", 10)]),
        ("snapshot every 50", [("snap", 50)]),
        ("snapshot every 15", [("snap", 15)]),
        ("main db file only", ["main"]),
        ("WAL remnants (default settings)", ["wal"]),
        ("release@10 + snapshot@15 (E5)", [("release", 10), ("snap", 15)]),
        ("all channels", ["final", "main", "wal", ("release", 10), ("release", 100), ("snap", 15), ("snap", 50)]),
    ]:
        row(label, evaluate(tr, ch))
    row("shuffle control (WAL, order unknown)", evaluate(tr, ["wal"], shuffle=True))

    emit("\n=== E2: WAL hygiene at B=1 (attacker reads WAL + main db file) ===")
    for mode in ("default", "nockpt", "truncate", "delete"):
        tr = collect(("count", 1), mode)
        row("wal_mode=%s" % mode, evaluate(tr, ["wal", "main"]))

    emit("\n=== E3: batch size sweep (WAL autocheckpoint off = worst-case persisted history) ===")
    sweep = {}
    for B in (1, 2, 5, 10, 25, 50, 100):
        sweep[B] = collect(("count", B), "nockpt")
        row("count batch B=%d" % B, evaluate(sweep[B], ["wal"]))

    emit("\n=== E6: auxiliary knowledge (fraction q of records already known), WAL channel ===")
    for B in (10, 50, 100):
        for q in (0.0, 0.1, 0.3, 0.5):
            row("B=%d known-fraction q=%.1f" % (B, q), evaluate(sweep[B], ["wal"], q=q))

    emit("\n=== E4: release frequency x batch size (WAL truncated each flush, attacker sees releases only) ===")
    for B in (1, 10, 50):
        tr = collect(("count", B), "truncate", releases=(1, 5, 10, 25, 50))
        for r in (1, 5, 10, 25, 50):
            row("B=%d release every %d" % (B, r), evaluate(tr, [("release", r)]))

    emit("\n=== E7: timer-based vs count-based flushing (WAL channel, nockpt) ===")
    for label, pol in [
        ("timer flush, arrival rate 0.5/tick", ("timer", 0.5, 1)),
        ("timer flush, arrival rate 3/tick", ("timer", 3.0, 1)),
        ("timer flush, arrival rate 20/tick", ("timer", 20.0, 1)),
        ("timer + min batch 10, rate 0.5/tick", ("timer", 0.5, 10)),
        ("timer + min batch 10, rate 3/tick", ("timer", 3.0, 10)),
        ("count flush B=20 (reference)", ("count", 20)),
    ]:
        tr = collect(pol, "nockpt")
        row(label, evaluate(tr, ["wal"]))

    emit("\nelapsed %.0fs" % (time.time() - t0))
    with open("results.json", "w") as f:
        json.dump(RESULTS, f, indent=1)
    with open("results.txt", "w") as f:
        f.write("\n".join(OUT) + "\n")


if __name__ == "__main__":
    sys.exit(main())
