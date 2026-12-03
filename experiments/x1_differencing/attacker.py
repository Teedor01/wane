import math
import random

from ossuary_agg import NB, PRIOR, PRIOR_ORDER


def collect_states(obs, channels):
    """channels: list like ['wal', 'main', ('release', 10), ('snap', 15), 'final'] -> {T: hist}."""
    states = {0: [0] * NB}
    for ch in channels:
        if ch == "final":
            lst = [obs["final"]]
        elif ch == "wal":
            lst = obs["wal"]
        elif ch == "main":
            lst = obs["main"]
        else:
            kind, param = ch
            lst = obs[kind][param]
        for T, H in lst:
            states.setdefault(T, H)
    return states


def attack(truth, states, known, shuffle_rng=None):
    """Return dict of raw counts for one trial.

    known: set of record indices whose true bucket the attacker already knows (aux knowledge A3).
    shuffle_rng: if given, the attacker does NOT know ingestion order (control): the truth is permuted
    before scoring, destroying the record <-> interval link.
    """
    t = list(truth)
    if shuffle_rng is not None:
        shuffle_rng.shuffle(t)
    Ts = sorted(states)
    correct = unknown_total = singleton = base_correct = 0
    interval_sizes = []
    prior_mode = PRIOR_ORDER[0]
    for a, b in zip(Ts, Ts[1:]):
        delta = [states[b][k] - states[a][k] for k in range(NB)]
        if min(delta) < 0:
            continue  
        idx = range(a, min(b, len(t)))
        remaining = list(delta)
        unknown = []
        for i in idx:
            if i in known:
                remaining[truth[i] if shuffle_rng is None else t[i]] -= 1
            else:
                unknown.append(i)
        if not unknown or min(remaining) < 0:
            continue
        guess = max(PRIOR_ORDER, key=lambda k: (remaining[k], -PRIOR_ORDER.index(k)))
        for i in unknown:
            unknown_total += 1
            correct += (t[i] == guess)
            base_correct += (t[i] == prior_mode)
        if len(unknown) == 1:
            singleton += 1
        interval_sizes.append(len(unknown))
    return dict(unknown=unknown_total, correct=correct, base_correct=base_correct,
                singleton=singleton, intervals=interval_sizes)


def trial_metrics(truth, obs, channels, q=0.0, seed=0, shuffle=False):
    rng = random.Random(seed * 7919 + 13)
    known = {i for i in range(len(truth)) if rng.random() < q}
    states = collect_states(obs, channels)
    res = attack(truth, states, known, random.Random(seed + 99) if shuffle else None)
    u = res["unknown"]
    if u == 0:
        return dict(accuracy=float("nan"), baseline=float("nan"), advantage=float("nan"),
                    singleton_rate=0.0, coverage=0.0, mean_interval=float("nan"), n_states=len(states) - 1)
    acc, base = res["correct"] / u, res["base_correct"] / u
    mi = sum(res["intervals"]) / len(res["intervals"]) if res["intervals"] else float("nan")
    return dict(accuracy=acc, baseline=base, advantage=acc - base,
                singleton_rate=res["singleton"] / u, coverage=(u + len(known)) / len(truth),
                mean_interval=mi, n_states=len(states) - 1)


def summarize(rows):
    """rows: list of per-seed metric dicts -> mean, 95% CI half-width of advantage, max singleton rate."""
    rows = [r for r in rows if not math.isnan(r["advantage"])]
    n = len(rows)
    if n == 0:
        return None
    adv = [r["advantage"] for r in rows]
    mean = sum(adv) / n
    sd = math.sqrt(sum((x - mean) ** 2 for x in adv) / (n - 1)) if n > 1 else 0.0
    ci = 1.96 * sd / math.sqrt(n)
    return dict(
        n=n, advantage=mean, ci=ci, upper=mean + ci,
        accuracy=sum(r["accuracy"] for r in rows) / n,
        baseline=sum(r["baseline"] for r in rows) / n,
        singleton_mean=sum(r["singleton_rate"] for r in rows) / n,
        singleton_max=max(r["singleton_rate"] for r in rows),
        coverage=sum(r["coverage"] for r in rows) / n,
        mean_interval=sum(r["mean_interval"] for r in rows) / n,
        states=sum(r["n_states"] for r in rows) / n,
    )


def verdict(s, thr=0.05):
    if s is None:
        return "n/a"
    return "PASS" if (s["singleton_max"] == 0 and s["upper"] <= thr) else "FAIL"
