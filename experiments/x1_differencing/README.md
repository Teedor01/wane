# X1: Aggregate differencing against an Ossuary-style aggregate store

Question: after a record's detail (its decade bucket) has been cryptographically destroyed,
can an attacker still recover it from the *aggregate* store's history?

## Run

    python3 test_x1.py          # unit tests for the WAL/page parser (must pass first)
    python3 run_x1.py           # full experiment, writes results.json and results.txt

Requires Python 3 with the standard library only (sqlite3).

## Threat model (explicit attacker knowledge)

The attacker holds a copy of every system-controlled storage location AFTER the L1 key was destroyed:
the SQLite database file, its -wal file, and volume snapshots taken during operation. They also see
anything the app released publicly (dashboard histogram releases). The ciphertext rows in
`records` are undecryptable, but they remain, so:

* **A1 (order knowledge, assumed in all runs except the control):** the attacker knows record i is the i-th
  ingested record (SQLite rowids are monotonic; the evidence log and any request log give the same order).
  This is the weakest assumption that makes per-record harm possible, and it is realistic for any
  database that stores one row per record. The shuffle control removes it.
* **A2 (prior):** the attacker knows the public age-decade distribution (below).
* **A3 (known records, varied):** the attacker already knows the true bucket of a fraction q of the records.
* The attacker does NOT break AES and has no memory access (out of scope for this experiment).

Population prior over 8 decade buckets: 0.08, 0.26, 0.22, 0.17, 0.12, 0.08, 0.05, 0.02 (mode = bucket 1, 0.26).

## Attack

States (total T, histogram H) are collected from every channel the attacker can read. Sorting by T gives
consecutive observations; the difference H_j - H_{j-1} is the multiset of buckets of records T_{j-1}+1 .. T_j
(by A1). Known records (A3) are subtracted. Each remaining unknown record is guessed as the most frequent
remaining bucket (ties broken by the prior).

## Metrics and threshold

* **accuracy**: fraction of unknown, covered records guessed correctly.
* **baseline**: accuracy of guessing the prior mode on the same records (what the public prior alone gives).
* **advantage** = accuracy - baseline.
* **singleton rate**: fraction of unknown records alone in their interval (deterministic disclosure).

Pass criteria, both required:

1. singleton rate = 0 in every trial. A singleton is a certain disclosure, not a probability, and cannot be averaged away.
2. The upper bound of the 95% CI of the mean advantage is <= 0.05.

Why 0.05: the baseline is the 0.26 any holder of the public prior already has; 0.05 means at most one extra
correct guess per 20 records. With a few hundred records per trial and many seeds, the CI half-width is
well under 0.01, so 0.05 is several times the measurement resolution. This is a policy choice, not a theorem;
results are printed at thresholds 0.02, 0.05 and 0.10 so the sensitivity is visible.

## Expected results (written BEFORE running; predictions, not results)

* Final-histogram-only attacker (control): advantage about 0.
* Shuffle control (no order knowledge): advantage about 0 for every channel.
  **Correction made after the unit tests:** the control actually scores negative (about -0.08 to -0.12), because a
  misassigned interval guess does worse than guessing the prior mode. The correct claim is "advantage <= 0; a rational
  attacker without linkage falls back to the prior and gains exactly 0". The original prediction was imprecise.
* Per-record updates (B=1) with the WAL channel: large advantage and many singletons, since each commit is one record.
* Default WAL settings leak a window of recent states, not everything; autocheckpoint disabled leaks everything;
  TRUNCATE checkpoint after each flush and journal_mode=DELETE leak no WAL history.
* Batch sweep: advantage falls as batch size grows: B=10 about 0.12 to 0.16 (fails 0.05),
  B=25 about 0.05 to 0.08, B=50 about 0.02 to 0.04, B=100 below 0.02. Batching alone needs B of about 50 or more here.
* Releases at 10 plus snapshots at 15 leak more than either alone (the effective interval is gcd-like, 5).
* Known records (q=0.3) raise the advantage and create singletons even when B=10.
* Timer-based batching at low arrival rate produces singleton batches; a minimum-count flush rule removes them.

## Actual results (executed; full output in results.txt, machine-readable in results.json)

Command run: `python3 test_x1.py` (10 tests, OK) then `python3 run_x1.py` (16 s). 800 records per trial, 16 seeds.
Python 3.12.3, SQLite 3.45.1. "adv" is advantage over the 0.255 prior-only baseline, with a 95% CI half-width.
PASS@0.05 requires zero singletons in every trial AND upper CI bound <= 0.05.

| Scenario | states seen | singleton rate | adv | PASS@0.05 |
|---|---|---|---|---|
| Final histogram only (control) | 1 | 0 | +0.000 | PASS |
| Release every 100 | 8 | 0 | +0.014 +-0.004 | PASS |
| Release every 10 | 80 | 0 | +0.108 +-0.007 | FAIL |
| Snapshot every 50 | 16 | 0 | +0.030 +-0.005 | PASS |
| Snapshot every 15 | 53 | 0 | +0.079 +-0.005 | FAIL |
| Main db file only | 1 (62% coverage) | 0 | +0.003 +-0.003 | PASS |
| **WAL remnants, default settings, B=1** | 495 of 800 | **0.618** | **+0.462 +-0.005** | FAIL |
| Release@10 + snapshot@15 | 107 | 0 | +0.133 +-0.005 | FAIL (worse than either alone) |
| All channels | 535 | 0.618 | +0.510 +-0.005 | FAIL |
| Shuffle control (order unknown) | 495 | n/a | -0.054 +-0.007 | advantage <= 0, as corrected |

WAL hygiene at B=1: default 0.462 (495 states, 62% singletons); autocheckpoint off 0.745 (800 states, every record exact);
`wal_checkpoint(TRUNCATE)` after each flush 0.000; `journal_mode=DELETE` 0.000.

Batch size sweep (WAL autocheckpoint off, the worst-case persisted history):

| B | 1 | 2 | 5 | 10 | 25 | 50 | 100 |
|---|---|---|---|---|---|---|---|
| adv | +0.745 | +0.334 | +0.182 | +0.108 | +0.054 | +0.030 | +0.014 |
| PASS@0.05 | FAIL | FAIL | FAIL | FAIL | FAIL | PASS | PASS |

Auxiliary knowledge (fraction q of records already known):

| | q=0 | q=0.1 | q=0.3 | q=0.5 |
|---|---|---|---|---|
| B=10 | +0.108 | +0.116 | +0.141 | +0.177 |
| B=50 | +0.030 | +0.034 | +0.040 | +0.049 (FAIL@0.05: upper bound about 0.058) |
| B=100 | +0.014 | +0.018 | +0.022 | +0.031 |

Release frequency x batch size (attacker sees releases only): the effective interval is max(B, release period) at the
coarser alignment: B=1 with release every 10 equals B=10 (+0.108); B=10 with release every 1, 5 or 10 is still +0.108;
B=50 is +0.030 for every release frequency tested.

Timer vs count flushing: timer flush at 0.5 arrivals per tick gives 60% singleton batches and +0.572; at 3 per tick 5%
singletons and +0.246; at 20 per tick +0.064 (the same as count batches of 20). A timer with a minimum batch of 10
removes every singleton but still lands at +0.095 to +0.103 (fails 0.05).

### Predictions that were wrong or imprecise

* B=10 advantage was +0.108, a little below the predicted 0.12 to 0.16 (the conclusion is the same: fails 0.05).
* Known records at q=0.3 did NOT create singletons at B=10 (max singleton rate 0.002 at q=0.5). They raise the advantage instead.
* The shuffle control is negative, not about zero (see the correction above).

### What the results mean for Wane

1. **The claim "aggregates survive while L1 decays" is false at the granularity of the demo.** With per-record updates the
   attacker recovers every record's decade from the WAL (accuracy 1.0). Even with SQLite's default settings, stale WAL frames
   left after a checkpoint gave 62% exact disclosure.
2. **Hygiene removes the WAL channel completely** (TRUNCATE checkpoint, or no WAL): the measured advantage is 0.000. That is a
   concrete, testable control.
3. **Batching works only when the batch is large relative to the prior's skew.** At this prior (mode 0.26) a batch of 50 passes
   the 0.05 threshold and 25 does not. A demo with a few dozen records cannot show meaningful L1 protection.
4. **Cadences compose badly.** Two channels with different periods (10 and 15) leak more than either alone.
5. **Known records matter.** At q=0.5 even B=50 fails the threshold.
6. **Timer-based flushing is dangerous under low traffic.** A minimum-batch rule removes singletons but not the advantage.

### Limitations

* One attribute with 8 buckets and one hand-picked prior; the baseline and thresholds depend on the prior's skew.
* The attacker uses the mode of each interval. That is Bayes-optimal for accuracy when records in an interval are
  exchangeable, but it ignores any correlation with other fields (not modeled).
* Order knowledge (A1) is assumed; the shuffle control shows no gain without it.
* Snapshots are file copies taken between transactions, not mid-transaction crash images. synchronous=OFF was used for speed.
* SQLite 3.45.1 only. WAL reuse and checkpoint behavior may differ across versions.
* No encryption is simulated (not needed to test the aggregate channel). No noise or differential privacy was tested.
* 0.05 is a policy choice. The sweep shows B=25 fails it and B=50 passes it; a stricter 0.02 needs B=100.
