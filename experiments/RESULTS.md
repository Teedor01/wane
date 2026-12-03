# Wane X1 to X3: results and decision

All numbers below come from runs in this directory (Python 3.12.3, SQLite 3.45.1, cryptography 50.0.2). Every experiment
README lists its predictions (written before running), the actual results, which predictions were wrong, and limitations.
These are small simulations written by the same person who designed the architecture. They test specific claims; they do not
prove the architecture sound or unsound beyond those claims.

## What each experiment found

**X1, aggregate differencing (Ossuary).**
- With per-record aggregate updates, an attacker holding the SQLite files recovers every record's decade (accuracy 1.0, advantage +0.745)
  even after the L1 key is gone.
- SQLite's default WAL settings still leaked 62% of per-record states, from stale frames left after a checkpoint (advantage +0.462).
- `wal_checkpoint(TRUNCATE)` after each flush, or `journal_mode=DELETE`, removed the WAL channel completely (advantage 0.000).
- Batching alone passes the 0.05 threshold only at B of about 50 or more for this prior (B=25: +0.054 fails, B=50: +0.030 passes).
- Two release or snapshot cadences leak more than either alone (+0.133 vs +0.108 and +0.079).
- Timer-based flushing under low traffic produces singleton batches (60% at 0.5 arrivals per tick). A minimum batch size removes singletons but not the advantage.
- Known records raise the advantage (B=50 with q=0.5: +0.049, fails at the 0.05 threshold by its CI).

**X2, lying adapter.**
- Of 8 enforcement-lie scenarios the shared components (signer, witness, log-only verifier) detected 2 on their own (T3, T4a), both because the lie
  contradicts the policy in the adapter's own records. The other 6 (O1, O2, O3, T1, T2, T4b) were undetected without an independent source.
- Independent sources detected some and missed others: the provider ledger caught T1, T2, T4b; the KMS audit caught O2 but passed O1; the disk probe caught O1 but
  passed O2. Nothing caught O3 (a copy outside the scanned storage).
- The signer rejected premature and level-skipping proposals but cannot see enforcement. The witness caught after-the-fact truncation and rewriting by a key holder.
- A ladder with inverted power passes the v0.2 index-only check, is caught by a declared-dimension check only if the declaration is consistent, is caught by a
  kernel-hard-coded non-increasing rule when fully inverted, and is invisible when the power lives in an undeclared dimension.

**X3, witness fork and rollback.**
- The v0.2 witness (checkpoints only) cosigned a fork from a compromised signer (A3) and a skip-ahead forgery after a signer restore (A4). A witness-only relying party is fooled,
  and the honest log then fails verification, so the signer can poison verification.
- The record-receiving witness refused both, allowed recovery of lost records from its copy, and detected deletion of a non-transition tail record.
- Neither design detects rewriting of records not yet delivered to the witness (window: 4 records at cadence 5 for V1; the records produced during an outage for V2),
  and neither survives loss or rollback of the witness's own state.

## What survives, what does not

| Claim in v0.2 | Status after X1 to X3 |
|---|---|
| One policy engine enforces both information exposure and authority | **Not supported.** The shared components enforce nothing; enforcement and its independent observation are adapter-specific. |
| The independent verifier establishes enforcement | **Not supported.** It establishes consistency with the policy and the witnessed history. |
| Aggregates survive while L1 decays | **Supported only with specific hygiene** (WAL truncation, batches of about 50 or more for this prior, no finer persisted history). Fails otherwise. |
| The witness prevents equivocation and rollback | **Not supported for the v0.2 witness.** Supported for the record-receiving witness except for the unwitnessed suffix and loss or rollback of the witness's own state. |
| Records that contradict the policy are caught | Supported (T3, T4a, S6). |
| After-the-fact rewriting of witnessed records is detected | Supported with the record-receiving witness (and for checkpointed records with V1). |

## Decision: B, reframe Wane as a shared audit and verification layer with domain-specific enforcement

**Why not A.** The core claim of A is that the shared engine enforces common semantics. X2 shows it enforces none: 6 of 8 enforcement lies pass every shared check, and each
detection that worked came from adapter-specific code (`reconcile_provider`, `kms_audit_check`, `disk_probe`) that cannot live in a domain-free kernel. X1 shows
Ossuary's central guarantee depends on storage hygiene that is entirely adapter-level.

**Why B rather than C.** What the experiments did support is a reusable layer with a precise, testable contract: signed records, a witness that receives every record,
and a verifier that reports three separate assurance levels (policy compliance, recorded enforcement, independently observed enforcement) and says "not observed" when no
independent source exists. X2 showed that this separation is real: the same report cleanly distinguishes T3 (caught by the log alone) from T1 (caught only by the provider
ledger) from O3 (caught by nothing). That is a more honest output than "verified", and it is consistent with the two-app Skeleton Crew format.

**Why not C, and what would flip the decision.** C (one stronger application) would be simpler and likely easier to present in five seconds. The experiments do not decide
between B and C on judging merit; that is a judgment about time and demo clarity, not something these tests measure. I would move to C if any of these happens:

1. The independent source for one adapter cannot be built for real (not a mock) within two days. A simulated KMS audit log is not evidence of anything about a real KMS.
2. The record-receiving witness, the verifier and both adapters are not passing their tests by November 24.
3. A viewer cannot say what the demo shows within five seconds of seeing the assurance report.

If C: build the Tether side with the provider-ledger reconciliation, because that was the only independent source in these tests that could plausibly exist in a real
deployment (a payment provider's own records). Ossuary alone is a thin product; its most defensible contribution after X1 is as a measured-leakage auditor, which is a different project.

## What B may and may not claim

May claim: signed, witnessed records; detection of records that contradict a signed policy; detection of after-the-fact tampering with witnessed records; a verifier that
separates policy compliance, recorded enforcement and independently observed enforcement; measured reconstruction risk for aggregates under stated attacker knowledge.

May not claim: that the system enforces decay; that the verifier confirms keys were destroyed or requests refused; anonymization; protection against a compromised or rolled-back witness;
detection of records not yet witnessed; that any real KMS or provider behaves like the mocks.

## Required v0.2 amendments (not applied; the design document was left unchanged)

1. Section 3 witness: replace the checkpoint-only witness with a record-receiving witness (or a Merkle log with consistency proofs). State the unwitnessed-suffix window and the loss/rollback limit.
2. Section 0 and K9: restate the verifier's claim as policy compliance plus recorded consistency plus tamper-evidence, with independently observed enforcement as a separate, per-adapter, optional level.
3. Section 4: aggregates must be batched (B of about 50 or more for this prior) and persisted only at batch boundaries; the WAL must be truncated after each flush or not used; releases and snapshots must share one cadence. Replace "never recoverable" with the measured threshold and attacker model.
4. Section 2: the kernel must hard-code non-increasing power for decay ladders and say that undeclared power dimensions are outside its checks.
5. Section 8 and the test plan: add the lying-adapter scenarios with and without independent sources.
6. Section 9: the schedule must include building the independent sources for real, not as mocks.

## What these experiments did not test

Real KMS or provider integrations; real filesystem snapshots (only file copies between transactions); other SQLite versions; multi-attribute data and correlated fields;
noise or differential privacy; witness quorum or replication; clocks, timestamps and lateness; concurrent signers; crash-consistency of the witness's storage; key rotation or
compromise recovery; EP rollback and replay (the Tether side beyond the lying-EP scenarios); and the C2SP witness protocol itself.
