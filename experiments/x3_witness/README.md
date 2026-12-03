# X3: Witness fork and rollback

Question: does the v0.2 witness protocol prevent history replacement, equivocation and rollback, and does the
proposed improvement (the witness receives every record) change that?

## Run

    python3 test_x3.py     # asserts the outcome matrix predicted below (a failure means the prediction was wrong)
    python3 attacks.py     # prints the matrix, writes results.txt and results.json

Requires Python 3 and the `cryptography` package.

## The two witness designs

* **V1, the v0.2 protocol.** The witness receives signed checkpoints `(seq, head, prev_head)`. It checks the signer's signature,
  that `seq` strictly increases, that `prev_head` equals the head of the latest witnessed checkpoint, rejects a checkpoint that
  conflicts with a stored one (stored as equivocation evidence), keeps durable state, and cosigns `(seq, head)`.
  It never sees records. The signer checkpoints after every transition record by default.
* **V2, the proposed improvement.** The witness receives every signed record, checks the signature, `seq == last+1` and
  `prev == hash of its last record`, stores the record, cosigns `(seq, hash)`, and can return its stored records.

## Parties and what each is allowed to check

* **Signer**: holds the Ed25519 signing key. A *compromised signer* is an attacker with that key.
* **Witness**: separate keypair and durable state (unless a scenario says otherwise).
* **Relying party, witness-only (RP)**: holds only a head and its two signatures (signer and witness). It checks both signatures and nothing else.
* **Full-log verifier**: holds a complete log, the pinned signer and witness public keys, and the artifacts the witness stores
  (V1: its checkpoints; V2: its record copy). It checks signatures, sequence, hash links and agreement with the witness's artifacts.

An RP is *fooled* when it accepts a head that is not on the honest history. An attack is *prevented* when the witness refuses the
malicious submission. It is *detected* when the full-log verifier reports a finding.

## Expected results (written BEFORE running; predictions, not results)

| Attack | V1 (v0.2) | V2 (records) |
|---|---|---|
| A1 rewrite without the signer key | prevented, detected | prevented, detected |
| A2 compromised signer rewrites from seq 5 and shows a verifier the new log (no submission) | detected; RP not fooled | detected; RP not fooled |
| A3 compromised signer submits the rewritten branch to the witness (split view) | **witness cosigns the fork, RP FOOLED**; full-log verifier detects the inconsistency | prevented; RP not fooled; detected |
| A4 signer restored from an old backup: naive continuation | prevented (conflict) | prevented |
| A4 skip-ahead forgery after restore | **accepted, RP FOOLED**; verifier detects | prevented |
| A4 recovery of lost records | impossible (witness has only heads) | possible from the witness copy |
| A5 unwitnessed suffix | undetected; window up to 4 records at cadence 5 | undetected only for records not yet delivered (0 normally; k during a k-record outage) |
| A5b delete a non-transition tail record (approval) | undetected | detected |
| A6 honest catch-up after a witness outage | works | works |
| A6 fork during an outage | undetected until one branch is submitted, then the other is detected | same |
| A7 conflicting submissions at one sequence number | prevented | prevented |
| A8 restart with durable state | still prevents conflicts | still prevents conflicts |
| A8 witness state lost | **fork accepted** | **fork accepted** |
| A8 witness rolled back to an old backup | **fork accepted** | **fork accepted** |

## Actual results (executed; full output in results.txt, machine-readable in results.json)

Commands run: `python3 test_x3.py` (7 tests, OK after the corrections below), `python3 attacks.py`.
Python 3.12.3, `cryptography` 50.0.2. "prevented / detected / RP fooled" as defined above; `detected` always means the
full-log verifier consulting the CURRENT witness.

| Attack | V1 (v0.2 checkpoints) | V2 (records) |
|---|---|---|
| A1 rewrite without the signer key | yes / yes / no | yes / yes / no |
| A2 compromised signer rewrites from seq 5, shows a verifier | - / yes / no | - / yes / no |
| A3 compromised signer submits the branch (split view) | **no / yes / YES** | yes / yes / no |
| A4 restored signer: naive continuation | yes / yes / no | yes / yes / no |
| A4 restored signer: skip-ahead forgery | **no / yes / YES** | yes / yes / no |
| A4 recovery of the lost records | **impossible** (heads only) | **recovered** from the witness copy |
| A5 unwitnessed suffix: trailing records rewritable undetected | cadence 1: 0, cadence 5: **4** | normal: 0, outage of 3 records: **3** |
| A5b delete a non-transition tail record (approval) | **not detected** | detected |
| A6 honest catch-up after a witness outage | works | works |
| A6 fork during an outage | no finding before a branch is witnessed; then the other branch is flagged | same |
| A7 conflicting submissions at one seq | yes / yes / no (evidence of equivocation stored) | yes / yes / no (refused; nothing stored) |
| A8 witness restart with durable state | yes / yes / no | yes / yes / no |
| A8 witness state lost | **no / no / YES**; detected only by a party holding pre-loss artifacts | same |
| A8 witness rolled back to an old backup | **no / no / YES**; detected only by a party holding pre-rollback artifacts | same |

### Predictions that were wrong or incomplete

* My test asserted `detected = True` for A8 "state lost" and "rolled back" in both designs. With a consistent definition
  (the verifier consults the current witness) neither is detected: the witness itself now holds the fork. Only a party that kept the
  earlier cosigned artifacts can detect it (`detected_with_old_artifacts = yes`). The README prediction ("fork accepted") was right;
  my extra detection expectation was wrong.
* **Not predicted:** in A3 with V1, once the fork is cosigned the HONEST log also fails verification
  ("witnessed checkpoint 12 is beyond the log"). A compromised signer can poison verification for everyone, and V1 has no way to
  tell which side is honest. V2 does not have this problem (the honest log still verifies).

### What the results mean for Wane

1. **V1 does not prevent equivocation by a compromised signer.** It checks that a checkpoint's *claimed* predecessor matches; it cannot
   check that the new head extends the old one. The fork is cosigned, a witness-only relying party is fooled, and verification of the
   honest log is poisoned. The v0.2 witness claim (E2, E13) is not supported as written.
2. **V2 closes the gaps that V1 has** (A3, A4 skip-ahead, A4 recovery, A5b): it refuses inconsistent submissions, enables recovery from the
   witness copy, and detects deletion of records V1 never checkpointed. It costs the witness storing every record (here digests and
   levels, no sensitive values).
3. **Neither design closes the unwitnessed suffix.** The window is the records not yet delivered (cadence-bound for V1; outage-bound for V2).
   Rewriting a witnessed record is always detected; rewriting an undelivered one never is.
4. **Neither design survives loss or rollback of the witness's own state.** Both accept a fork and the relying party is fooled. Only a party that
   kept earlier cosigned artifacts detects it. This needs witness replication or a quorum, which was not built.
5. The evidence layer is generic: nothing in it knows about decay. It is a log-plus-witness design of the kind the C2SP witness specification already covers.

### Limitations

* A single in-process witness; no quorum, no network, no partitions, no concurrent signer instances racing.
* "Restart" is reloading a JSON file. Torn writes and fsync ordering were not tested.
* Records contain no timestamps; time, lateness and clock attacks were not modeled.
* V2 as implemented refuses a conflicting submission but does not store it as evidence.
* V1 uses the v0.2 rules exactly as written; a V1 variant with Merkle consistency proofs (as in the C2SP witness protocol) was not built,
  so this experiment compares V1 with V2, not with the full existing standard.
* Cryptography uses the `cryptography` library's Ed25519; no key compromise detection or rotation was modeled.
