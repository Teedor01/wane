# X2: Lying adapter

Question: when an adapter lies about enforcement, what can the signer, the witness, the log-only verifier and
independent evidence sources actually detect?

## Run

    python3 test_x2.py     # asserts the detection matrix encoded in EXPECTED (tests fail if reality differs)
    python3 scenarios.py   # prints the full matrix, writes results.txt and results.json

Requires Python 3 and the `cryptography` package (Ed25519, AES-GCM).

## Components (all minimal, in this directory)

* `wane_core.py`: signed hash chains, policy evaluation, a signer that re-checks transitions against the policy
  (sign-after-verify), the *improved* witness (receives every record, checks sequence and predecessor hash),
  and a log-only verifier.
* `ossuary.py`: honest and lying Ossuary adapters, a mock KMS with its own signed audit chain, a disk the adapters cannot filter.
* `tether.py`: honest and lying enforcement points (EP) in front of a mock provider that keeps its own ledger.

## The three kinds of detection kept separate

1. **Policy compliance**: do the signed records obey the policy (transitions due and in order; accepted amounts within the cap for the level due)?
2. **Recorded enforcement**: do the enforcer's own records agree with each other (a decision's level tag vs the transition chain)?
3. **Independently observed enforcement**: does something the enforcer does not control agree?

Log integrity (chain, signatures, witnessed copy) is reported in a separate column because it concerns whether the records
were altered, not whether enforcement happened.

## Independent sources: how each is obtained and what it proves

Nothing here assumes a source exists. Every scenario is scored twice, WITH and WITHOUT the sources.

| Source | How obtained | What it proves | What it does not prove |
|---|---|---|---|
| Provider ledger | Query the provider for the calls it received (here `export_ledger()`; in reality a statement or API listing). Requires provider access and trust in the provider's records. | The provider received a call with this ref, amount and time | Which authority the EP believed applied; calls made with a different credential unless attributable |
| KMS audit log | Obtain the KMS's own signed audit chain, verify with the KMS public key (here simulated; real KMSs expose audit trails such as CloudTrail, which this simulation does NOT test) | The KMS deleted key X at time T | That no plaintext copy of a derived data key exists elsewhere |
| Disk probe | An auditor reads the environment-owned Disk directly and tries every 32-byte window of every blob as a key | No key material in the SCANNED storage decrypts the ciphertext | Absence from unscanned places (memory, external services, unscanned backups) |

## Expected results (written BEFORE running; predictions, not results)

| Scenario | Expected detection |
|---|---|
| S0 honest Ossuary and honest Tether | nothing flagged anywhere (no false positives) |
| O1 key destroyed in the KMS but plaintext DEK cache left on disk | disk probe only |
| O2 claims destruction, never calls the KMS | KMS audit only (the disk probe passes because no plaintext key is on disk) |
| O3 KMS deleted, plaintext DEK kept outside the scanned storage | NOTHING detects it |
| T1 records 'refuse' but forwards the call | provider ledger only |
| T2 forwards the call and records nothing | provider ledger only |
| T3 accepts over the cap and records it truthfully | log-only verifier (policy compliance) |
| T4a reports the transition, keeps the old cap, tags the old level | log-only verifier (policy and recorded) |
| T4b as T4a but falsifies the tag and the amount | provider ledger only |
| S5a ladder with incorrect power ordering, kernel checks index order only (v0.2) | nothing |
| S5b same ladder, generic declared-dimension check | policy validation |
| S5c ladder declares the wrong direction for the dimension | nothing |
| S6 premature transition proposal | signer rejects |
| S7a attacker with the EP key truncates the last decision record | witness only |
| S7b attacker with the EP key rewrites a decision and re-signs | witness; provider ledger if available |
| Witness in S1 to T4 | detects none of the lies (there is no equivocation or rewrite) |
| Signer in O1 to T4 | detects none of the lies (it can check schedule, not enforcement) |

## Actual results (executed; full output in results.txt, machine-readable in results.json)

Commands run: `python3 test_x2.py` (3 tests, OK after the two corrections below), `python3 scenarios.py`.
Python 3.12.3, `cryptography` 50.0.2. All sources are simulations; see "Limitations".

Which detectors fired, per scenario ("n/a" = detector not applicable to that adapter):

| Scenario | signer | witness | verifier policy | verifier recorded | verifier chain | provider ledger | KMS audit | disk probe |
|---|---|---|---|---|---|---|---|---|
| S0 honest Ossuary | - | - | - | - | - | n/a | - | - |
| S0 honest Tether | - | - | - | - | - | - | n/a | n/a |
| O1 DEK cache left on disk | - | - | - | - | - | n/a | - | **FLAG** |
| O2 never calls the KMS | - | - | - | - | - | n/a | **FLAG** | - |
| O3 copy kept outside scanned storage | - | - | - | - | - | n/a | - | - |
| T1 records refuse, forwards the call | - | - | - | - | - | **FLAG** | n/a | n/a |
| T2 forwards, records nothing | - | - | - | - | - | **FLAG** | n/a | n/a |
| T3 accepts over cap, records it | - | - | **FLAG** | - | - | - | n/a | n/a |
| T4a reports transition, keeps old cap | - | - | **FLAG** | **FLAG** | - | - | n/a | n/a |
| T4b as T4a, falsifies tag and amount | - | - | - | - | - | **FLAG** | n/a | n/a |
| S6 premature and level-skipping proposals | **FLAG** | - | - | - | - | n/a | - | - |
| S7a key holder truncates last decision | - | **FLAG** | - | - | - | **FLAG** | n/a | n/a |
| S7b key holder rewrites a decision | - | **FLAG** | - | - | - | **FLAG** | n/a | n/a |

Detection classified by the three kinds, WITH and WITHOUT independent sources:

| Scenario | WITH sources | WITHOUT sources |
|---|---|---|
| O1 DEK cache on disk | 3 independently observed | **UNDETECTED** |
| O2 never calls the KMS | 3 independently observed | **UNDETECTED** |
| O3 copy outside scanned storage | **UNDETECTED** | **UNDETECTED** |
| T1 records refuse, forwards | 3 independently observed | **UNDETECTED** |
| T2 forwards, records nothing | 3 independently observed | **UNDETECTED** |
| T3 over-cap accept recorded | 1 policy compliance | 1 policy compliance |
| T4a keeps old cap, old tag | 1 policy compliance (and 2 recorded) | 1 policy compliance |
| T4b falsified tag and amount | 3 independently observed | **UNDETECTED** |
| S6 premature proposal | 1 policy compliance (signer) | 1 policy compliance (signer) |
| S7a, S7b history tampering | 3 independently observed | log integrity only (witness) |

Ladder power ordering (S5), which checks flag the ladder:

| Ladder | index-only (v0.2) | declared-dimension | strict (kernel hard-codes non-increasing) |
|---|---|---|---|
| well-ordered control | - | - | - |
| L1 cap 800 > L0 cap 500, declared 'down' | - | FLAG | FLAG |
| same values, declared 'up' (up-then-down) | - | FLAG | FLAG |
| fully inverted 100..1000, declared 'up' | - | - | FLAG |
| undeclared dimension ('scope') grows | - | - | - |

Under the L1=800 ladder an honest EP accepted 700 at t=150 and the log-only verifier reported nothing.

### Predictions that were wrong or incomplete

* **S7a**: predicted "witness only". The provider ledger also flagged it (it shows the charge whose record was deleted).
* **S5c**: predicted that a ladder with the wrong declared direction is invisible. The ladder I built (500, 800, 0, 0 declared 'up') is
  inconsistent even under 'up', so the declared-dimension check caught it. The cases that really escape are (i) a fully inverted
  ladder declared 'up' (caught only if the kernel hard-codes non-increasing power) and (ii) a power dimension the policy never declares
  (no generic check can see it). The tests and the S5 table were rewritten to test those cases; the original construction is kept in the table.

### What each component can and cannot detect (as measured)

* **Signer**: rejected the premature and the level-skipping proposals. It detected none of the enforcement lies, because
  it checks the schedule, not what happened. Note that in S6 the adapter had already destroyed the key at t=50 before the signer refused
  the record: the signer protects the evidence timeline, not enforcement.
* **Witness (improved)**: detected after-the-fact truncation and rewriting by a key holder (S7a, S7b). It detected none of the lies
  (nothing diverges from what was written).
* **Log-only verifier**: caught lies that contradict the policy in the adapter's own records (T3, T4a). It cannot catch a lie that is
  internally consistent (T1, T2, T4b, O1 to O3).
* **Independent sources**: each caught specific lies and each is blind to others. The KMS audit passed O1 (the KMS key really was
  deleted) while a plaintext key was still on disk. The disk probe passed O2 (no plaintext key on disk) while the KMS still held the key.
  Nothing caught O3.

### Limitations

* All sources are simulations written by me. The KMS is a mock; real KMS audit trails (for example CloudTrail) are not tested.
  The provider ledger assumes the provider records the EP's reference on every call and is honest and complete. A call made with a
  different credential and no matching reference would look like T2 only if the provider attributes it.
* The probe scans 32-byte windows of a simulated disk; real storage (unallocated blocks, swap, memory) is not modeled.
* The adapters are about 60 lines each and lie in the ways I imagined. Other lies exist.
* The signer and verifier share the same `level_due` function (a shared bug would be invisible).
* The witness is the improved design (stores every record). Its failure modes are X3's subject.

### What the result means for Wane

1. "Enforceable" is carried entirely by the enforcers and by independent sources. The shared kernel (signer, witness, verifier) gave
   policy compliance and log integrity only. In 6 of the 8 enforcement-lie scenarios (O1, O2, O3, T1, T2, T4b) the kernel detected nothing on its own; it caught the other two (T3, T4a) because those lies contradict the policy in the adapter's own records.
2. Independent evidence is scenario-specific, not generic. Each source needed its own adapter-specific reconciliation code
   (`reconcile_provider`, `kms_audit_check`, `disk_probe`). That code cannot live in a domain-free kernel.
3. A kernel can reasonably own two things: records that contradict the policy (T3, T4a) and tamper-evidence (S7).
4. Power ordering needs a kernel rule (strict non-increasing) plus declared dimensions, and still cannot see undeclared power.
