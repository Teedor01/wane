# Wane: implementation notes (decisions made within the approved architecture)

The architecture (`Wane_Architecture.md`) is the source of truth. Entries here are implementation decisions inside it.

| ID | Decision | Why |
|---|---|---|
| D-01 | Python 3.12, `src/` layout, venv, pinned ranges in `requirements*.txt`. Services use the stdlib HTTP server and `urllib`. | Fewest dependencies; the Docker images only need `cryptography` and `PyJWT`. |
| D-02 | Canonical JSON profile **WANE-CJSON-1** (`kernel/canonical.py`): integers only (|n| <= 2^63-1), no floats, sorted keys, UTF-8, no whitespace. It is deliberately smaller than RFC 8785 and is **not** claimed to be RFC 8785. | Money is integer minor units, so floats never need a canonical form. |
| D-03 | Every signature is over `"wane/<context>\0" || message`; record signatures use context `record/<chain_id>`. | Prevents cross-purpose and cross-chain replay (tested). |
| D-04 | Policy dimensions have exactly two generic types: `max` (non-increasing) and `set` (subset only). A dimension declares `applies_to`, the request attribute it limits. There is no direction field, so a direction cannot be overridden. Sets are stored sorted without duplicates. | Strict power order (architecture 4.2) with no domain logic in the kernel. |
| D-05 | **Restoration re-anchors the schedule.** Restoring to level *k* at time *r* sets the effective anchor to `r - offset(k)`, so the pure `level_due(policy, anchor, now)` works unchanged and later levels fall due after the ladder's own spacing. The verifier's timeline uses `(effective_time, seq, effective_anchor)` tuples; it picks `max(ev)[2]` where `ev` filters to entries whose `effective_time <= decision.effective_time`, so a decision before the restoration uses the pre-restoration anchor, not the new one. Two verifier-level regression tests cover this: (a) a decision recorded between the last decay and a restoration must evaluate at the decayed level; (b) a partial restoration to L1 (not L0) must anchor the subsequent decay at `restoration_time - offset(L1)`. | The architecture does not say how decay continues after a restoration. |
| D-06 | Record body field names are fixed in `kernel/records.py` (`BODY_SCHEMAS`). `approval` carries the approver's signature (`approver_signature`) so the verifier can check it. `request_decision` carries `clock_mark`, `agent_key_id`, `grant_id`, `request_nonce` and `reasons` so replay state can be rebuilt from the witness copy. | Verifier independence and recovery (architecture 7.3). |
| D-07 | The issuer of grants and revocation snapshots is the **Transition Signer's key** (no extra role key). JWTs use header `typ = wane-grant+jwt`, so a grant can never be confused with a record signature. | Keeps the architecture's key list unchanged. |
| D-08 | The request proof will be a **custom** Ed25519-signed structure and is **not** DPoP or RFC 9449. | Do not claim a standard that is not implemented. |
| D-09 | All times are integer seconds passed in explicitly. Services read the clock only at their edges. | Pure, deterministic evaluator (K-9). |
| D-10 | Three chains, one authorized author role each (`transitions` = signer, `adapter` = EP, `observations` = observer). Sequence ownership: the single writer allocates `seq` under a lock and a SQLite transaction. A second writer with the same key causes a witness conflict and halts the writer. | Architecture 5.3 and 6. |
| D-11 | Witness-before-effect: the writer persists the exact record as `pending`, submits that exact record, validates the acknowledgement, and only then marks it `witnessed`. A lost acknowledgement is retried by resubmitting the identical record; the witness returns the original acknowledgement. The writer also reads the witness head before each append and refuses to sign while behind it. | Architecture 5.3 and 6.4. |
| D-12 | The verifier evaluates claims from the **witness copy** plus the locally held unwitnessed suffix, so truncating or editing a local log cannot hide or change a witnessed record. | A local copy is attacker-controlled. |
| D-13 | Level 3 `CORROBORATED` comes only from a valid, witnessed observation by a pinned observer key. A signed provider snapshot may **contradict** a claim but never upgrades one. A contradiction from either source overrides positives. | "Never upgrade" rule. |
| D-14 | `verify_bundle` runs `check_report` on its own output and raises if any status lacks an evidence reference or a reason, if `CORROBORATED` lacks an observation record, or if the word "verified" or any aggregate score appears. | Architecture 8.2. |
| D-15 | Docker: Docker Hub is unreachable in the development sandbox, so `scripts/build_local_base_image.sh` builds `wane-base:local` from the host Python 3.12. Dockerfiles must take `ARG BASE_IMAGE` (default `python:3.12-slim`). The Compose topology is not weakened. | Real Docker, same topology, different base image. |

## Testing notes

* Hypothesis profile `default` = 100 examples, `WANE_THOROUGH=1` = 1000. The never-upgrade property (K-5) always runs 1000.
* `scripts/mutation_check.py` injects one bug at a time and requires the named tests to fail. A surviving mutant found two real gaps so far: our own algorithm pin in grants (PyJWT's incidental key-type checks were hiding its absence) and a vacuous random-kill crash test (the child finished before the kill). Both were fixed by strengthening the tests, not by weakening anything.
* SIGKILL tests prove process-crash safety. They do **not** prove power-loss durability.


## Stage 3 and Stage 4 decisions (added in the continuation session)

**D-16. Loader and CLI live in `wane/evidence/`, not `wane/verifier/`.** The verifier package's purity test forbids `os`/`sys` imports. File and stream I/O is needed for a CLI, so it sits beside the verifier in `wane.evidence` (own purity test: no adapter code, no dynamic execution, no clock). `wane/verifier/__main__.py` is a two-line shim.

**D-17. Evidence bundle format `wane-evidence-bundle-1`.** Strict manifest (no path-bearing keys), chains as JSONL, optional witness export, checkpoints, snapshots and enqueue times. The trust root is NEVER read from a bundle; it is `--trust-root`. The verifier never reads the wall clock: `--now`, or the bundle's `created_time`, else exit 2.

**D-18. Witness export is a copy, and the view re-verifies it.** `ExportedWitnessView` verifies every cosignature and recomputes every record hash (the verifier itself does not call `verify_ack`). An export alone cannot show freshness or rollback; only a separately held checkpoint can (the blind spot is pinned by a test).

**D-19. Conformance suite (13 checks) judges an adapter only through its evidence.** Adapter supplies `run(mode, workdir)` for `observer_enabled` and `observer_unavailable`, a claims manifest and its module prefixes. A check that cannot be evaluated counts as failed. Eight defective stubs prove the suite can fail.

**D-20. Mutation harness never writes bytecode.** A same-size mutation restored in the same second left stale `.pyc` of the mutant (mtime-in-seconds plus size check) and corrupted a later test run. The harness now runs with `-B` and deletes the target's cached bytecode.

**D-21. Request outcomes and pre-decision rejection.** Requests with an invalid grant or proof, unregistered capability, reused nonce or reused request id are REJECTED before the decision stage and create no record, so the verifier's nonce-uniqueness rule is never tripped by a replay. Only requests that reach the decision stage get a `request_decision`. An identical re-send of a signed request returns the original outcome (idempotent retry); the same nonce with a different proof is a replay.

**D-22. Grant binding.** The agent key is bound through `sub` (the agent key id) and the proof carries the public key; capability and policy hash are grant claims. Level and limits are NOT embedded in the grant: they come from the signed policy evaluated at the effective time. This is a narrower binding than architecture 7.2 lists.

**D-23. EP state is a cache of the witnessed chain.** `recover()` rebuilds nonces, the high-water mark and operation progress from the witnessed adapter chain, discards a reserved-but-never-witnessed request, and completes authorized operations by provider lookup, then charge, using the same idempotency reference. Nonces are kept without a retention window (not implemented). After local state loss an identical retry cannot be told from a replay and is refused (conservative).

**D-24. INTERIM: the EP ignores restorations.** The schedule anchor comes only from the witnessed registration until Stage 5 implements approval validation, so an unvalidated restoration cannot raise authority.

**D-25. The observer holds only the read-only credential and its own key.** Verdicts: MATCHED to CORROBORATED, MISMATCHED and ACCEPTED_NO_CHARGE to CONTRADICTED, PENDING to INCONCLUSIVE. It writes nothing when no valid snapshot exists. An unattributed charge gets no observation (nothing to refer to); the verifier raises it from the snapshot.

**D-26. Compose topology.** Three `internal: true` networks as in 7.1; each service mounts only its own directory; Policy Authority and approver keys are root-only in `offline/` and mounted nowhere; containers are read-only, cap-dropped, non-root. The isolation probe runs inside the agent container, is checked by tests that also inspect the real container networks and mounts, and has a negative control.
