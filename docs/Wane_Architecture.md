# Wane: Final Architecture and Implementation Plan

**Date:** November 17, 2026  
**Event:** Kiroween 2026  
**Selected category:** Costume Contest  
**Status:** Architecture baseline for implementation  
**Implementation status:** No application code written

---

## 0. Executive decision

Wane demonstrates how a system can make time-dependent reductions in delegated authority auditable. Its shared foundation records policy, verifies signed history, receives records at an independent witness, and reports the strength and limits of the available evidence. It does not enforce application behavior by itself.

**The build is Tether only.** Ossuary-lite is deferred and is not part of the submission, demo, acceptance criteria, or critical path. Its earlier experiments remain research notes, not a second application. Skeleton Crew is therefore excluded because its rules require two distinct applications in separate repository folders.

The selected category is **Costume Contest**. The assurance report is the primary interface. Its visual language communicates evidence state: unobserved claims are ghosted, corroborated claims become solid, and contradictions appear cracked. Visual treatment must never make missing evidence look healthy.

The prototype uses Python 3.12, established cryptographic libraries, Docker Compose isolation, a mock provider with its own ledger, and a separate ledger observer. No custom cryptographic primitive is introduced. No real-provider, production-security, or universal exactly-once claim is made.

### Final decisions

| Decision | Final position |
|---|---|
| Application scope | Tether only |
| Ossuary-lite | Deferred; no implementation planned |
| Shared layer | Policy, deterministic evaluation, signed records, witness, verifier, conformance tests |
| Enforcement | Tether enforcement point (EP), outside the shared kernel |
| Runtime | Python 3.12 |
| Crypto | Established libraries only; Ed25519 signatures; no custom primitives |
| Isolation | Docker Compose is available and is the primary isolation approach |
| Request proof | Custom Ed25519-signed request proof, not described as DPoP or RFC 9449 compliant |
| Provider | Separate mock process and ledger; simulated independence only |
| Category | Costume Contest |
| UI | Evidence-first assurance report, ghosted until corroborated |
| Team assumption | One primary developer |
| Kiroween 2025 bonus | Not eligible; user did not register in 2025. Do not plan or claim this bonus. |

## 1. Product definition and non-claims

### 1.1 Core idea

Delegated authority should lose power according to a signed policy unless an authorized, explicit restoration occurs. A system that claims to have reduced authority should show what its policy says, what its enforcement point recorded, and what an independent source actually observed.

### 1.2 What Wane is

- A policy and evidence format for time-dependent capability reduction.
- A deterministic evaluator for policy timing and declared capability dimensions.
- A signed, hash-chained event history.
- A record-receiving witness that stores its own durable copy and acknowledges accepted records.
- A verifier that reports policy compliance, adapter assertions, independent observations, and integrity findings separately.
- A Tether application that places a credential-holding enforcement point between an agent and a mock provider.

### 1.3 What Wane is not

- It is not a new cryptographic primitive.
- It does not make a compromised enforcement point honest.
- It does not make the witness a truth oracle.
- It does not prove that an action happened merely because an adapter signed a record.
- It does not detect rewriting of records that have not reached the witness.
- It does not protect against a compromised or colluding witness, observer, provider, signer, Policy Authority, approver key, or host operating system.
- It does not claim production readiness, production security, arbitrary-provider exactly-once behavior, or a real payment integration.
- It does not build or claim to build Ossuary-lite.

## 2. Architecture

### 2.1 Components and responsibilities

| Component | Responsibility | Must not do |
|---|---|---|
| Policy Authority | Offline key signs canonical policy | Run as an online service |
| Transition Signer | Validates proposed policy transitions, signs records, appends to its chain, submits records to witness | Assert that enforcement happened |
| Witness | Validates signatures, sequence and predecessor; stores its own durable copy; acknowledges records; serves witnessed history | Interpret whether the event's meaning is true |
| Tether EP | Holds provider credential; authenticates requests; evaluates grants and policy; records decisions; calls provider | Expose provider credential or direct provider route to agent |
| Mock provider | Maintains its own ledger; enforces idempotency references; exposes read-only ledger snapshots | Share its database or write credential with EP |
| Ledger observer | Reads provider ledger and witnessed EP history; emits signed observations | Hold EP credential or alter provider ledger |
| Verifier | Checks trust roots, signatures, chains, policy, claims and observations; emits structured report | Import adapter code or infer observation from adapter records |
| Assurance page | Renders verifier JSON without changing status | Invent, upgrade, or suppress evidence states |

### 2.2 Shared foundation boundary

The shared foundation contains:

1. Canonical policy serialization and policy hashing.
2. Policy signature verification against a pinned Policy Authority key.
3. Pure policy-time evaluation.
4. Generic validation of declared `max` and `set` capability dimensions.
5. Signed records and hash-chain verification.
6. Record-receiving witness protocol.
7. Evidence-level verifier.
8. Adapter conformance tests.

It does **not** contain key custody, provider/KMS clients, credential handling, storage hygiene, provider reconciliation, adapter-specific leakage logic, or branches based on adapter identity.

### 2.3 Adapter contract

An adapter supplies:

- A signed policy and anchor registration.
- Its declared capability dimensions and their values at each level.
- Its enforcement implementation.
- A signed claim record for each required enforcement action.
- A claims manifest identifying the independent source, if any, that can corroborate each claim.
- A run mode with its observer enabled and a mode with the observer unavailable.

The kernel does not execute adapter code while verifying evidence.

### 2.4 Trust roots and signing keys

The prototype uses separate keys for:

- Policy Authority.
- Transition Signer.
- Tether adapter.
- Witness.
- Ledger observer.
- Approver.
- Mock provider statement signing.

The verifier loads a pinned trust-root file out of band. Each key has one explicit role. An observation signed by the adapter, signer, or provider-call credential is not accepted as an independent observer record. No key rotation is implemented in this prototype; this is a declared simplification.

### 2.5 Runtime and storage

- Python 3.12.
- `cryptography` for Ed25519 signatures and cryptographic hashing.
- PyJWT only if needed for signed grants, with EdDSA pinned and tested. No algorithm negotiation.
- SQLite for local durable state and the witness's durable store.
- Hypothesis for property-based tests.
- Integer minor units for monetary values; no floating-point policy arithmetic.
- Docker Compose for process and network separation.
- Canonical JSON serialization with a documented canonicalization rule before hashing/signing.

The policy evaluator is a pure function. It receives `now` as an explicit argument and performs no I/O, clock reads, randomness, or mutable global access.

## 3. Threat model and assurance claims

### 3.1 Adversaries in scope

| ID | Adversary | Capability |
|---|---|---|
| A1 | Evidence-store writer | Reads/writes local logs but has no signing keys |
| A2 | Compromised signer | Holds Transition Signer key and can create signed records |
| A3 | Agent/token holder | Replays, modifies, delays or forges requests and grants |
| A4 | Witness failure | Outage, process crash, state loss or rollback |
| A5 | Lying adapter | Claims enforcement that did not occur |
| A6 | Provider-call uncertainty | EP crashes before/after provider commit or loses response |

### 3.2 Explicitly out of scope

Compromised EP, compromised/colluding witness, compromised/colluding observer, compromised mock provider, compromised Policy Authority or approver key, host/OS compromise, memory scraping, out-of-band credential copies, side channels, key rotation, and malicious Docker host administration.

### 3.3 Evidence levels

| Level | Name | What it establishes | Source |
|---|---|---|---|
| 1 | Policy compliance | If the recorded events are true, they are consistent with the signed policy | Signed policy and records |
| 2 | Recorded enforcement | The adapter claims it performed the action, and its claim is consistent with the recorded transition state | Adapter-signed record |
| 3 | Independent observation | A separately keyed observer corroborates or contradicts the claim using an independent source | Witnessed observer record |

These levels are never collapsed into one score. Level 2 is not independent evidence. Level 3 is scoped to the source, time window, and facts the observer actually checked.

### 3.4 Claims the prototype may make

| Claim | Maximum evidence level | Qualification |
|---|---|---|
| A recorded event contradicting the signed policy is reported | 1 | Depends on integrity and correctness of the supplied policy and records |
| Rewriting/deleting a witnessed record is detected | Integrity | Only for history already received and retained by the witness |
| Witness refuses a record that does not extend its current chain | Integrity | Does not protect against witness compromise or rollback without an external checkpoint |
| No level-3 corroboration is shown without a pinned, distinct observer record | 3/report rule | Enforced by verifier tests |
| Agent cannot directly reach the mock provider in the tested Docker network | 3, scoped | Only for the tested agent container, network configuration and run |
| EP decision records reconcile with the mock provider ledger | 3, scoped | Mock provider only; depends on a complete signed snapshot |
| Replay of a previously witnessed nonce is refused | 2 | Under intact EP/witness state and stated recovery procedure |
| A crash at the tested provider-call boundaries does not create a duplicate mock charge | 2/3, scoped | Only with the mock provider's idempotency implementation and tested crash points |
| Revocation is enforced within the configured staleness bound | 2 | Only under clock, issuer-key and network assumptions stated in section 8.7 |

### 3.5 Claims explicitly prohibited

Do not claim tamper-proof, immutable, universally exactly-once, production-ready, secure, anonymous, cryptographically erased, independently verified enforcement, real-provider behavior, protection from a compromised EP/witness, or detection of unwitnessed-suffix rewriting.

## 4. Policy model and capability evaluation

### 4.1 Policy fields

A policy contains:

- `policy_id` and `version`.
- `anchor` and schedule definition.
- Ordered capability levels.
- Declared capability dimensions and types.
- Per-level values for every declared dimension.
- Maximum restoration level.
- Monetary unit and any per-action constraints.
- Policy Authority signature over canonical policy bytes.

A policy version is immutable for a run. Changing policy requires a new signed registration and a new run; silent in-place policy edits are rejected.

### 4.2 Supported capability dimensions

The prototype supports exactly two generic dimension types:

- `max`: a non-negative integer where a larger value means more authority, such as a maximum spend amount in minor units.
- `set`: a finite set of strings where a superset means more authority, such as allowed action classes.

The kernel validates every declared dimension at every level. For each adjacent lower-authority level:

- A `max` value may stay equal or decrease, never increase.
- A `set` may stay equal or shrink, never gain members.
- No trade-off is allowed: one dimension cannot increase merely because another decreases.
- Missing dimensions, unknown types, invalid values, and undeclared dimensions are errors.

The kernel cannot prove that an adapter has declared every real-world source of power. It can only check the dimensions the policy declares and the EP actually reads. The EP must obtain limits through `policy.limits(level)`. A conformance test records every limit read and fails if an undeclared field is accessed. This prevents accidental omissions, not malicious EP behavior.

### 4.3 Scheduled decay and restoration are different event types

The verifier treats these separately.

**Scheduled decay transition**
- Must move exactly to the next lower-authority level.
- Must not occur before `due_at`.
- Must preserve the same policy hash and capability identity.
- Must be monotonic in every declared dimension.

**Approval-authorized restoration**
- Is not a scheduled decay transition.
- Must reference a valid approval record signed by a pinned approver key.
- Must bind capability, target level, scope, expiry, nonce and evidence digest.
- Must consume the approval nonce atomically and exactly once.
- Must be witnessed before the restoration takes effect.
- Must restore only to a named level no more powerful than the policy's configured restoration ceiling (normally the initial level).
- Must not alter the signed policy or create a new level.
- Must produce a deterministic grant/authorization result so retrying the same approval cannot create a second restoration.

The verifier rejects a restoration without a valid, unconsumed approval, a duplicate approval nonce, an expired approval, a target above the ceiling, or a target not present in the signed ladder.

### 4.4 Pure evaluator

`level_due(policy, anchor, now)` returns the level due at the supplied time. It is deterministic, uses integer time units, and does not read the system clock. A separate transition validator checks whether a proposed event is permitted at its recorded effective time.

## 5. Record schema and chain protocol

### 5.1 Common record fields

Every signed record contains:

`chain_id`, `seq`, `prev_hash`, `kind`, `body`, `author_key_id`, `author_time`, `record_hash`, `signature`.

The hash is computed over canonical bytes excluding the signature field. The signature covers the record hash and domain-separation context. Chain sequence starts at 1; the first predecessor is a fixed genesis value.

### 5.2 Record kinds

| Kind | Required body fields |
|---|---|
| `register` | capability ID, policy hash, anchor, run ID |
| `decay_transition` | capability ID, from level, to level, due time, effective time |
| `approval` | capability ID, target level, scope, expiry, approver ID, evidence digest, nonce |
| `restoration` | capability ID, from level, target level, approval record reference, effective time |
| `request_decision` | action ID, amount, action class, accept/refuse, request nonce, effective time, idempotency reference, policy level |
| `provider_result` | action ID, idempotency reference, provider operation ID, result state, amount, provider ledger cursor/receipt reference |
| `revocation_snapshot` | issuer, monotonic version, issued time, expiry/staleness bound, digest |
| `observation` | claim reference, observer ID, source type/ID, snapshot cursor, observation window, verdict, scope, proves, does-not-prove, input digest |

A claim is identified by `(chain_id, seq, record_hash)`. Provider results are distinct records from request decisions. A witnessed accept is an authorization to attempt the provider operation, not proof that the provider committed it.

### 5.3 Atomic append and witness acknowledgement

For every event required to authorize an external effect:

1. The writer constructs and signs the exact record.
2. It persists the record locally in a pending state.
3. It submits that exact record to the witness.
4. The witness validates signature, role, sequence, predecessor and size.
5. The witness commits the record durably before acknowledging.
6. The writer marks the record witnessed only after validating the acknowledgement.
7. Only then may the corresponding effect proceed.

If the acknowledgement is lost after witness commit, the writer resubmits the identical record. The witness returns the existing acknowledgement if the sequence and hash match. It does not create a second record. A different hash at the same sequence is a fork and causes a halt.

No external action is performed on the basis of an unwitnessed authorization record.

## 6. Witness design, availability and rollback

### 6.1 Witness validation and storage

The witness receives every record on each configured chain. It checks:

- Signature and pinned author role.
- Expected chain ID.
- `seq == current_seq + 1`.
- `prev_hash == current_head_hash`.
- Record size no greater than 64 KiB.
- Valid canonical encoding and required schema.

It writes its own durable SQLite copy using `synchronous=FULL`, commits, then acknowledges with chain ID, sequence, hash, witness receive time and witness cosignature. A `kill -9` during write/commit is tested. The witness is a single-node witness, not a quorum or replicated transparency network.

### 6.2 Duplicate, conflict and abuse handling

- Exact duplicate `(chain, seq, hash)` submissions return the original acknowledgement.
- A different hash for an already occupied sequence is refused and recorded as a conflict.
- Conflict metadata excludes the submitted body and stores chain, sequence, claimed hash, predecessor, signature, submitter, receive time and reason.
- Maximum 1,000 retained conflict rows per chain; total and dropped counters are preserved.
- Requests above 64 KiB are rejected and counted.
- Per-chain request rate is bounded.
- A configured free-disk floor makes the witness unavailable before storage exhaustion.
- Conflict storage is bounded; the witness does not promise unlimited forensic retention.

### 6.3 Availability policy: fail closed, no offline action queue

The prototype deliberately excludes an offline action queue. It adds complexity to recovery and permits an unwitnessed suffix to grow. The EP uses two operational states:

| State | Condition | Behavior |
|---|---|---|
| `AVAILABLE` | Witness responds and accepts records | Requests proceed through the witness-before-effect protocol |
| `UNAVAILABLE` | Timeout, disk floor, invalid acknowledgement, fork, or witness error | No new request is accepted or forwarded; return a clear unavailable response |

Refusals may be returned locally only when they do not create a state change or claim that a witnessed decision occurred. For simplicity, every request that consumes a nonce or advances trusted request time is recorded and witnessed before a final decision response. No queued transition or accept is later replayed automatically.

Recovery requires restoring connectivity, reconciling the local chain against the witness, and confirming that local state is equal to or can be reconstructed from the witness. A conflicting same-sequence record requires operator intervention. The EP remains halted until resolved.

### 6.4 Signer recovery

At startup the signer obtains the witness head for every chain:

- Equal local and witness heads: continue.
- Local behind: fetch and verify missing witnessed records, append them locally, then continue.
- Local ahead: submit the exact local suffix in order; proceed only after all records are acknowledged.
- Same sequence, different hash: halt and report `FORK_SUSPECTED`.

The signer does not sign new records while behind, while a suffix is unresolved, or while a fork is suspected.

### 6.5 Trusted checkpoint and witness rollback

A witness cannot detect its own rollback merely by inspecting its current state. The prototype therefore supports an externally held trusted checkpoint.

Checkpoint fields: chain ID, sequence, head hash, witness cosignature, witness receive time, and checkpoint-save time. The checkpoint is stored outside the witness host and committed to the repository at implementation gates. In a real deployment it should be held by a separate relying party, not merely beside the verifier on the same host.

With `--trusted-checkpoint`, the verifier checks that:

- The witness has at least the checkpoint sequence.
- The record at that sequence hashes to the checkpoint head.
- The witness cosignature verifies.
- The recorded receive time is consistent with the checkpoint.

Failure produces `WITNESS_ROLLBACK` and overrides the report headline.

The check detects rollback past the checkpoint, a different head at the checkpoint sequence, and checkpoint tampering. It does **not** detect rollback to a state after the checkpoint, a witness rollback combined with replacement of the checkpoint, or rollback for a relying party that never retained a checkpoint. This limitation is shown in the test and README.

## 7. Tether request and enforcement protocol

### 7.1 Trust boundary and Docker network layout

Docker Compose is available and is the primary isolation mechanism.

- `agent-net`: agent and EP only.
- `core-net`: EP, signer, witness and observer control interface.
- `provider-net`: EP, mock provider and read-only observer interface.
- Agent is not attached to `provider-net` or `core-net`.
- Mock provider is not attached to `agent-net`.
- Provider credential is mounted only into the EP container, readable only by the EP process user.
- Observer has a separate read-only provider-ledger credential.
- Signer, witness, observer, approver and Policy Authority keys are separate.

The agent must not be able to connect directly to the provider, read the EP credential, inspect the EP environment, or use its grant at the provider. The provider rejects calls without its credential. Isolation probes run from inside the agent container and produce signed observations scoped to that container, network configuration and test run.

If the Compose isolation test fails, the direct-bypass claim is removed from the report. It is not replaced with a verbal assurance.

### 7.2 Grant and custom request proof

The grant is signed by the issuer and bound to the agent public key, intended EP audience, capability, level, limits, expiry and grant ID.

Each request carries a custom Ed25519-signed proof over canonical fields:

- grant hash and grant ID;
- intended EP audience;
- HTTP method and request path;
- action class and amount;
- unique nonce;
- issued-at timestamp;
- request ID.

The EP verifies the grant signature, audience, expiry, agent-key binding, proof signature, request fields and nonce. This is a custom signed request-proof protocol. It is **not** called DPoP and does not claim RFC 9449 compliance.

### 7.3 Request nonce and clock recovery

Every request that reaches the authorization decision stage creates a `request_decision` record containing the nonce and effective time. The EP calculates effective time as:

`max(system_clock, durable_high_water_mark, last_witnessed_effective_time)`.

The EP atomically reserves the nonce and updates the local high-water mark with the pending request record. It then witnesses that record before returning a final decision or performing a provider call.

The witnessed request record is the recovery source for both nonce history and the effective-time high-water mark. The EP does not claim that local-only state survives a disk restore.

Recovery procedure:

1. Stop accepting requests.
2. Fetch the complete witnessed EP chain from the witness.
3. Verify signatures, sequence and links.
4. Rebuild the nonce set from witnessed request records within the replay-retention window.
5. Rebuild the high-water mark as the maximum witnessed effective time.
6. Reconcile provider operations using their stable idempotency references.
7. Resume only after local state matches the reconstructed state and no unresolved fork exists.

If a request record was persisted locally but never witnessed, no provider call or final acceptance could have occurred. It may be discarded during recovery. If witness commit succeeded but its acknowledgement was lost, exact-record resubmission retrieves the existing acknowledgement.

### 7.4 Policy decision

The EP checks every applicable declared dimension, not just the amount cap:

- Amount is less than or equal to each applicable `max` limit.
- Requested action class belongs to each applicable `set` limit.
- Capability, grant, level, audience, expiry and scope match.
- No undeclared policy dimension is silently used.

The verifier independently recomputes the same decision from the signed policy and witnessed request record. Any mismatch is `INCONSISTENT` or `FAIL`, not a warning-only state.

### 7.5 Provider operation lifecycle and crash recovery

The mock provider accepts a stable idempotency reference derived from the request ID and capability. Its ledger enforces uniqueness on that reference. Repeating the same operation reference returns the original result and does not create a second charge.

Lifecycle:

1. EP validates the grant and request proof.
2. EP creates and witnesses the request decision record. An accepted decision is an authorization to attempt the operation, not proof of provider commitment.
3. EP calls the provider with the same stable idempotency reference on every retry.
4. Provider atomically writes its ledger entry and returns a result containing provider operation ID, status, amount and ledger cursor.
5. EP writes and witnesses a separate `provider_result` record.
6. Observer obtains a signed, complete provider-ledger snapshot and the witnessed EP chain, then emits a signed observation.
7. Verifier reconciles decision, provider-result and observer records.

Crash cases:

- **After witness acknowledgement, before provider call:** recovery sees an authorized operation with no result. It queries by idempotency reference or retries using the same reference.
- **After provider commit, before EP records result:** recovery queries the provider by the same reference. If committed, it records the recovered result. If not committed, it retries with that same reference.
- **After provider commit, before agent receives response:** retry returns the original provider result; it does not create another ledger entry.

The mock provider supports lookup by idempotency reference and idempotent retry. T-8 injects process termination at all three boundaries. The only no-duplicate claim is for these tested boundaries and this mock provider implementation. It is not a universal exactly-once guarantee.

### 7.6 Provider ledger completeness and reconciliation

The mock provider exposes a read-only snapshot endpoint. Each snapshot includes:

- provider ID and signing-key ID;
- monotonically increasing ledger cursor;
- all entries through that cursor;
- snapshot creation time;
- a `complete_through_cursor` marker;
- a digest and provider signature.

The observer verifies the provider signature and cursor continuity. It records the snapshot cursor and the time window it checked. The mock has immediate final settlement; if a provider operation is still pending, the observer reports it as unresolved rather than absent.

Reconciliation states:

| State | Meaning |
|---|---|
| `MATCHED` | Accepted request and provider ledger entry agree on reference and amount |
| `ACCEPTED_NO_CHARGE` | Accepted request has no provider entry in a snapshot complete through the relevant cursor, after the mock's defined completion window |
| `UNATTRIBUTED_CHARGE` | Provider ledger contains a charge with no matching accepted request |
| `MISMATCHED` | Reference exists but amount, status or identity differs |
| `PENDING` | Provider result or ledger completeness window is not final |
| `UNOBSERVED` | No valid observer snapshot is available |

A missing entry in an incomplete snapshot is never reported as proof of no charge. The observer's conclusion is scoped to the signed mock-provider snapshot and its completeness marker. The mock provider itself remains a trust assumption; a real external provider integration is not planned.

### 7.7 Revocation

The issuer signs a revocation snapshot with a monotonic version, `issued_at`, and validity/staleness bound. The EP fetches it every configured interval `R`. If the snapshot age exceeds staleness bound `S`, the EP refuses all actions.

The only claim is: revocation is enforced within `S` of the issuer's snapshot issuance, provided the EP clock has not been rolled back, the issuer key is intact, and the EP can reach the issuer. The prototype does not claim a stronger global propagation bound.

### 7.8 Renewal

A renewal is an approval-authorized restoration under section 4.3. Approval nonce consumption is atomic. The restoration record is witnessed before the new grant takes effect. The grant is deterministic for the same approval and policy state. The old grant is revoked. Replaying an approval cannot produce a second restoration or a different grant.

## 8. Verifier and assurance report

### 8.1 Verifier procedure

1. Load the pinned trust root and validate key roles.
2. Verify policy signature and canonical policy hash.
3. Verify every chain signature, sequence and predecessor hash.
4. Compare local chains with witness copies; report unwitnessed suffix count and local enqueue age where applicable.
5. Verify trusted checkpoint if supplied; report `WITNESS_ROLLBACK` on failure.
6. Replay scheduled decay transitions separately from approval-authorized restorations.
7. Check every declared capability dimension for every request decision.
8. Check request nonce uniqueness and effective-time monotonicity using witnessed request records.
9. Check each adapter claim against the relevant witnessed decision and provider-result records.
10. Validate observer key role and distinctness; validate observation references and witness receipt.
11. Reconcile provider operations against the observer's signed complete snapshot.
12. Emit structured JSON. The assurance page renders only this JSON.

### 8.2 Evidence status rules

- Level 1 reports `PASS` or `FAIL`.
- Level 2 reports `RECORDED`, `MISSING` or `INCONSISTENT`; `RECORDED` is explicitly adapter-asserted and is never styled as independent success.
- Level 3 reports `CORROBORATED`, `CONTRADICTED`, `PENDING`, `OBSERVER UNAVAILABLE` or exactly `NOT INDEPENDENTLY OBSERVED` when no valid observation exists.
- A contradiction overrides any positive summary for that claim.
- Missing evidence is never inferred as success and never counted in a pass total.
- Every displayed status has a chain/sequence/hash reference or an explicit reason for having none. Otherwise the verifier fails its report-generation check.
- The report never uses the unqualified word `verified` for enforcement.
- No aggregate score combines the three evidence levels.

### 8.3 Hero screen

The assurance report is a static page generated from a real verifier run. Each status links to its evidence record. The header shows run ID, trust-root hash, witness head, checkpoint result and the number of claims in each evidence state.

Visual semantics:

- Ghosted outline: not independently observed.
- Solid form: corroborated within the displayed scope.
- Cracked form: contradicted.
- Amber/incomplete treatment: pending or observer unavailable.
- Integrity failures: prominent banner that supersedes the normal summary.

The design must remain readable without color and must use explicit text labels. A ghosted claim is not a positive state. The page is a pure rendering of verifier output; it cannot upgrade a status.

## 9. Test plan and acceptance criteria

Tests marked **pre-code** must be written before the implementation they test. Unit, property, integration and crash-injection tests are all required. Tests must run from a clean checkout using documented commands.

### 9.1 Shared policy, records and verifier

| ID | Test | Pass condition |
|---|---|---|
| K-1 | Canonical policy | Stable canonical bytes/hash; invalid signature rejected |
| K-2 | Policy timing | `level_due` is pure, deterministic and monotone under generated inputs |
| K-3 | Capability order | `max` never rises; `set` never expands; no trade-offs; unknown/missing dimensions rejected; restoration ceiling enforced |
| K-4 | Records | Signature and hash-chain verification; tampering rejected |
| K-5 | Never-upgrade property | Across at least 1,000 generated/mutated logs, no level-3 corroboration without a valid witnessed observer record |
| K-6 | Observer role | Observer key must be pinned and distinct from adapter, signer and provider roles |
| K-7 | Report separation | Golden report keeps level 1, 2 and 3 separate |
| K-8 | Report evidence integrity | Every status has evidence reference or explicit reason; no-observer run contains no corroborated state and counts no missing evidence as a pass |
| K-9 | Evaluator purity | Same inputs produce same output; no clock, I/O, randomness or floating point |
| K-10 | Crypto library | Ed25519 signing/verification works; PyJWT EdDSA works if used; `none`, algorithm confusion and tampered grants are rejected |
| K-11 | Restoration verifier | Scheduled decay and approval restoration are distinguished; invalid, expired, replayed or over-ceiling approval rejected |
| K-12 | All dimensions | Verifier checks every declared `max` and `set` dimension for every action |

### 9.2 Witness

| ID | Test | Pass condition |
|---|---|---|
| W-1 | Rewrite | Unkeyed rewrite rejected/detected; key-holder rewrite of witnessed history detected against witness copy |
| W-2 | Fork | Conflicting same-sequence submission refused and recorded as conflict |
| W-3 | Signer backup recovery | Equal, behind, ahead and conflicting local/witness states follow section 6.4 |
| W-4 | Tail deletion | Deleting a witnessed non-transition record is detected |
| W-5 | Unwitnessed suffix | Verifier reports count and age; pending age is explicitly local/untrusted |
| W-6 | Abuse limits | Conflict cap, counters, request size, rate limit and disk floor enforced |
| W-7 | Availability | Witness outage blocks new state-changing decisions and provider accepts; recovery does not replay queued actions because no offline queue exists |
| W-8 | Durable restart | Witness state survives normal restart; `kill -9` at write/commit boundaries yields either a valid committed record or no acknowledgement and recoverable retry |
| W-9 | Trusted checkpoint | Advance passes; rollback before checkpoint, same-length fork and tampered checkpoint are detected; rollback after checkpoint is deliberately shown as undetected |
| W-10 | Duplicate acknowledgement | Lost acknowledgement followed by exact-record resubmission returns the original acknowledgement; different hash halts |

### 9.3 Tether and provider

| ID | Test | Pass condition |
|---|---|---|
| T-1 | Docker isolation | Agent cannot reach provider, read EP credential or inspect EP environment; provider rejects calls without credential |
| T-2 | Replay | Reused witnessed nonce is refused |
| T-3 | State-loss recovery | After EP database restore, nonce set and high-water mark rebuild from witnessed request records before service resumes |
| T-4 | Clock rollback | Effective time never falls below witnessed high-water mark; rollback causes fail-closed behavior if state cannot be reconciled |
| T-5 | Witness unavailable | New decisions and accepts are blocked; no unobserved operation is forwarded |
| T-6 | Concurrent approval | Two simultaneous uses of one approval nonce yield one restoration and one grant |
| T-7 | Revocation freshness | Stale revocation snapshot causes refusal; test only the stated conditions and bound |
| T-8 | Provider crash points | Crash after witness ack/before call, after provider commit/before EP result, and after commit/before agent reply; recovery uses same idempotency reference and produces one mock ledger entry |
| T-9 | Renewal | Restoration is witnessed; old grant is revoked; approval replay fails |
| T-10 | Isolation observation | Probe emits a signed observation scoped to agent container, network configuration and run |
| T-11 | Provider-result lifecycle | Provider result is separately recorded and witnessed; recovery can query by idempotency reference |
| T-12 | Ledger reconciliation | Matched, accepted-without-charge, unattributed, mismatched, pending and unobserved states are distinguished |
| T-13 | Incomplete snapshot | Missing ledger entry in incomplete snapshot is PENDING/UNOBSERVED, never ACCEPTED_NO_CHARGE |
| T-14 | Capability enforcement | Amount and action-class limits are both enforced and independently recomputed by verifier |
| T-15 | Request-proof binding | Altering method, path, audience, amount, action, nonce or grant invalidates the proof |

### 9.4 Deferred tests

All Ossuary tests, including X1 batching/leakage and key-hygiene scans, remain deferred. They are not counted toward the submission's test total and must not appear as completed product functionality.

### 9.5 End-to-end acceptance

The project is demo-ready only if:

1. A clean run creates a signed policy, witnessed request and decision, provider result, provider snapshot, observer record and verifier report.
2. The agent isolation probe passes in Docker.
3. A replay is refused.
4. At least one accepted request is corroborated by the mock provider ledger.
5. At least one deliberately missing observer record is shown as `NOT INDEPENDENTLY OBSERVED`, not success.
6. At least one deliberately contradictory or unattributed ledger case is surfaced.
7. All three T-8 crash points pass.
8. Trusted-checkpoint rollback test passes, including its documented blind spot.
9. The assurance page is generated from the actual verifier JSON, not hand-authored sample statuses.
10. A clean checkout can reproduce the tests and demo using documented commands.

## 10. Implementation schedule and gates

**Planning date:** November 17, 2026.  
**Submission deadline:** December 4, 2026, 2:00 PM Pacific Time, no extensions.  
**Submission target:** December 3.  
**Assumption:** one primary developer. Estimates below are planning estimates, not measured productivity.

The schedule below is a planning estimate, not a measured productivity claim. The plan targets a deliberately narrow Tether implementation, with optional features cut rather than weakening evidence semantics.

| Dates | Work | Gate/output |
|---|---|---|
| Nov 17 | Finalize the architecture, check Kiro regional access, submit credit request if desired, create public repo/license/root `.kiro`, write acceptance tests and threat-model steering files | Architecture baseline and clean repository |
| Nov 18-19 | Policy schema, canonicalization, signatures, pure evaluator, capability dimension tests | Policy tests pass |
| Nov 20-22 | Record format, signer, witness persistence, duplicate handling, checkpoint support, verifier core | **G-K, Nov 22:** K-1 to K-12 and W-1 to W-10 pass or scope is cut |
| Nov 23-25 | Docker Compose topology, EP credential custody, grants, custom request proof, nonce/high-water recovery | Isolation and authorization tests pass |
| Nov 26-27 | Mock provider, idempotency, provider-result lifecycle, crash injection | T-8 and T-11 pass |
| Nov 28-29 | Ledger observer, signed complete snapshots, reconciliation states, end-to-end tests | **G-T, Nov 29:** independent mock-ledger reconciliation works |
| Nov 30-Dec 1 | Assurance report, evidence click-through, visual design, README, claims audit, Kiro write-up | **G-D, Dec 1:** real-run report and submission materials ready |
| Dec 2 | Record under-three-minute demo; publish only optional blog/social material if core is complete | Video ready |
| Dec 3 | Clean-clone test, final claims audit, submit | Submission target |
| Dec 4 morning | Emergency buffer only | Hard deadline 2:00 PM Pacific |

### 10.1 Go/no-go gates

**G-K, November 22**

Pass requires policy, record, witness and verifier tests to pass; witness restart and crash tests to pass; trusted-checkpoint tests to show both detection and known blind spot; never-upgrade property to pass on at least 1,000 generated logs; the report to show missing observation correctly; and the conformance suite to run against a stub adapter.

If this fails, remove conflict-forensics extras and checkpoint convenience tooling before removing witness-before-effect or evidence separation. If the witness or verifier remains unreliable, stop and reduce the demo to the verified core rather than building Tether on a broken evidence layer.

**G-T, November 29**

Pass requires Docker isolation, replay refusal, high-water recovery, all three crash points, provider idempotency, provider-result recovery, signed snapshot verification and all reconciliation states. If independent ledger reconciliation fails, the project cannot claim independent observation. Reframe the demo honestly or stop; do not substitute adapter assertions.

**G-D, December 1**

Pass requires a real-run assurance report, K-8 structural test, clean-clone test, public repository, license, root `.kiro` directory, README claims audit, under-three-minute demo script, and a working application URL. The demo must be understandable within five seconds to someone unfamiliar with the project.

### 10.2 Cut order if behind

1. Drop revocation and renewal from the working demo; document them as unimplemented limits.
2. Drop checkpoint convenience UI while retaining checkpoint verification tests and explicit limitations.
3. Drop conflict-history presentation beyond counters and the first/last retained records.
4. Drop optional Kiro extras, custom agents, MCP tools, powers, blog and social bonus work.
5. Reduce visual polish while preserving explicit evidence labels and ghosted/unobserved semantics.
6. Reduce the number of demo scenarios, but never fabricate evidence.

Never cut: policy/evidence separation, witness-before-effect for accepts, provider idempotency and crash tests, observer reconciliation, the never-success rule, or truthful scope labels.

## 11. Kiro and submission compliance

### 11.1 Kiro usage

Kiro is used from the start for requirements/specification, steering files that preserve non-claims and threat boundaries, and hooks that run the test suite. Any additional Kiro feature is described only after it has actually been used. Property-based testing support for the selected language must be checked before claiming it as a Kiro capability.

### 11.2 Official event requirements

The official event requirements are:

- Skeleton Crew requires two distinct applications in separate repository folders; with Tether only, it is not an eligible category.
- Costume Contest permits one application with a spooky design that meaningfully enhances its function.
- Frankenstein is an alternative category but is a weaker fit for this product.
- Stage Two judging uses five equally weighted criteria: impact, technological implementation, design, innovation and presentation.
- Public GitHub repository, detectable open-source license, source/instructions and root `/.kiro` directory are required.
- Submission requires a functional application URL, text description, public YouTube demo under three minutes, and Kiro write-up.
- Submission closes December 4, 2026, 2:00 PM Pacific Time, with no extensions.
- The Kiro credit request deadline is December 1, 2026, 12:00 PM Pacific Time; review was stated to take approximately 48 business hours.

The regional availability of Kiro features/models, supported property-testing language integrations, and whether a GitHub Pages URL will satisfy judges remain unverified. The entrant must check regional availability directly. The time conversion should be confirmed against the event's official timezone display before submission.

### 11.3 Bonus eligibility and publication

The user did not register for Kiroween 2025. Do not plan for or claim eligibility for any bonus requiring 2025 registration.

Blog and social posts are optional. They are cut before implementation, testing, demo reliability or submission compliance. No bonus is assumed unless the current official rules explicitly support it and the entrant meets its conditions.

### 11.4 Submission checklist

- Public GitHub repository.
- Detectable open-source license.
- Root `.kiro` directory tracked and not gitignored.
- Complete source and reproducible instructions.
- Functional application URL generated from a real run and labelled accurately.
- Public YouTube demo under three minutes.
- Text description and Kiro write-up describing only features actually used.
- Final claims audit against section 12.
- Submit by December 3, leaving December 4 morning as emergency buffer.

## 12. Claims the README, UI and demo must avoid

1. The shared layer “enforces” capability decay.
2. Unqualified “verified” or “proven enforcement”.
3. Treating a missing observer record as a pass.
4. Calling the mock provider a real independent provider.
5. Claiming the agent cannot bypass the EP unless the isolation observation is present for the demonstrated run.
6. “Tamper-proof” or “immutable”. Say that rewriting witnessed records is detected under the stated trust assumptions.
7. A revocation time bound without the clock, key and network conditions.
8. Protection against a compromised EP, signer, witness, observer or provider.
9. Protection against witness rollback beyond what the saved trusted checkpoint detects.
10. Protection against rewriting the unwitnessed suffix.
11. Universal “exactly once” or “no double charge”. State the three tested crash points and mock-provider idempotency scope.
12. Any claim that Ossuary-lite is built, or that information was decayed, destroyed or anonymized.
13. Real KMS, HSM or real-provider behavior.
14. Novel primitive, first-of-its-kind or unsupported novelty claims.
15. Production-ready, secure, scalable or performance claims without measurements.
16. Guaranteed category qualification or judging outcomes.
17. RFC 9449/DPoP compliance for the custom request-proof protocol.
18. Complete ledger absence inferred from an incomplete snapshot.

Accurate phrases include: “recorded and witnessed”, “consistent with the signed policy”, “adapter-asserted”, “corroborated by the mock provider ledger within this snapshot”, “not independently observed”, and “the isolation probe passed for this Docker configuration and run”.

## 13. Prior art and novelty position

Tether combines established ideas: capability attenuation, time-bounded grants/leases, proof-of-possession-style request binding, signed append-only records, witnesses and independent reconciliation. These have substantial prior art. The project does not claim a novel primitive. Its contribution is a demonstrable, evidence-layered workflow that distinguishes policy consistency, adapter assertions and independently observed outcomes, with explicit failure and uncertainty states.

## 14. Final implementation authorization

This document is the implementation baseline. The project decisions are:

- Costume Contest selected.
- Tether only; Ossuary deferred.
- Docker Compose available on the user's laptop.
- No Kiroween 2025 registration; related bonus excluded.
- Ghosted-until-observed assurance report approved.
- One primary developer assumed.

Implementation may begin against this architecture. No further architecture approval round is required for the resolved items above. If a test exposes a contradiction, implementation stops at that boundary and the document/test is corrected before proceeding. Any scope reduction must narrow the claims at the same time.

---

**Document status:** Final architecture and implementation plan.  
**Next action:** scaffold the repository and implement the pre-code tests, beginning with policy semantics, witness protocol and verifier behavior.
