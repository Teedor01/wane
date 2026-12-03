# Wane: status and handoff

Written at the point work stopped. Date of the architecture baseline: Nov 17, 2026. Deadline: Dec 4, 2026, 2:00 PM PST.


> Updated in the continuation session (Stage 3 finished, Stage 4 built). This supersedes the earlier "Where I stopped" section.

## Where things stand

| Stage | State |
|---|---|
| 1 Kernel | Complete (unchanged) |
| 2 Witness | Complete (unchanged). Power-loss durability is NOT verified |
| 3 Verifier | Complete: witness export loader, evidence bundle loader, `python -m wane.verifier`, adapter conformance suite (13 checks, 8 defective stubs). K-8 HTML rendering belongs to Stage 6 |
| 4 Tether | Built and tested; see below. Gate items still open are listed under "Not yet done" |
| 5 Replay, rollback, crash, revocation, renewal | Partly covered by Stage 4 (nonce recovery from the witness, high-water mark, three crash boundaries in-process). Clock-rollback hardening, revocation and renewal NOT started |
| 6 Report UI, demo, README, claims audit, Kiro specs | Not started |

## Test results (actual, last run in the continuation session)

- `pytest -m "not docker"`: **525 passed** (313 at the original handoff).
- `pytest -m docker` (real containers): **9 passed** (about 45 s).
- Thorough Hypothesis profile (`WANE_THOROUGH=1`) after Stage 3: 398 passed. NOT re-run after Stage 4 was added.
- `python scripts/mutation_check.py`: **79 mutants, 79 killed, 0 survived** (41 at the original handoff; Stage 3 and 4 mutants added).

> **Kiroween follow-up (this session):** Added 2 regression tests to `tests/test_verifier_levels.py` covering the two untested edges of D-05's restoration re-anchoring.  `pytest -m "not docker and not slow"` on Python 3.11: **464 passed** (the 2-test increase; `test_crypto` and `test_ep` have pre-existing Windows file-permission failures unrelated to this change).

## What is verified (real code, real processes)

- Everything in the original handoff, plus: witness export acknowledgement and hash re-verification; bundle loading with the trust root pinned outside it; CLI exit codes; conformance suite.
- The EP witnesses the decision before any provider call (asserted by observing the witness head at the moment of each charge).
- Replay refusal, idempotent retry, effective time that never goes backwards, authority decaying L0 to L1 to L2 with the recorded level matching the verifier's schedule.
- Three crash boundaries and the never-witnessed case, simulated in-process (a BaseException at a failpoint, then a fresh EP on the same files and `recover()`); local-state loss rebuilt from the witnessed chain.
- Real Docker run: 3 accepted and 1 refused decision, all Level 1 PASS, Level 2 RECORDED, Level 3 CORROBORATED by the independent observer, zero integrity findings, provider ledger holding exactly 3 entries (the retry added none).
- Isolation, from inside the agent's actual container: no DNS for the other services; direct connections by raw IP to the provider, witness and both EP-side interfaces are blocked; no external egress; no secrets, data or other service processes visible; the grant cannot be used at the provider. Container network membership, `internal` networks and per-container mounts are checked from the host. A negative control shows the probe FAILS when a container is attached to `provider-net`.

## What is NOT verified, or is simulated

- The provider is a MOCK with its own ledger: a trust assumption, not evidence about any real payment system. Observer conclusions are scoped to its signed snapshot.
- Crash recovery uses in-process failpoints, not a real `kill -9` of the EP process (the witness has real-kill tests from Stage 2). T-8 with a killed EP process and a killed provider is still to do.
- Power-loss durability: not verified.
- The grant binds capability, policy hash and agent key, not level or limits (D-22).
- Nonces have no retention window; after local state loss an identical retry is refused as a replay (D-23).
- Restorations are ignored by the EP (D-24); revocation and renewal do not exist yet.
- The request proof is a custom Ed25519 construction, NOT DPoP and not RFC 9449.
- Isolation evidence is a JSON probe result plus host-side checks; it is not yet a signed observation inside the verifier's report, and the report cannot show a "direct bypass blocked" claim yet (Stage 6).
- The EP clock is the container's wall clock; rollback hardening beyond the high-water mark is Stage 5.
- Docker Hub was unreachable; images build from `wane-base:local` made by `scripts/build_local_base_image.sh` (now run end to end as a script).

## Not yet done (in order)

1. Real `kill -9` crash tests of the EP and provider at the three boundaries (T-8), plus a thorough-profile run.
2. Stage 5: clock-rollback tests, nonce retention, revocation (7.7), renewal (7.8, approval validation, then re-enable restorations in the EP).
3. Stage 6: assurance report (ghosted, solid, cracked, pending), HTML and K-8 rendering tests, evidence click-through, isolation evidence as a signed, scoped observation, demo workflow, README and claims audit, Kiro specs and hooks.

## Process notes you should know

- The sandbox needs `apt-get install docker.io docker-compose-v2` and `setsid nohup dockerd ... &` each session, then `sh scripts/build_local_base_image.sh`.
- The repo had no `.git` directory in the supplied zip; run `git init` and commit.
- Never run the mutation checker and the test suite at the same time (they share the source tree).

## Commands

```
make setup                                   # venv + pinned dependencies
make test                                    # everything that does not need Docker
make test-docker                             # real-container isolation and end-to-end tests
python scripts/mutation_check.py             # 79 mutants
python scripts/provision.py --out run --run-id demo-1
WANE_RUN=run docker compose -p wane up -d --build
python scripts/collect_bundle.py --run run --bundle run/bundle
python -m wane.verifier --trust-root run/config/trust_root.json --bundle run/bundle
```

## Submission-readiness review (2026-12-02, outside Docker)

Done in a sandbox with Python 3.12 and **no Docker daemon**; nothing below was re-run in containers.

- Verified: `python -m wane.verifier` on the preserved `run-demo/bundle` gives exit 0, zero integrity findings, 4 claims (L1 PASS, L2 RECORDED, L3 CORROBORATED). Provider SQLite ledger holds exactly the three entries (500, 1200, 300). The digest cited by the observations (`224de1f5...`) was recomputed from those ledger entries at the observation time and matches.
- Found: every decision in that run is at L0, so **decay over time is not demonstrated by the committed run**. Witness checkpoints were not produced (`NOT SUPPLIED`).
- Found and fixed: the observer service overwrote `snapshot-<cursor>.json` each poll, so the snapshot an observation cites was not in the bundle. It is now also kept as `cited-<digest>.json`, and `collect_bundle.py` includes it. The verifier still does not re-derive Level 3 from the snapshot (it trusts the pinned observer's witnessed observation); the digest binding is a manual check for now.
- Found and fixed: `.gitignore` did not cover `*_credential`, `*.jwt` or `run-*/`.
- Added (unit-tested, NOT yet run in Docker): optional agent decay phase (`AGENT_DECAY_PHASE=1`), `scripts/render_report.py`, committed `examples/demo-run/`.
- Tests: `pytest -m "not docker"` passes including the new tests. The 9 Docker tests were not run.
- Still not implemented: restoration in the EP (D-24), revocation, renewal, real `kill -9` crash tests, checkpoint production in the demo flow, signed isolation evidence.
- The upload had no `.git` and no `.kiro/`.
