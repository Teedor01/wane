# Wane

**An AI agent's spending authority shrinks on a schedule, and every decision is checked three separate ways.**

Wane's application, **Tether**, is an enforcement point in front of a *simulated* payment provider. A signed policy gives an agent
a capability that steps down over time (L0: charge or refund up to 50,000; L1: charge only, up to 10,000; L2: nothing). Each request
is then reported at three levels that are never merged:

1. **Consistent with the signed policy**: if the recorded events are true, they fit the policy for the level due at that time.
2. **Recorded by the enforcement point**: the adapter's own witnessed record (adapter-asserted, not independent).
3. **Observed independently**: a separately keyed observer compares the claim with the mock provider's signed ledger snapshot.

Missing independent evidence is reported as missing, never as success. Architecture and threat model: [`docs/Wane_Architecture.md`](docs/Wane_Architecture.md).

## Check the real run in one command (no Docker)

    make setup
    make verify-example        # verifies examples/demo-run: 4 decisions, zero integrity findings

`examples/demo-run/` is a real Docker Compose run (public data only): evidence bundle, pinned trust root, the verifier's report
(`report.json`) and a static rendering (`report.html`). Open `report.html` in a browser.

What that committed run does and does not show:

- Shows: 3 accepted operations (charge 500, charge 1200, refund 300) matching the mock provider's own ledger; a refusal of 60,000 over the 50,000 cap; an identical retry that did not add a ledger entry; a replayed nonce rejected.
- **Does not show authority decaying.** All four recorded decisions are at L0 because the agent finished within seconds. Run the decay phase below to produce L1/L2 evidence.
- Witness checkpoints are **NOT SUPPLIED**: the Compose flow does not produce them, so rollback of the witness copy is not tested by this run.

## Run the full demo (Docker, about 3 minutes)

    make setup
    sh scripts/build_local_base_image.sh        # only if Docker Hub is unreachable; otherwise build with --build-arg BASE_IMAGE=python:3.12-slim
    .venv/bin/python scripts/provision.py --out run-1 --run-id demo-1 --l1-offset 45 --l2-offset 90
    WANE_RUN=run-1 AGENT_DECAY_PHASE=1 docker compose -p wane up -d --build
    # wait for "agent session done" in: docker compose -p wane logs agent
    .venv/bin/python scripts/collect_bundle.py --run run-1 --bundle run-1/bundle
    PYTHONPATH=src .venv/bin/python -m wane.verifier --trust-root run-1/config/trust_root.json --bundle run-1/bundle --out run-1/report.json
    .venv/bin/python scripts/render_report.py run-1/report.json run-1/report.html

`provision.py` refuses to overwrite an existing run; use a new `--out`. Without `AGENT_DECAY_PHASE=1` the agent only runs the L0 session.
The decay phase and the snapshot-archiving fix below are covered by unit tests but **have not yet been run end to end in Docker**.

## Tests

    make test           # everything that does not need Docker (includes slow property and crash-injection tests)
    make test-docker    # isolation and end-to-end tests against real containers
    python scripts/mutation_check.py   # mutation harness; do not run at the same time as the test suite

## Limits (read before relying on anything here)

- The provider is a **mock** with its own ledger. Level 3 conclusions are scoped to its signed snapshot and say nothing about a real payment system or any other credential.
- Rewriting witnessed records is detected under the stated trust assumptions. This is not tamper-proof or immutable storage, and it does not defend against a compromised enforcement point, signer, witness, observer or provider.
- Rollback of the witness copy is detected only against a separately saved trusted checkpoint.
- Idempotency and crash recovery are tested at three crash points in-process, against the mock provider only. Not a general exactly-once claim. Power-loss durability is not verified.
- Restoration, revocation and renewal are **not implemented in the running enforcement point** (the verifier understands restorations). See `docs/STATUS.md`.
- The request proof is a custom Ed25519 construction, not DPoP or RFC 9449.
- Isolation is checked by a probe run inside the agent container plus host-side checks of the Compose configuration (needs Docker). It is an operator-run check, not an independently signed observation.
- Not production-ready and not security-audited.

## Layout

    src/wane/        kernel, witness, verifier, evidence bundle, Tether services
    tests/           unit, property, crash-injection, conformance and Docker tests
    scripts/         provision, collect_bundle, render_report, mutation_check
    examples/        a real run's public evidence, report and static page
    docs/            architecture (source of truth), implementation notes, status, demo script, Kiro write-up, Devpost text
    experiments/     early experiments (design evidence, not proof the implementation works)
    .kiro/           Kiro specs, steering and hooks (see docs/KIRO_WRITEUP.md)

Python 3.12. Ed25519 and SHA-256 via `cryptography`; grants via PyJWT with EdDSA pinned. License: MIT. Dependency notices: [`NOTICE.md`](NOTICE.md).
