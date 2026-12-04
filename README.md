# Wane

**Time-bound authority for AI agents, backed by independently verifiable evidence.**

Wane is an experimental framework for controlling delegated AI agent authority and auditing the decisions agents make.

Its application, **Tether**, places an enforcement point between an AI agent and a simulated payment provider. A signed policy defines what the agent can do, while its permitted authority decreases over time.

Every request is evaluated and reported across three distinct evidence levels: policy consistency, enforcement recording, and independent observation. These levels are deliberately kept separate so that a system's own claims are never mistaken for independent proof.

## The problem

AI agents are increasingly capable of taking actions on behalf of users, including interacting with external services and spending money.

Delegating that authority introduces two important questions:

- How do we prevent an agent from retaining more authority than it needs?
- How can we verify what actually happened after the agent acted?

Traditional authorization answers whether an action is permitted. Wane explores what happens after authorization: how authority changes over time, how decisions are enforced, and how those decisions can be independently checked.

## How Wane works

### 1. Time-dependent authority

Tether evaluates requests against a signed policy with progressively restricted authority.

| Level | Permitted actions | Maximum amount |
|---|---|---:|
| L0 | Charge and refund | 50,000 |
| L1 | Charge only | 10,000 |
| L2 | No operations | 0 |

The enforcement point determines the applicable authority level and accepts or refuses requests accordingly.

### 2. Three separate evidence levels

Every request is evaluated across three levels.

| Level | Verification | What it establishes |
|---|---|---|
| L1 | Policy consistency | Whether the recorded decision is consistent with the signed policy |
| L2 | Enforcement recording | Whether the enforcement point's decision was recorded through the witness |
| L3 | Independent observation | Whether a separate observer corroborated the outcome against a signed mock-provider ledger snapshot |

These levels are not interchangeable.

An enforcement record is not independent proof of an external outcome. Missing independent evidence is reported as missing, never silently treated as success.

### 3. Evidence verification

Wane collects records into an evidence bundle. A separate verifier checks the records against the configured trust root and re-derives the relevant reconciliation results.

The verifier checks signatures, record relationships, sequence information, provider observations, and evidence consistency before producing an assurance report.

### 4. Service isolation

The agent interacts with the enforcement point rather than communicating directly with the provider.

Tether separates the agent, core services, and provider into distinct Docker networks. The provider's write credential is held by the enforcement point.

## Final demonstration results

The final recorded demonstration run was `run-final-20261203-172208`.

| Check | Result |
|---|---:|
| Requests evaluated | 8 |
| Level 1 policy checks passed | 8/8 |
| Level 2 decisions recorded | 8/8 |
| Level 3 claims corroborated | 8/8 |
| Contradictions | 0 |
| Integrity findings | 0 |
| Mutation harness | Passed |
| Agent isolation probe | Passed |

The run includes accepted requests, refusals, an identical retry, a refund, an over-limit request, and replay rejection.

The isolation probe returned `all_ok`. This was an operator-run test inside the agent container, not an independent security audit.

**Important:** These results apply to the recorded demonstration and its simulated provider. They are not evidence of equivalent behavior against a real payment provider.

## Architecture

Wane separates the main responsibilities into independently testable components:

- **Policy kernel:** Evaluates delegated authority and request constraints.
- **Enforcement point:** Mediates agent requests and controls access to the provider.
- **Witness:** Maintains a durable, ordered record of witnessed events.
- **Mock provider:** Simulates provider operations and maintains its own ledger.
- **Observer:** Compares recorded activity against signed provider snapshots.
- **Verifier:** Validates the evidence bundle and derives assurance results.

The witness uses durable SQLite storage with synchronous commits before acknowledgement. Duplicate events can return their original acknowledgement, while conflicting events at the same sequence halt processing.

The observer and verifier are separate from the enforcement point's own assertions. This distinction is central to Wane's evidence model.

For the detailed design and threat model, see [`docs/Wane_Architecture.md`](docs/Wane_Architecture.md).

## Technology stack

- **Python 3.12+**
- **Docker and Docker Compose**
- **SQLite**
- **Ed25519 digital signatures**
- **SHA-256**
- **PyJWT with EdDSA**
- **cryptography**
- **pytest and property-based testing**
- **Kiro** for selected development and regression-testing workflows

## Getting started

### Requirements

- Python 3.12 or newer
- Docker with Docker Compose v2
- Git
- `make`
- Linux, macOS, or Windows through WSL2

On Windows, use WSL2 with Docker Desktop integration enabled. Run the shell commands from the WSL terminal.

### Installation

Clone the repository and enter the project directory:

```bash
git clone https://github.com/Teedor01/wane
cd wane
```

Create the virtual environment and install dependencies:

```bash
make setup
```

Use the project's virtual environment for Python commands:

```bash
.venv/bin/python --version
```

### Run the tests

Run the non-Docker test suite:

```bash
make test
```

Run the Docker-dependent tests:

```bash
make test-docker
```

Run the mutation harness separately:

```bash
.venv/bin/python scripts/mutation_check.py
```

The mutation harness should not be run concurrently with the test suite.

### Run the final demonstration

The final demonstration runner provisions a fresh run, builds and starts the services, exercises the agent's authority-decay phase, performs the isolation probe, collects the evidence bundle, verifies it, and renders the assurance report.

From the project root:

```bash
bash migrate/run_on_my_machine.sh
```

The runner creates a timestamped `run-final-*` directory containing the generated evidence and report.

To open the report from WSL:

```bash
explorer.exe "$(wslpath -w run-final-<TIMESTAMP>/report.html)"
```

Replace `<TIMESTAMP>` with the actual run timestamp printed by the script.

**Note:** The runner requires Docker to be available. It uses a local base image, `wane-base:local`, where configured. If the image has not been built, follow the local image build instructions in `scripts/build_local_base_image.sh`.

## Project structure

```text
wane/
├── .kiro/                 # Kiro steering, specifications and hooks
├── docs/                  # Architecture, status and implementation notes
├── examples/              # Example evidence bundles and reports
├── experiments/           # Earlier design experiments
├── scripts/               # Provisioning, collection and verification utilities
├── src/wane/              # Core implementation and Tether services
├── tests/                 # Unit, property, crash and Docker tests
├── migrate/                # Final-run migration and execution utilities
├── Makefile
├── pyproject.toml
├── README.md
├── LICENSE
└── NOTICE.md
```

## Current limitations and security boundaries

Wane is an experimental demonstration, not a production payment authorization system.

The following limitations are intentional and should be considered when interpreting its results:

- **Simulated provider:** The provider maintains a mock ledger. Level 3 corroboration applies only to the signed snapshots produced by this provider. It says nothing about real payment systems or other credentials.
- **Single-node witness:** The witness is not a distributed quorum. Its records are durable, but the system does not claim immutable or tamper-proof storage.
- **Trust assumptions:** The design does not protect against every compromise of the enforcement point, signing keys, witness, observer, or provider.
- **Rollback protection:** Detecting rollback of a witness copy requires a separately saved trusted checkpoint. The final demonstration does not supply all such checkpoints.
- **Idempotency:** Retry and crash-recovery behavior is tested against the mock provider. This is not a universal exactly-once guarantee. Power-loss durability has not been established.
- **Restoration, revocation and renewal:** These lifecycle features are not implemented in the running enforcement point. The verifier understands restoration-related evidence, but that does not mean the complete lifecycle is operational. See [`docs/STATUS.md`](docs/STATUS.md).
- **Request proof:** The request proof uses a custom Ed25519 construction. It is not DPoP or RFC 9449.
- **Isolation testing:** The isolation probe is operator-run. It is not an independently signed security assessment.

Wane has not undergone an independent security audit and should not be treated as production-ready.

## Kiro usage

Kiro was used as part of the development workflow, alongside other engineering tools.

Its contribution included investigating the restoration timeline, identifying missing regression coverage, adding tests for relevant evidence-handling behavior, and updating implementation documentation.

The project includes its Kiro steering and specification files under `.kiro/`.

See [`docs/KIRO_WRITEUP.md`](docs/KIRO_WRITEUP.md) for the development account.

## What's next

Future work includes:

- Completing the restoration, revocation, and renewal lifecycle.
- Integrating a real external provider through the adapter architecture.
- Exploring distributed witness deployments and stronger rollback protection.
- Expanding adversarial testing and independent verification.
- Improving the assurance report with more accessible evidence inspection.

## License

Wane is released under the MIT License. See [`LICENSE`](LICENSE).

Third-party dependency notices are available in [`NOTICE.md`](NOTICE.md).