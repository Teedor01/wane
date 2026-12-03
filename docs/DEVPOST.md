# Devpost text (draft)

**Category:** [decide: Frankenstein or Costume Contest are the closest fits; Skeleton Crew is excluded (needs two applications); Resurrection does not fit]
**App URL:** [GitHub Pages URL of examples/demo-run/report.html after enabling Pages]
**Repo:** [public GitHub URL; MIT license; `.kiro/` at root]
**Video:** [public YouTube URL, under 3:00]

## Inspiration
AI agents are given spending power that people expect to be temporary. Systems usually either grant it or revoke it; few can show, afterwards, what the agent was allowed to do at each moment and how much of that record anyone else can corroborate.

## What it does
Wane gives an agent a capability whose limits step down on a signed schedule (50,000 charge or refund, then 10,000 charge only, then nothing). Its enforcement point, Tether, witnesses each decision before acting, refuses replays and retries safely. A verifier then reads an evidence bundle and reports every decision at three levels that are never merged: consistent with the signed policy, recorded by the enforcement point, and independently observed against the provider's ledger. Missing evidence shows as missing.

## How we built it
Python, Ed25519/SHA-256 through `cryptography`, signed grants with PyJWT, an append-only signed record chain with an independent witness, SQLite, and a Docker Compose topology with three internal networks. Tests include property tests, crash-injection tests and a mutation harness. Kiro: [see docs/KIRO_WRITEUP.md; fill in from the real `.kiro/`].

## Challenges
Keeping claims honest: the report must never turn "the adapter said so" into "proven". We found and fixed our own gaps (for example, the observer overwrote the snapshot its observations cited, so the evidence bundle did not contain it).

## Accomplishments
A real Compose run whose four decisions verify with zero integrity findings and whose three charges match the provider's own ledger; the cited snapshot digest was recomputed from the ledger and matched.

## What we learned
Separating "recorded" from "observed" changes what you build: the independent observer and the witness are the product, not extras.

## Limits
The provider is a simulated mock. Not tamper-proof; no protection against a compromised enforcement point, signer, witness, observer or provider. Witness rollback is detected only against a saved checkpoint. Restoration, revocation and renewal are not implemented in the running enforcement point. Not production-ready or audited.
