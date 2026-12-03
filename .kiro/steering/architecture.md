# Wane: architecture steering

Shared foundation (`src/wane/kernel`, `witness`, `verifier`, `conformance`): canonical signed policy, pure evaluator, strict
`max`/`set` power order, signed hash-chained records, record-receiving witness, verifier with three evidence levels, adapter
conformance tests. It contains no key custody, provider clients, credential handling or branches on adapter identity.

Tether (`src/wane/tether`): enforcement point with credential custody, mock provider with its own ledger and idempotency,
ledger observer with read-only access, signed observations, replay protection, clock recovery, crash recovery.

Chains: `transitions` (signer), `adapter` (Tether EP), `observations` (observer). Each has exactly one authorized author role.
