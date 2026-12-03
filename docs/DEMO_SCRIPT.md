# Demo script (target 2:40, hard limit 3:00)

Record from a fresh run made with the decay phase (`--l1-offset 45 --l2-offset 90`, `AGENT_DECAY_PHASE=1`). Do the waiting off camera, or speed up
the wait and say so on screen. Show real output only.

| Time | On screen | Say |
|---|---|---|
| 0:00 | `report.html` header | "An AI agent gets spending authority that shrinks over time. Wane records every decision and says exactly how much of it is proven." |
| 0:15 | Policy: L0 50,000 charge+refund, L1 10,000 charge only, L2 nothing | "Signed policy. At L1 the agent can only charge, up to 10,000. At L2 nothing." |
| 0:30 | `agent_log.json` or agent logs: charge 500, 1,200, refund 300 accepted; identical retry; 60,000 refused; replayed nonce rejected | "Normal use, a safe retry, an over-limit request and a replay." |
| 0:55 | Provider ledger: 3 entries (the retry added none) | "The mock provider's own ledger shows three operations, not four." |
| 1:10 | Requests after the boundary: 20,000 charge refused, refund refused, 5,000 charge accepted; after L2 everything refused | "Same agent, same grant. Time passed, so authority fell." |
| 1:40 | `make verify-example` style command on the new bundle, then the report | "A verifier reads the evidence bundle with a pinned trust root. It never reads the clock." |
| 2:00 | Report columns: policy-consistent, recorded, independently observed | "Three columns, kept apart. Recorded is the enforcement point's own claim. Observed means a separate observer matched the mock ledger." |
| 2:20 | The `NOT SUPPLIED` checkpoint line and the mock-provider caveat | "What this does not prove: the provider is simulated, and rollback of the witness copy needs a saved checkpoint." |
| 2:35 | Repo URL | "Open source, MIT. Built with Kiro; the write-up says exactly how." |

Do not say: tamper-proof, immutable, secure, production-ready, exactly-once, or that isolation is proven.
Only show the isolation probe if you ran it on this run (`make test-docker` covers it; the probe is operator-run).
