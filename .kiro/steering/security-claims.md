# Wane: claims and non-claims (read before writing any user-facing text)

Never claim: tamper-proof, immutable, universally exactly-once, production-ready, secure, anonymous, cryptographically erased,
independently verified enforcement, real-provider behavior, protection from a compromised EP/witness/observer/provider,
or detection of unwitnessed-suffix rewriting. The provider is **simulated**.

Never call the request proof DPoP or RFC 9449-compliant: it is a custom Ed25519-signed proof.

Evidence rules (non-negotiable):
- Missing independent evidence is never displayed or counted as success. Its status is exactly `NOT INDEPENDENTLY OBSERVED`.
- A contradicting observation overrides positive adapter assertions.
- The witness must acknowledge a record before an accepted action reaches the provider.
- The verifier must not import or execute adapter code.
- The ledger observer and provider ledger stay separate from the enforcement point's own records.
- No custom cryptographic primitives. No weakening or deleting a test to get a green result.
