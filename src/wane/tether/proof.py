from wane.kernel.canonical import CanonicalError, canonical_bytes
from wane.kernel.crypto import key_id, sha256_hex, verify_signature

PROOF_FORMAT = "wane-request-proof-1"
CONTEXT = "tether/request-proof"
FIELDS = ("format", "agent_public_key", "grant_hash", "grant_id", "audience", "method", "path", "action_class", "amount", "nonce",
          "issued_at", "request_id")


class ProofError(ValueError):
    pass


def idempotency_ref(capability_id: str, request_id: str) -> str:
    """Stable provider idempotency reference derived from the request ID and capability (architecture 7.5)."""
    return "idem-" + sha256_hex(canonical_bytes({"capability_id": capability_id, "request_id": request_id}))[:40]


def make_proof(agent_key, grant_token, grant_claims, audience, *, method, path, action_class, amount, nonce, issued_at, request_id) -> dict:
    f = {"format": PROOF_FORMAT, "agent_public_key": agent_key.public_bytes().hex(), "grant_hash": sha256_hex(grant_token.encode("utf-8")),
         "grant_id": grant_claims["jti"], "audience": audience, "method": method, "path": path, "action_class": action_class, "amount": amount,
         "nonce": nonce, "issued_at": issued_at, "request_id": request_id}
    return {"fields": f, "signature": agent_key.sign(CONTEXT, canonical_bytes(f))}


def _s(v):
    return isinstance(v, str) and v != ""


def verify_proof(proof, *, grant_token, grant_claims, audience, method, path, now, max_skew=60) -> dict:
    """Return the signed fields, or raise ProofError. `method`, `path` and `audience` are what the EP actually received, not what was claimed."""
    if not isinstance(proof, dict) or set(proof) != {"fields", "signature"} or not isinstance(proof["fields"], dict):
        raise ProofError("malformed proof")
    f = proof["fields"]
    if set(f) != set(FIELDS) or f["format"] != PROOF_FORMAT:
        raise ProofError("proof fields are not exactly the signed set")
    if not all(_s(f[k]) for k in ("agent_public_key", "grant_hash", "grant_id", "audience", "method", "path", "action_class", "nonce", "request_id")):
        raise ProofError("proof string fields must be non-empty strings")
    if type(f["amount"]) is not int or type(f["issued_at"]) is not int:
        raise ProofError("amount and issued_at must be integers")
    try:
        pub = bytes.fromhex(f["agent_public_key"])
        msg = canonical_bytes(f)
    except (ValueError, CanonicalError):
        raise ProofError("malformed proof") from None
    if len(pub) != 32 or not verify_signature(pub, CONTEXT, msg, proof["signature"]):
        raise ProofError("proof signature is not valid")
    if key_id(pub) != grant_claims.get("sub"):
        raise ProofError("proof key is not the key the grant is bound to")
    if f["grant_hash"] != sha256_hex(grant_token.encode("utf-8")) or f["grant_id"] != grant_claims.get("jti"):
        raise ProofError("proof is bound to a different grant")
    for name, actual in (("audience", audience), ("method", method), ("path", path)):
        if f[name] != actual:
            raise ProofError("proof %s does not match the request" % name)
    if abs(now - f["issued_at"]) > max_skew:
        raise ProofError("proof issued_at is outside the allowed window")
    return f
