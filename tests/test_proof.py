"""T-15: request-proof binding. This is a CUSTOM Ed25519 signed-request construction (decision D-08). It is not DPoP and does not
claim RFC 9449 compliance."""
import copy

import pytest

from wane.kernel.canonical import CanonicalError, canonical_bytes
from wane.kernel.crypto import SigningKey, hash_obj, sha256_hex
from wane.tether.grants import issue_grant, verify_grant
from wane.tether.proof import PROOF_FORMAT, ProofError, idempotency_ref, make_proof, verify_proof

AUD = "tether-ep"


@pytest.fixture
def world():
    issuer, agent = SigningKey.generate(), SigningKey.generate()
    token = issue_grant(issuer, issuer_id="signer", audience=AUD, subject=agent.key_id, grant_id="g-1", capability_id="cap-1",
                        policy_hash="p" * 64, run_id="run-1", issued_at=1000, expires_at=2000)
    claims = verify_grant(token, issuer.public_bytes(), audience=AUD, now=1500)
    return issuer, agent, token, claims


def fields(**over):
    f = dict(method="POST", path="/v1/request", action_class="charge", amount=500, nonce="n-1", issued_at=1500, request_id="req-1")
    f.update(over)
    return f


def proof_for(world, **over):
    _, agent, token, claims = world
    return make_proof(agent, token, claims, AUD, **fields(**over))


def check(world, proof, **over):
    _, _, token, claims = world
    kw = dict(grant_token=token, grant_claims=claims, audience=AUD, method="POST", path="/v1/request", now=1500)
    kw.update(over)
    return verify_proof(proof, **kw)


def test_a_well_formed_proof_verifies_and_returns_its_fields(world):
    f = check(world, proof_for(world))
    assert (f["amount"], f["action_class"], f["nonce"], f["request_id"], f["grant_id"]) == (500, "charge", "n-1", "req-1", "g-1")


def test_format_is_declared_and_never_called_dpop(world):
    p = proof_for(world)
    assert p["fields"]["format"] == PROOF_FORMAT and "dpop" not in PROOF_FORMAT.lower()


@pytest.mark.parametrize("name,value", [("method", "GET"), ("path", "/v1/other"), ("audience", "other-ep"), ("amount", 501), ("action_class", "refund"),
                                        ("nonce", "n-2"), ("grant_id", "g-2"), ("grant_hash", "0" * 64), ("request_id", "req-2"), ("issued_at", 1501)])
def test_altering_any_signed_field_invalidates_the_signature(world, name, value):
    p = copy.deepcopy(proof_for(world))
    p["fields"][name] = value
    with pytest.raises(ProofError):
        check(world, p)


@pytest.mark.parametrize("over", [dict(method="GET"), dict(path="/v1/other"), dict(audience="other-ep")])
def test_a_valid_proof_cannot_be_used_for_a_different_request_target(world, over):
    with pytest.raises(ProofError):
        check(world, proof_for(world), **over)


def test_a_proof_cannot_be_used_with_a_different_grant(world):
    issuer, agent, token, claims = world
    other = issue_grant(issuer, issuer_id="signer", audience=AUD, subject=agent.key_id, grant_id="g-2", capability_id="cap-1",
                        policy_hash="p" * 64, run_id="run-1", issued_at=1000, expires_at=2000)
    oc = verify_grant(other, issuer.public_bytes(), audience=AUD, now=1500)
    with pytest.raises(ProofError):
        verify_proof(proof_for(world), grant_token=other, grant_claims=oc, audience=AUD, method="POST", path="/v1/request", now=1500)


def test_the_proof_must_be_signed_by_the_key_the_grant_is_bound_to(world):
    _, _, token, claims = world
    thief = SigningKey.generate()
    with pytest.raises(ProofError):
        check(world, make_proof(thief, token, claims, AUD, **fields()))


def test_a_swapped_public_key_with_a_valid_self_signature_is_still_rejected(world):
    _, _, token, claims = world
    thief = SigningKey.generate()
    p = make_proof(thief, token, claims, AUD, **fields())
    assert p["fields"]["agent_public_key"] == thief.public_bytes().hex()
    with pytest.raises(ProofError):                                           # the signature is valid; the key is not the one in grant.sub
        check(world, p)


def test_a_signature_made_for_another_purpose_does_not_verify(world):
    _, agent, token, claims = world
    p = proof_for(world)
    p["signature"] = agent.sign("record/adapter", canonical_bytes(p["fields"]))        # right key, wrong domain
    with pytest.raises(ProofError):
        check(world, p)


@pytest.mark.parametrize("now,ok", [(1500, True), (1560, True), (1441, True), (1561, False), (1439, False)])
def test_issued_at_must_be_within_the_skew_window(world, now, ok):
    if ok:
        check(world, proof_for(world), now=now, max_skew=60)
    else:
        with pytest.raises(ProofError):
            check(world, proof_for(world), now=now, max_skew=60)


@pytest.mark.parametrize("bad", [None, [], "x", {}, {"fields": {}, "signature": "00"}, {"fields": None, "signature": "00" * 64}])
def test_malformed_proofs_are_rejected(world, bad):
    with pytest.raises(ProofError):
        check(world, bad)


@pytest.mark.parametrize("over", [dict(amount=True), dict(amount="5"), dict(nonce=""), dict(nonce=5), dict(request_id="")])
def test_field_types_are_enforced_even_when_correctly_signed(world, over):
    with pytest.raises(ProofError):
        check(world, proof_for(world, **over))


def test_a_float_amount_cannot_be_signed_and_a_proof_edited_to_hold_one_is_rejected(world):
    with pytest.raises(CanonicalError):
        proof_for(world, amount=1.5)
    p = copy.deepcopy(proof_for(world))
    p["fields"]["amount"] = 1.5
    with pytest.raises(ProofError):
        check(world, p)


def test_extra_unsigned_fields_are_rejected(world):
    p = copy.deepcopy(proof_for(world))
    p["fields"]["note"] = "hi"
    with pytest.raises(ProofError):
        check(world, p)


def test_grant_hash_is_the_hash_of_the_exact_token(world):
    _, _, token, _ = world
    assert proof_for(world)["fields"]["grant_hash"] == sha256_hex(token.encode())


def test_idempotency_reference_is_stable_and_depends_on_request_and_capability():
    a = idempotency_ref("cap-1", "req-1")
    assert a == idempotency_ref("cap-1", "req-1") and a != idempotency_ref("cap-1", "req-2") and a != idempotency_ref("cap-2", "req-1")
    assert a.startswith("idem-") and len(a) <= 200
