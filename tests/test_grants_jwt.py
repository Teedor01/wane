"""K-10: PyJWT with EdDSA pinned. The wrapper must never negotiate algorithms."""
import base64
import json

import jwt
import pytest
from cryptography.hazmat.primitives import serialization

from wane.kernel.crypto import SigningKey
from wane.tether.grants import GrantError, issue_grant, verify_grant

ISSUER = SigningKey.generate()
KW = dict(audience="wane-ep", subject="k_agent", grant_id="g-1", capability_id="cap-1", policy_hash="b" * 64, run_id="run-1",
          issued_at=1000, expires_at=2000)


def tok(**over):
    return issue_grant(ISSUER, issuer_id=ISSUER.key_id, **{**KW, **over})


def ok(token, now=1500, **over):
    return verify_grant(token, ISSUER.public_bytes(), audience=over.get("audience", "wane-ep"), now=now)


def b64(d):
    return base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).rstrip(b"=").decode()


def test_eddsa_roundtrip_and_header():
    t = tok()
    h = jwt.get_unverified_header(t)
    assert h["alg"] == "EdDSA" and h["typ"] == "wane-grant+jwt" and h["kid"] == ISSUER.key_id
    c = ok(t)
    assert c["sub"] == "k_agent" and c["jti"] == "g-1" and c["cap"] == "cap-1" and c["policy_hash"] == "b" * 64 and c["iss"] == ISSUER.key_id


def test_tampered_payload_rejected():
    h, p, s = tok().split(".")
    claims = json.loads(base64.urlsafe_b64decode(p + "=="))
    claims["sub"] = "k_attacker"
    with pytest.raises(GrantError):
        ok(".".join([h, b64(claims), s]))


def test_alg_none_rejected():
    forged = jwt.encode({"iss": ISSUER.key_id, "aud": "wane-ep", "sub": "k_agent", "jti": "g", "exp": 2000, "iat": 1000}, None, algorithm="none")
    with pytest.raises(GrantError):
        ok(forged)


def test_hs256_public_key_confusion_rejected():
    pub = ISSUER.public_bytes()
    forged = jwt.encode({"iss": ISSUER.key_id, "aud": "wane-ep", "sub": "k_agent", "jti": "g", "exp": 2000, "iat": 1000}, pub, algorithm="HS256",
                        headers={"typ": "wane-grant+jwt", "kid": ISSUER.key_id})
    with pytest.raises(GrantError):
        ok(forged)


def test_header_alg_swapped_to_none_rejected():
    _, p, _ = tok().split(".")
    with pytest.raises(GrantError):
        ok(".".join([b64({"alg": "none", "typ": "wane-grant+jwt", "kid": ISSUER.key_id}), p, ""]))


def test_wrong_issuer_key_rejected():
    with pytest.raises(GrantError):
        verify_grant(tok(), SigningKey.generate().public_bytes(), audience="wane-ep", now=1500)


def test_wrong_audience_rejected():
    with pytest.raises(GrantError):
        ok(tok(), audience="someone-else")


@pytest.mark.parametrize("now", [999, 2000, 2001, 10**9])
def test_validity_window_uses_explicit_time(now):
    with pytest.raises(GrantError):
        ok(tok(), now=now)                                      # before issue, at expiry, after expiry
    assert ok(tok(), now=1000) and ok(tok(), now=1999)


def test_missing_typ_or_kid_rejected():
    claims = {"iss": ISSUER.key_id, "aud": "wane-ep", "sub": "k_agent", "jti": "g", "exp": 2000, "iat": 1000, "cap": "c", "policy_hash": "b" * 64, "run_id": "r"}
    sk = serialization.load_pem_private_key  # noqa: F841  (silence unused import in some linters)
    no_typ = jwt.encode(claims, ISSUER._sk, algorithm="EdDSA", headers={"kid": ISSUER.key_id})
    no_kid = jwt.encode(claims, ISSUER._sk, algorithm="EdDSA", headers={"typ": "wane-grant+jwt"})
    wrong_typ = jwt.encode(claims, ISSUER._sk, algorithm="EdDSA", headers={"typ": "JWT", "kid": ISSUER.key_id})
    for t in (no_typ, no_kid, wrong_typ):
        with pytest.raises(GrantError):
            ok(t)


@pytest.mark.parametrize("drop", ["iss", "aud", "sub", "jti", "exp", "iat", "cap", "policy_hash", "run_id"])
def test_required_claims_must_be_present(drop):
    claims = {"iss": ISSUER.key_id, "aud": "wane-ep", "sub": "k_agent", "jti": "g", "exp": 2000, "iat": 1000, "cap": "c", "policy_hash": "b" * 64, "run_id": "r"}
    claims.pop(drop)
    t = jwt.encode(claims, ISSUER._sk, algorithm="EdDSA", headers={"typ": "wane-grant+jwt", "kid": ISSUER.key_id})
    with pytest.raises(GrantError):
        ok(t)


def test_garbage_input_rejected_not_crashing():
    for g in ["", "a.b.c", "....", "not a token", None, 5]:
        with pytest.raises(GrantError):
            verify_grant(g, ISSUER.public_bytes(), audience="wane-ep", now=1500)


def test_issue_rejects_non_integer_times_and_inverted_window():
    for bad in [dict(issued_at=1.5), dict(expires_at=2000.0), dict(expires_at=500)]:
        with pytest.raises(GrantError):
            tok(**bad)


def test_decode_is_always_called_with_eddsa_pinned(monkeypatch):
    """White-box: our own pin must be present, not merely PyJWT's incidental key-type checks."""
    seen = {}
    real = jwt.decode

    def spy(*a, **kw):
        seen.update(kw)
        return real(*a, **kw)

    monkeypatch.setattr("wane.tether.grants.jwt.decode", spy)
    ok(tok())
    assert seen["algorithms"] == ["EdDSA"]
    assert seen["options"]["verify_exp"] is False          # time is checked explicitly against the supplied `now`


def test_non_eddsa_header_is_rejected_before_any_decoding(monkeypatch):
    """White-box: the explicit header check must run first (defence in depth), so decode is never reached."""
    reached = []
    real = jwt.decode
    monkeypatch.setattr("wane.tether.grants.jwt.decode", lambda *a, **kw: (reached.append(1), real(*a, **kw))[1])
    forged = jwt.encode({"iss": ISSUER.key_id, "aud": "wane-ep", "sub": "k_agent", "jti": "g", "exp": 2000, "iat": 1000}, None,
                        algorithm="none", headers={"typ": "wane-grant+jwt", "kid": ISSUER.key_id})
    with pytest.raises(GrantError):
        ok(forged)
    assert reached == []
