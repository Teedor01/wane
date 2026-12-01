import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ALG = "EdDSA"
TYP = "wane-grant+jwt"
REQUIRED = ("iss", "aud", "sub", "jti", "exp", "iat", "cap", "policy_hash", "run_id")


class GrantError(ValueError):
    pass


def issue_grant(issuer_key, *, issuer_id, audience, subject, grant_id, capability_id, policy_hash, run_id, issued_at, expires_at) -> str:
    for name, v in (("issued_at", issued_at), ("expires_at", expires_at)):
        if type(v) is not int:
            raise GrantError("%s must be an integer" % name)
    if expires_at <= issued_at:
        raise GrantError("expires_at must be after issued_at")
    claims = {"iss": issuer_id, "aud": audience, "sub": subject, "jti": grant_id, "iat": issued_at, "exp": expires_at,
              "cap": capability_id, "policy_hash": policy_hash, "run_id": run_id}
    return jwt.encode(claims, issuer_key._sk, algorithm=ALG, headers={"typ": TYP, "kid": issuer_id})


def verify_grant(token, issuer_public: bytes, *, audience: str, now: int) -> dict:
    if not isinstance(token, str) or token.count(".") != 2:
        raise GrantError("malformed grant")
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != ALG:
            raise GrantError("grant algorithm must be %s" % ALG)
        if header.get("typ") != TYP:
            raise GrantError("grant typ header must be %s" % TYP)
        if not header.get("kid"):
            raise GrantError("grant is missing the kid header")
        claims = jwt.decode(token, Ed25519PublicKey.from_public_bytes(bytes(issuer_public)), algorithms=[ALG], audience=audience,
                            options={"require": list(REQUIRED), "verify_exp": False, "verify_iat": False, "verify_nbf": False})
    except GrantError:
        raise
    except Exception as ex:   
        raise GrantError("grant rejected: %s" % type(ex).__name__) from None
    if header["kid"] != claims["iss"]:
        raise GrantError("kid does not match the issuer claim")
    for name in ("iat", "exp"):
        if type(claims[name]) is not int:
            raise GrantError("%s must be an integer" % name)
    if type(now) is not int:
        raise GrantError("now must be an integer")
    if not (claims["iat"] <= now < claims["exp"]):
        raise GrantError("grant is not valid at the supplied time")
    return claims
