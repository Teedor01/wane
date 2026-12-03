import json

import pytest

from wane.kernel.crypto import SigningKey
from wane.kernel.trustroot import ROLES, TrustRoot, TrustRootError


def keys():
    return {r: SigningKey.generate() for r in ROLES}


def test_build_and_lookup():
    ks = keys()
    tr = TrustRoot.build({r: k.public_bytes() for r, k in ks.items()})
    for r, k in ks.items():
        assert tr.public_key(r) == k.public_bytes()
        assert tr.role_of_key_id(k.key_id) == r
    assert tr.chain_author_role("transitions") == "signer"
    assert tr.chain_author_role("adapter") == "adapter"
    assert tr.chain_author_role("observations") == "observer"


def test_one_key_cannot_hold_two_roles():
    ks = keys()
    pubs = {r: k.public_bytes() for r, k in ks.items()}
    pubs["observer"] = pubs["adapter"]                       # an observer that is the adapter is not independent
    with pytest.raises(TrustRootError):
        TrustRoot.build(pubs)


def test_missing_and_unknown_roles_rejected():
    ks = keys()
    pubs = {r: k.public_bytes() for r, k in ks.items()}
    missing = dict(pubs); missing.pop("witness")
    with pytest.raises(TrustRootError):
        TrustRoot.build(missing)
    with pytest.raises(TrustRootError):
        TrustRoot.build(dict(pubs, intruder=SigningKey.generate().public_bytes()))


def test_json_roundtrip_and_hash_is_stable():
    ks = keys()
    tr = TrustRoot.build({r: k.public_bytes() for r, k in ks.items()})
    tr2 = TrustRoot.from_json(tr.to_json())
    assert tr2.hash == tr.hash and tr2.public_key("signer") == tr.public_key("signer")


def test_tampered_trust_root_file_is_rejected():
    ks = keys()
    tr = TrustRoot.build({r: k.public_bytes() for r, k in ks.items()})
    d = json.loads(tr.to_json())
    d["roles"]["observer"]["public_key"] = SigningKey.generate().public_bytes().hex()
    with pytest.raises(TrustRootError):
        TrustRoot.from_json(json.dumps(d))                   # hash no longer matches the contents


def test_key_resolver_returns_only_pinned_keys():
    ks = keys()
    tr = TrustRoot.build({r: k.public_bytes() for r, k in ks.items()})
    assert tr.resolve_key(ks["signer"].key_id) == ks["signer"].public_bytes()
    assert tr.resolve_key("k_unknown") is None
