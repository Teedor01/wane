import copy

import pytest

from helpers import CHAIN_OF, make_keys, sample_body
from wane.kernel.crypto import SigningKey
from wane.kernel.records import (CHAIN_RULES, GENESIS, MAX_RECORD_BYTES, RecordError, build_record, record_ref, validate_body,
                                 verify_chain, verify_record)

ALL_KINDS = sorted(CHAIN_OF)


def mk(kind, key, seq=1, prev=GENESIS, t=1000):
    return build_record(key, CHAIN_OF[kind], seq, prev, kind, sample_body(kind), t)


@pytest.mark.parametrize("kind", ALL_KINDS)
def test_every_kind_roundtrips(kind):
    k = SigningKey.generate()
    r = mk(kind, k)
    assert verify_record(r, k.public_bytes()) == []
    assert r["author_key_id"] == k.key_id and r["seq"] == 1 and r["prev_hash"] == GENESIS


@pytest.mark.parametrize("kind", ALL_KINDS)
def test_tampering_any_field_is_detected(kind):
    k = SigningKey.generate()
    r = mk(kind, k)
    for field, new in [("seq", 2), ("prev_hash", "1" * 64), ("kind", "register" if kind != "register" else "approval"),
                       ("author_time", 1), ("chain_id", "x"), ("author_key_id", "k_other")]:
        t = copy.deepcopy(r)
        t[field] = new
        assert verify_record(t, k.public_bytes()), field
    t = copy.deepcopy(r)
    first = next(iter(t["body"]))
    t["body"][first] = "TAMPERED" if isinstance(t["body"][first], str) else 123456789
    assert verify_record(t, k.public_bytes())
    t = copy.deepcopy(r); t["signature"] = "0" * 128
    assert verify_record(t, k.public_bytes())
    t = copy.deepcopy(r); t["record_hash"] = "0" * 64
    assert verify_record(t, k.public_bytes())


def test_wrong_key_fails():
    assert verify_record(mk("register", SigningKey.generate()), SigningKey.generate().public_bytes())


def test_signature_does_not_cover_itself_and_hash_ignores_it():
    k = SigningKey.generate()
    r = mk("register", k)
    r2 = copy.deepcopy(r); r2["signature"] = "ab" * 64
    assert r2["record_hash"] == r["record_hash"]            # the hash is over everything except the signature


def test_chain_context_prevents_cross_chain_replay():
    """A record signed for the adapter chain cannot be relabelled and replayed on the transitions chain."""
    k = SigningKey.generate()
    r = mk("request_decision", k)
    t = copy.deepcopy(r); t["chain_id"] = "transitions"
    assert verify_record(t, k.public_bytes())


def test_sequence_starts_at_one():
    with pytest.raises(RecordError):
        build_record(SigningKey.generate(), "transitions", 0, GENESIS, "register", sample_body("register"), 1)


def test_first_record_must_reference_genesis():
    k = SigningKey.generate()
    bad = build_record(k, "transitions", 1, "9" * 64, "register", sample_body("register"), 1000)
    assert any("genesis" in e or "prev" in e for e in verify_chain([bad], lambda kid: k.public_bytes() if kid == k.key_id else None))


def test_kind_must_belong_to_chain():
    with pytest.raises(RecordError):
        build_record(SigningKey.generate(), "observations", 1, GENESIS, "register", sample_body("register"), 1)
    with pytest.raises(RecordError):
        build_record(SigningKey.generate(), "no-such-chain", 1, GENESIS, "register", sample_body("register"), 1)


@pytest.mark.parametrize("kind", ALL_KINDS)
def test_body_schema_is_strict(kind):
    good = sample_body(kind)
    assert validate_body(kind, good) == []
    missing = copy.deepcopy(good); missing.pop(next(iter(missing)))
    assert validate_body(kind, missing)
    extra = copy.deepcopy(good); extra["surprise"] = 1
    assert validate_body(kind, extra)
    for field in good:
        wrong = copy.deepcopy(good)
        wrong[field] = 1.5                                      # floats are never valid in a body
        assert validate_body(kind, wrong), (kind, field)


def test_unknown_kind_rejected():
    assert validate_body("nonsense", {})


def test_record_size_limit():
    k = SigningKey.generate()
    body = sample_body("revocation_snapshot")
    body["revoked_grants"] = ["g" * 100] * 800
    with pytest.raises(RecordError):
        build_record(k, "transitions", 1, GENESIS, "revocation_snapshot", body, 1)
    assert MAX_RECORD_BYTES == 64 * 1024


def _chain(n=4):
    k = SigningKey.generate()
    recs, prev = [], GENESIS
    for i in range(1, n + 1):
        r = build_record(k, "transitions", i, prev, "register", dict(sample_body("register"), capability_id="cap-%d" % i), 1000 + i)
        recs.append(r); prev = r["record_hash"]
    return k, recs


def resolver(k):
    return lambda kid: k.public_bytes() if kid == k.key_id else None


def test_valid_chain_verifies():
    k, recs = _chain()
    assert verify_chain(recs, resolver(k)) == []


@pytest.mark.parametrize("mutate,needle", [
    (lambda r: r.pop(1), "seq"),                                           # deleted from the middle
    (lambda r: r.__setitem__(slice(1, 3), [r[2], r[1]]), "seq"),           # reordered
    (lambda r: r.append(r[-1]), "seq"),                                    # duplicate tail
    (lambda r: r.__setitem__(2, dict(r[2], prev_hash="2" * 64)), "prev"),  # broken link
])
def test_chain_defects_are_reported(mutate, needle):
    k, recs = _chain()
    recs = copy.deepcopy(recs)
    mutate(recs)
    errors = verify_chain(recs, resolver(k))
    assert errors and any(needle in e for e in errors), errors


def test_chain_with_unknown_author_key_is_rejected():
    k, recs = _chain()
    assert verify_chain(recs, lambda kid: None)


def test_record_ref():
    k = SigningKey.generate()
    r = mk("register", k)
    assert record_ref(r) == {"chain_id": "transitions", "seq": 1, "record_hash": r["record_hash"]}


def test_chain_rules_assign_one_role_per_chain():
    assert CHAIN_RULES["transitions"]["role"] == "signer"
    assert CHAIN_RULES["adapter"]["role"] == "adapter"
    assert CHAIN_RULES["observations"]["role"] == "observer"
