import os
import stat

import pytest

from wane.kernel.crypto import SigningKey, hash_obj, key_id, sha256_hex, verify_signature


def test_sign_verify_roundtrip():
    k = SigningKey.generate()
    sig = k.sign("ctx", b"hello")
    assert verify_signature(k.public_bytes(), "ctx", b"hello", sig)


def test_wrong_message_wrong_key_wrong_context_fail():
    k, other = SigningKey.generate(), SigningKey.generate()
    sig = k.sign("ctx-a", b"hello")
    assert not verify_signature(k.public_bytes(), "ctx-a", b"hellO", sig)
    assert not verify_signature(other.public_bytes(), "ctx-a", b"hello", sig)
    assert not verify_signature(k.public_bytes(), "ctx-b", b"hello", sig)   # domain separation


@pytest.mark.parametrize("junk", ["", "zz", "00" * 10, "00" * 64, None, 5, "g" * 128])
def test_malformed_signatures_return_false_not_raise(junk):
    k = SigningKey.generate()
    assert verify_signature(k.public_bytes(), "ctx", b"m", junk) is False


def test_malformed_public_key_returns_false():
    k = SigningKey.generate()
    assert verify_signature(b"short", "ctx", b"m", k.sign("ctx", b"m")) is False


def test_key_id_is_stable_and_distinct():
    a, b = SigningKey.generate(), SigningKey.generate()
    assert key_id(a.public_bytes()) == a.key_id == key_id(a.public_bytes())
    assert a.key_id != b.key_id and a.key_id.startswith("k_")


def test_sha256_known_answer():
    assert sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_hash_obj_is_canonical():
    assert hash_obj({"a": 1, "b": 2}) == hash_obj({"b": 2, "a": 1})


def test_private_key_persistence_is_0600_and_roundtrips(tmp_path):
    k = SigningKey.generate()
    p = tmp_path / "k.key"
    k.save(p)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    k2 = SigningKey.load(p)
    assert k2.public_bytes() == k.public_bytes()
    assert verify_signature(k.public_bytes(), "c", b"m", k2.sign("c", b"m"))
