"""Mock provider (architecture 2.1, 7.5, 7.6). It is a SIMULATION with its own ledger. It is a trust assumption, not a real provider.

Two credentials, never interchangeable: the write credential (held only by the enforcement point) can charge and look up by
reference; the read-only statement credential (held by the observer) can fetch signed snapshots and nothing else.
"""
import threading

import pytest

from wane.kernel.crypto import SigningKey
from wane.kernel.snapshot import verify_snapshot
from wane.tether.provider import MockProvider, ProviderError, Unauthorized

W, R = "write-credential-0123456789", "read-credential-0123456789a"


def make(tmp_path=None, **kw):
    key = SigningKey.generate()
    p = MockProvider(":memory:" if tmp_path is None else str(tmp_path / "provider.sqlite"), key, write_credential=W, read_credential=R,
                     clock=lambda: 5000, **kw)
    return p, key


def test_a_charge_writes_one_ledger_entry_and_returns_the_result():
    p, _ = make()
    r = p.charge(W, "idem-1", 500)
    assert (r["status"], r["amount"], r["cursor"], r["replayed"], r["idempotency_ref"]) == ("committed", 500, 1, False, "idem-1")
    assert r["operation_id"]
    assert p.charge(W, "idem-2", 70)["cursor"] == 2


def test_repeating_a_reference_returns_the_original_and_creates_no_second_entry():
    p, _ = make()
    first = p.charge(W, "idem-1", 500)
    again = p.charge(W, "idem-1", 500)
    assert again["replayed"] is True
    assert {k: again[k] for k in ("operation_id", "cursor", "amount", "status")} == {k: first[k] for k in ("operation_id", "cursor", "amount", "status")}
    assert p.snapshot(R)["cursor"] == 1


def test_the_same_reference_with_a_different_amount_is_refused_and_changes_nothing():
    p, _ = make()
    p.charge(W, "idem-1", 500)
    with pytest.raises(ProviderError) as e:
        p.charge(W, "idem-1", 501)
    assert e.value.code == "idempotency_mismatch"
    assert [x["amount"] for x in p.snapshot(R)["entries"]] == [500]


@pytest.mark.parametrize("cred", [None, "", "wrong", R, W + "x"])
def test_charge_requires_the_write_credential(cred):
    p, _ = make()
    with pytest.raises(Unauthorized):
        p.charge(cred, "idem-1", 5)
    assert p.snapshot(R)["cursor"] == 0


@pytest.mark.parametrize("cred", [None, "", "wrong", W])
def test_snapshot_requires_the_read_only_credential_and_the_write_credential_does_not_work(cred):
    p, _ = make()
    with pytest.raises(Unauthorized):
        p.snapshot(cred)


@pytest.mark.parametrize("cred", [None, "wrong", R])
def test_lookup_requires_the_write_credential(cred):
    p, _ = make()
    p.charge(W, "idem-1", 5)
    with pytest.raises(Unauthorized):
        p.lookup(cred, "idem-1")


def test_lookup_by_reference():
    p, _ = make()
    r = p.charge(W, "idem-1", 5)
    assert p.lookup(W, "idem-1")["operation_id"] == r["operation_id"]
    assert p.lookup(W, "nope") is None


@pytest.mark.parametrize("amount", [0, -1, 1.5, True, None, "5", 2**63])
def test_invalid_amounts_are_refused(amount):
    p, _ = make()
    with pytest.raises(ProviderError) as e:
        p.charge(W, "idem-1", amount)
    assert e.value.code == "invalid"
    assert p.snapshot(R)["cursor"] == 0


@pytest.mark.parametrize("ref", [None, "", 5, "x" * 201, "has space", "new\nline"])
def test_invalid_references_are_refused(ref):
    p, _ = make()
    with pytest.raises(ProviderError):
        p.charge(W, ref, 5)


def test_snapshot_is_signed_by_the_statement_key_complete_and_verifies():
    p, key = make()
    p.charge(W, "idem-1", 5)
    p.charge(W, "idem-2", 6)
    s = p.snapshot(R)
    assert verify_snapshot(s, key.public_bytes()) == []
    assert (s["cursor"], s["complete_through_cursor"], s["created_time"], s["provider_id"]) == (2, 2, 5000, "mock-provider")
    assert [e["idempotency_ref"] for e in s["entries"]] == ["idem-1", "idem-2"]
    assert verify_snapshot(s, SigningKey.generate().public_bytes()) != []                # not signed by anyone else


def test_an_empty_ledger_snapshot_is_valid_and_complete():
    p, key = make()
    s = p.snapshot(R)
    assert verify_snapshot(s, key.public_bytes()) == [] and s["cursor"] == 0 and s["entries"] == []


def test_ledger_survives_restart_and_uniqueness_persists(tmp_path):
    p, key = make(tmp_path)
    first = p.charge(W, "idem-1", 5)
    p.close()
    p2 = MockProvider(str(tmp_path / "provider.sqlite"), key, write_credential=W, read_credential=R, clock=lambda: 6000)
    assert p2.charge(W, "idem-1", 5)["operation_id"] == first["operation_id"]
    assert p2.snapshot(R)["cursor"] == 1


def test_credentials_are_never_written_to_the_database(tmp_path):
    p, _ = make(tmp_path)
    p.charge(W, "idem-1", 5)
    p.close()
    raw = b"".join(f.read_bytes() for f in tmp_path.glob("provider.sqlite*"))
    assert W.encode() not in raw and R.encode() not in raw


def test_the_two_credentials_must_differ_and_be_long_enough():
    key = SigningKey.generate()
    with pytest.raises(ValueError):
        MockProvider(":memory:", key, write_credential=W, read_credential=W)
    with pytest.raises(ValueError):
        MockProvider(":memory:", key, write_credential="short", read_credential=R)
    with pytest.raises(ValueError):
        MockProvider(":memory:", key, write_credential=W, read_credential="short")


def test_concurrent_charges_with_one_reference_make_exactly_one_entry():
    p, _ = make()
    out = []

    def go():
        out.append(p.charge(W, "idem-race", 9))
    ts = [threading.Thread(target=go) for _ in range(20)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert p.snapshot(R)["cursor"] == 1
    assert len({r["operation_id"] for r in out}) == 1 and sum(1 for r in out if not r["replayed"]) == 1


def test_crash_before_commit_leaves_no_entry_and_crash_after_commit_leaves_one_that_a_retry_returns():
    p, _ = make()

    def boom(name):
        if name == "before_commit":
            raise RuntimeError("crash")
    p._failpoint = boom
    with pytest.raises(RuntimeError):
        p.charge(W, "idem-1", 5)
    assert p.snapshot(R)["cursor"] == 0                                         # rolled back: nothing half-written

    def boom2(name):
        if name == "after_commit":
            raise RuntimeError("crash")
    p._failpoint = boom2
    with pytest.raises(RuntimeError):
        p.charge(W, "idem-1", 5)
    p._failpoint = lambda name: None
    assert p.snapshot(R)["cursor"] == 1
    retry = p.charge(W, "idem-1", 5)
    assert retry["replayed"] is True and p.snapshot(R)["cursor"] == 1
