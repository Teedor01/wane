"""Atomic append with witness-before-effect (architecture 5.3) and signer recovery (6.4). W-3, W-10."""
import pytest

from helpers import sample_body
from witness_helpers import KIND_OF_CHAIN, make_chain, make_env
from wane.witness.writer import ChainWriter, ForkSuspected, WriterBlocked
from wane.kernel.records import GENESIS
from wane.witness.client import LocalWitnessClient, WitnessUnavailable


class Flaky:
    """Wraps a client: can lose the acknowledgement AFTER the witness committed, or fail before submitting."""
    def __init__(self, inner):
        self.inner, self.mode, self.calls = inner, None, 0
    def submit(self, record, submitter):
        self.calls += 1
        if self.mode == "down":
            raise WitnessUnavailable("witness down")
        ack = self.inner.submit(record, submitter)
        if self.mode == "lose_ack":
            raise WitnessUnavailable("ack lost in transit")
        return ack
    def __getattr__(self, name):
        return getattr(self.inner, name)


def writer(env, tmp_path, chain="transitions", name="w.sqlite"):
    role = {"transitions": "signer", "adapter": "adapter", "observations": "observer"}[chain]
    return ChainWriter(str(tmp_path / name), chain, env.keys[role], env.trust.resolve_key)


def body(chain, i):
    b = dict(sample_body(KIND_OF_CHAIN[chain]))
    for f in ("capability_id", "action_id", "request_nonce", "idempotency_ref"):
        if f in b:
            b[f] = "%s-%d" % (f, i)
    return b


def test_append_witnessed_persists_submits_and_returns_ack(tmp_path):
    env = make_env(tmp_path)
    w, c = writer(env, tmp_path), LocalWitnessClient(env.store)
    rec, ack = w.append_witnessed("register", body("transitions", 1), 1001, c, "signer")
    assert rec["seq"] == 1 and rec["prev_hash"] == GENESIS and ack["record_hash"] == rec["record_hash"]
    assert w.state(1) == "witnessed" and env.store.head("transitions")[0] == 1


def test_record_is_persisted_pending_before_the_witness_is_contacted(tmp_path):
    env = make_env(tmp_path)
    w, c = writer(env, tmp_path), Flaky(LocalWitnessClient(env.store))
    c.mode = "down"
    with pytest.raises(WitnessUnavailable):
        w.append_witnessed("register", body("transitions", 1), 1001, c, "signer")
    assert w.state(1) == "pending" and env.store.head("transitions")[0] == 0     # exact record exists locally, nothing witnessed


def test_no_new_record_while_one_is_pending(tmp_path):
    env = make_env(tmp_path)
    w, c = writer(env, tmp_path), Flaky(LocalWitnessClient(env.store))
    c.mode = "down"
    with pytest.raises(WitnessUnavailable):
        w.append_witnessed("register", body("transitions", 1), 1001, c, "signer")
    c.mode = None
    with pytest.raises(WriterBlocked):
        w.append_witnessed("register", body("transitions", 2), 1002, c, "signer")   # must resolve the pending record first
    w.submit_pending(c, "signer")
    assert w.state(1) == "witnessed"
    w.append_witnessed("register", body("transitions", 2), 1002, c, "signer")


def test_lost_ack_then_identical_resubmission_returns_original_ack_and_no_second_record(tmp_path):
    env = make_env(tmp_path)
    w, c = writer(env, tmp_path), Flaky(LocalWitnessClient(env.store))
    c.mode = "lose_ack"
    with pytest.raises(WitnessUnavailable):
        w.append_witnessed("register", body("transitions", 1), 1001, c, "signer")
    committed = env.store.get_item("transitions", 1)                              # the witness did commit
    assert committed is not None and w.state(1) == "pending"
    c.mode = None
    env.clock[0] += 777
    acks = w.submit_pending(c, "signer")
    assert acks == [committed["ack"]] and w.state(1) == "witnessed"
    assert env.store.head("transitions")[0] == 1                                  # still exactly one record


def test_effect_gate_requires_a_validated_ack(tmp_path):
    env = make_env(tmp_path)
    w = writer(env, tmp_path)

    class Liar(LocalWitnessClient):
        def submit(self, record, submitter):
            ack = env.store.submit(record, submitter).ack
            return dict(ack, record_hash="1" * 64)                                # ack for some other record
    with pytest.raises(WitnessUnavailable):
        w.append_witnessed("register", body("transitions", 1), 1001, Liar(env.store), "signer")
    assert w.state(1) == "pending"                                                # never marked witnessed on a bad ack


def test_recovery_equal(tmp_path):
    env = make_env(tmp_path)
    w, c = writer(env, tmp_path), LocalWitnessClient(env.store)
    for i in (1, 2, 3):
        w.append_witnessed("register", body("transitions", i), 1000 + i, c, "signer")
    assert w.recover(c, "signer") == "equal" and w.head()[0] == 3


def test_recovery_local_behind_fetches_and_verifies_from_witness(tmp_path):
    env = make_env(tmp_path)
    w, c = writer(env, tmp_path), LocalWitnessClient(env.store)
    for i in (1, 2, 3, 4):
        w.append_witnessed("register", body("transitions", i), 1000 + i, c, "signer")
    w.rollback_local_to(2)                                                        # simulate an old database backup
    with pytest.raises(WriterBlocked):
        w.append_witnessed("register", body("transitions", 99), 2000, c, "signer")   # never signs while behind
    assert w.recover(c, "signer") == "caught_up"
    assert w.head() == (4, env.store.head("transitions")[1])
    w.append_witnessed("register", body("transitions", 5), 1005, c, "signer")
    assert env.store.head("transitions")[0] == 5


def test_recovery_local_ahead_resubmits_exact_suffix_in_order(tmp_path):
    env = make_env(tmp_path)
    w, c = writer(env, tmp_path), Flaky(LocalWitnessClient(env.store))
    w.append_witnessed("register", body("transitions", 1), 1001, c, "signer")
    c.mode = "down"
    for i in (2,):
        with pytest.raises(WitnessUnavailable):
            w.append_witnessed("register", body("transitions", i), 1000 + i, c, "signer")
    pending_exact = w.pending_records()
    c.mode = None
    assert w.recover(c, "signer") == "resubmitted"
    assert [env.store.get_item("transitions", r["seq"])["record"] for r in pending_exact] == pending_exact
    assert w.state(2) == "witnessed"


def test_recovery_conflicting_state_halts_with_fork_suspected(tmp_path):
    env = make_env(tmp_path)
    c = LocalWitnessClient(env.store)
    w1 = writer(env, tmp_path, name="a.sqlite")
    w1.append_witnessed("register", body("transitions", 1), 1001, c, "signer")
    w2 = writer(env, tmp_path, name="b.sqlite")                                   # a second, divergent copy of the same signer
    w2.append_local_unwitnessed("register", dict(body("transitions", 1), capability_id="DIFFERENT"), 1001)
    with pytest.raises(ForkSuspected):
        w2.recover(c, "signer")
    assert w2.halted() == "FORK_SUSPECTED"
    with pytest.raises(WriterBlocked):
        w2.append_witnessed("register", body("transitions", 2), 1002, c, "signer")
    w2_reopened = writer(env, tmp_path, name="b.sqlite")
    assert w2_reopened.halted() == "FORK_SUSPECTED"                               # the halt survives a restart
    assert env.store.head("transitions")[0] == 1


def test_conflict_during_submit_halts_the_writer(tmp_path):
    env = make_env(tmp_path)
    c = Flaky(LocalWitnessClient(env.store))
    w = writer(env, tmp_path)
    c.mode = "down"
    with pytest.raises(WitnessUnavailable):                                       # record 1 exists locally, pending
        w.append_witnessed("register", body("transitions", 1), 1001, c, "signer")
    env.store.submit(make_chain(env, "transitions", 1, tag="OTHER")[0], "second-instance")   # another instance got a different record 1 in
    c.mode = None
    with pytest.raises(ForkSuspected):
        w.submit_pending(c, "signer")
    assert w.halted() == "FORK_SUSPECTED"
    assert env.store.head("transitions")[0] == 1 and env.store.stats()["transitions"]["conflicts_total"] == 1
