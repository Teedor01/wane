"""W-9: trusted checkpoint (architecture 6.5), including the limits that must be shown as undetected."""
import shutil

import pytest

from witness_helpers import make_chain, make_env
from wane.witness.checkpoint import check_checkpoint, load_checkpoint, make_checkpoint, save_checkpoint
from wane.witness.client import LocalWitnessClient
from wane.witness.store import WitnessConfig, WitnessStore


def fill(env, n, chain="transitions", tag=""):
    recs = make_chain(env, chain, n, tag=tag)
    for r in recs:
        assert env.store.submit(r, "t").ok
    return recs


def codes(findings):
    return sorted({f["code"] for f in findings})


def reopen(env, path):
    return WitnessStore(path, env.trust, env.witness_key, WitnessConfig(min_free_bytes=0), clock=lambda: 3000, free_bytes=lambda: 10**12)


def test_advance_passes(tmp_path):
    env = make_env(tmp_path)
    fill(env, 3)
    cp = make_checkpoint(LocalWitnessClient(env.store), "transitions", saved_time=1100)
    assert check_checkpoint(cp, LocalWitnessClient(env.store), env.witness_key.public_bytes()) == []
    fill_more = make_chain(env, "transitions", 6)[3:]
    for r in fill_more:
        env.store.submit(r, "t")
    assert check_checkpoint(cp, LocalWitnessClient(env.store), env.witness_key.public_bytes()) == []     # witness moved on: fine


def test_rollback_before_the_checkpoint_is_detected(tmp_path):
    env = make_env(tmp_path)
    fill(env, 2)
    env.store.close()
    shutil.copy(env.path, str(tmp_path / "backup.sqlite"))                        # backup taken at seq 2
    env.store = reopen(env, env.path)
    recs = make_chain(env, "transitions", 5)
    for r in recs[2:]:
        env.store.submit(r, "t")
    cp = make_checkpoint(LocalWitnessClient(env.store), "transitions", saved_time=1200)    # trusted checkpoint at seq 5
    env.store.close()
    rolled = reopen(env, str(tmp_path / "backup.sqlite"))                          # witness restored to the seq-2 backup
    f = check_checkpoint(cp, LocalWitnessClient(rolled), env.witness_key.public_bytes())
    assert codes(f) == ["WITNESS_ROLLBACK"]
    assert "holds 2 records but the checkpoint was taken at 5" in f[0]["detail"]      # the reason is reported precisely


def test_same_length_fork_at_checkpoint_sequence_is_detected(tmp_path):
    env = make_env(tmp_path)
    fill(env, 3)
    cp = make_checkpoint(LocalWitnessClient(env.store), "transitions", saved_time=1100)
    forked = WitnessStore(str(tmp_path / "forked.sqlite"), env.trust, env.witness_key, WitnessConfig(min_free_bytes=0),
                          clock=lambda: 1000, free_bytes=lambda: 10**12)
    for r in make_chain(env, "transitions", 3, tag="FORK"):
        assert forked.submit(r, "t").ok                                            # same length, different content
    assert codes(check_checkpoint(cp, LocalWitnessClient(forked), env.witness_key.public_bytes())) == ["WITNESS_ROLLBACK"]


@pytest.mark.parametrize("field,new", [("seq", 2), ("head_hash", "1" * 64), ("witness_receive_time", 5), ("chain_id", "adapter")])
def test_tampered_checkpoint_is_detected(tmp_path, field, new):
    env = make_env(tmp_path)
    fill(env, 3)
    cp = make_checkpoint(LocalWitnessClient(env.store), "transitions", saved_time=1100)
    f = check_checkpoint(dict(cp, **{field: new}), LocalWitnessClient(env.store), env.witness_key.public_bytes())
    assert "CHECKPOINT_TAMPERED" in codes(f)


def test_checkpoint_from_the_wrong_witness_key_is_tampered(tmp_path):
    env = make_env(tmp_path)
    fill(env, 2)
    cp = make_checkpoint(LocalWitnessClient(env.store), "transitions", saved_time=1100)
    from wane.kernel.crypto import SigningKey
    assert "CHECKPOINT_TAMPERED" in codes(check_checkpoint(cp, LocalWitnessClient(env.store), SigningKey.generate().public_bytes()))


def test_limit_rollback_to_a_state_after_the_checkpoint_is_NOT_detected(tmp_path):
    """Deliberate: the checkpoint only protects against rollback past itself (architecture 6.5)."""
    env = make_env(tmp_path)
    fill(env, 2)
    cp = make_checkpoint(LocalWitnessClient(env.store), "transitions", saved_time=1100)     # trusted checkpoint at seq 2
    recs = make_chain(env, "transitions", 6)
    for r in recs[2:]:
        env.store.submit(r, "t")
    env.store.close()
    # an attacker truncates the witness copy back to seq 4: after the checkpoint, so the check cannot see it
    import sqlite3
    cx = sqlite3.connect(env.path); cx.execute("DELETE FROM records WHERE chain_id='transitions' AND seq>4"); cx.commit(); cx.close()
    rolled = reopen(env, env.path)
    assert rolled.head("transitions")[0] == 4
    assert check_checkpoint(cp, LocalWitnessClient(rolled), env.witness_key.public_bytes()) == []


def test_limit_rollback_plus_replaced_checkpoint_is_NOT_detected(tmp_path):
    env = make_env(tmp_path)
    fill(env, 5)
    old_cp = make_checkpoint(LocalWitnessClient(env.store), "transitions", saved_time=1100)   # at seq 5
    env.store.close()
    import sqlite3
    cx = sqlite3.connect(env.path); cx.execute("DELETE FROM records WHERE chain_id='transitions' AND seq>2"); cx.commit(); cx.close()
    rolled = reopen(env, env.path)
    assert codes(check_checkpoint(old_cp, LocalWitnessClient(rolled), env.witness_key.public_bytes())) == ["WITNESS_ROLLBACK"]   # detected...
    replaced = make_checkpoint(LocalWitnessClient(rolled), "transitions", saved_time=1300)    # ...unless the attacker replaces the file
    assert check_checkpoint(replaced, LocalWitnessClient(rolled), env.witness_key.public_bytes()) == []


def test_save_and_load_roundtrip(tmp_path):
    env = make_env(tmp_path)
    fill(env, 2)
    cp = make_checkpoint(LocalWitnessClient(env.store), "transitions", saved_time=1100)
    p = tmp_path / "cp.json"
    save_checkpoint(p, cp)
    assert load_checkpoint(p) == cp


def test_empty_chain_cannot_be_checkpointed(tmp_path):
    env = make_env(tmp_path)
    with pytest.raises(ValueError):
        make_checkpoint(LocalWitnessClient(env.store), "transitions", saved_time=1)
