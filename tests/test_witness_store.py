import json
import sqlite3
import threading

import pytest

from witness_helpers import make_chain, make_env
from wane.kernel.crypto import SigningKey
from wane.kernel.records import build_record
from wane.witness.store import WitnessUnavailable, verify_ack


def sub(env, rec, who="test"):
    return env.store.submit(rec, who)


def test_acks_are_cosigned_and_bound_to_the_record(tmp_path):
    env = make_env(tmp_path)
    r = make_chain(env, "transitions", 1)[0]
    res = sub(env, r)
    assert res.ok and res.code == "ok"
    a = res.ack
    assert (a["chain_id"], a["seq"], a["record_hash"]) == ("transitions", 1, r["record_hash"])
    assert a["witness_receive_time"] == 1000 and a["witness_key_id"] == env.witness_key.key_id
    assert verify_ack(a, env.witness_key.public_bytes(), r)
    assert not verify_ack(dict(a, record_hash="1" * 64), env.witness_key.public_bytes(), r)
    assert not verify_ack(a, SigningKey.generate().public_bytes(), r)
    assert not verify_ack(dict(a, witness_receive_time=1), env.witness_key.public_bytes(), r)


def test_three_independent_chains(tmp_path):
    env = make_env(tmp_path)
    for chain in ("transitions", "adapter", "observations"):
        for r in make_chain(env, chain, 3):
            assert sub(env, r).ok
        assert env.store.head(chain)[0] == 3


@pytest.mark.parametrize("why", ["role", "unknown_key", "tamper", "chain_kind"])
def test_invalid_records_are_refused(tmp_path, why):
    env = make_env(tmp_path)
    if why == "role":            # observer key signing a transitions record: wrong authorized role for that chain
        r = make_chain(env, "transitions", 1, role_key=env.keys["observer"])[0]
    elif why == "unknown_key":
        r = make_chain(env, "transitions", 1, role_key=SigningKey.generate())[0]
    elif why == "tamper":
        r = make_chain(env, "transitions", 1)[0]; r["body"]["capability_id"] = "evil"
    else:
        r = make_chain(env, "transitions", 1)[0]; r["chain_id"] = "no-such-chain"
    res = sub(env, r)
    assert not res.ok and res.code == "invalid"
    assert env.store.head("transitions")[0] == 0


def test_gap_and_predecessor_mismatch(tmp_path):
    env = make_env(tmp_path)
    recs = make_chain(env, "transitions", 4)
    assert sub(env, recs[0]).ok
    g = sub(env, recs[2])                                  # seq 3 while head is 1
    assert not g.ok and g.code == "gap"
    other = make_chain(env, "transitions", 2, tag="other")
    assert sub(env, other[1]).code in ("predecessor_mismatch", "conflict")   # seq 2 with a different predecessor
    assert env.store.head("transitions")[0] == 1


def test_exact_duplicate_returns_original_ack_and_creates_no_second_row(tmp_path):
    env = make_env(tmp_path)
    r = make_chain(env, "transitions", 1)[0]
    first = sub(env, r)
    env.clock[0] = 5000
    again = sub(env, r)
    assert again.ok and again.code == "duplicate" and again.ack == first.ack      # original receive time, not 5000
    n = sqlite3.connect(env.path).execute("SELECT COUNT(*) FROM records").fetchone()[0]
    assert n == 1


def test_conflict_is_refused_and_recorded_without_the_body(tmp_path):
    env = make_env(tmp_path)
    a = make_chain(env, "transitions", 1)[0]
    b = make_chain(env, "transitions", 1, tag="B")[0]                              # same seq, different content
    assert sub(env, a).ok
    res = sub(env, b, who="attacker")
    assert not res.ok and res.code == "conflict"
    cx = sqlite3.connect(env.path)
    cols = [c[1] for c in cx.execute("PRAGMA table_info(conflicts)")]
    assert set(cols) >= {"chain_id", "seq", "claimed_hash", "claimed_prev", "signature", "submitter", "receive_time", "reason"}
    assert not any("body" in c or "record_json" in c for c in cols)
    row = cx.execute("SELECT chain_id, seq, claimed_hash, submitter FROM conflicts").fetchone()
    assert row == ("transitions", 1, b["record_hash"], "attacker")
    assert env.store.head("transitions") == (1, a["record_hash"])                  # history unchanged


def test_conflict_storage_is_bounded_with_counters(tmp_path):
    env = make_env(tmp_path, max_conflicts_per_chain=3)
    assert sub(env, make_chain(env, "transitions", 1)[0]).ok
    for i in range(10):
        assert sub(env, make_chain(env, "transitions", 1, tag="X%d" % i)[0]).code == "conflict"
    st = env.store.stats()["transitions"]
    assert st["conflicts_total"] == 10 and st["conflicts_dropped"] == 7 and st["conflicts_retained"] == 3


def test_oversize_requests_are_rejected_and_counted(tmp_path):
    env = make_env(tmp_path)
    r = make_chain(env, "transitions", 1)[0]
    r["body"]["run_id"] = "x" * 70000                                              # beyond 64 KiB; fabricated after signing
    res = sub(env, r)
    assert not res.ok and res.code == "oversize"
    assert env.store.stats()["transitions"]["oversize_rejected"] == 1


def test_rate_limit_per_chain_with_injected_clock(tmp_path):
    env = make_env(tmp_path, rate_limit_per_window=3, rate_window_seconds=10)
    recs = make_chain(env, "transitions", 6)
    codes = [sub(env, r).code for r in recs[:5]]
    assert codes == ["ok", "ok", "ok", "rate_limited", "rate_limited"]
    assert make_chain(env, "adapter", 1)[0] and sub(env, make_chain(env, "adapter", 1)[0]).ok     # other chains unaffected
    env.clock[0] += 11
    assert sub(env, recs[3]).ok                                                    # new window


def test_disk_floor_makes_the_witness_unavailable_before_exhaustion(tmp_path):
    env = make_env(tmp_path, min_free_bytes=1000)
    env.store._free_bytes = lambda: 10
    with pytest.raises(WitnessUnavailable):
        sub(env, make_chain(env, "transitions", 1)[0])
    env.store._free_bytes = lambda: 10**9
    assert sub(env, make_chain(env, "transitions", 1)[0]).ok


def test_durable_across_reopen_and_uses_full_sync(tmp_path):
    env = make_env(tmp_path)
    recs = make_chain(env, "transitions", 3)
    acks = [sub(env, r).ack for r in recs]
    assert env.store._cx.execute("PRAGMA synchronous").fetchone()[0] == 2         # FULL
    env.store.close()
    from wane.witness.store import WitnessConfig, WitnessStore
    s2 = WitnessStore(env.path, env.trust, env.witness_key, WitnessConfig(min_free_bytes=0), clock=lambda: 9999, free_bytes=lambda: 10**12)
    assert s2.head("transitions") == (3, recs[2]["record_hash"])
    assert [s2.get_item("transitions", i)["ack"] for i in (1, 2, 3)] == acks
    assert s2.submit(recs[1], "again").code == "duplicate"


def test_concurrent_conflicting_writers_yield_exactly_one_winner(tmp_path):
    env = make_env(tmp_path)
    cands = [make_chain(env, "transitions", 1, tag="T%d" % i)[0] for i in range(12)]
    results = []
    def go(r): results.append(env.store.submit(r, "t"))
    ts = [threading.Thread(target=go, args=(r,)) for r in cands]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert sum(1 for r in results if r.ok) == 1 and sum(1 for r in results if r.code == "conflict") == 11
    assert sqlite3.connect(env.path).execute("SELECT COUNT(*) FROM records").fetchone()[0] == 1


def test_get_item_and_records_range(tmp_path):
    env = make_env(tmp_path)
    recs = make_chain(env, "transitions", 5)
    for r in recs:
        sub(env, r)
    got = env.store.items("transitions", from_seq=3, limit=10)
    assert [i["record"]["seq"] for i in got] == [3, 4, 5] and got[0]["record"] == recs[2]
    assert env.store.get_item("transitions", 9) is None
    assert env.store.head("adapter") == (0, "0" * 64)
