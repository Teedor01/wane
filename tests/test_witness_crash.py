"""W-8: kill -9 at write/commit boundaries yields a valid committed record or no acknowledgement, and a recoverable retry."""
import json
import os
import random
import signal
import sqlite3
import subprocess
import sys
import textwrap
import time

import pytest

from witness_helpers import make_chain, make_env
from wane.kernel.records import verify_chain

pytestmark = pytest.mark.slow

CHILD = textwrap.dedent("""
    import json, os, signal, sys
    sys.path.insert(0, 'src'); sys.path.insert(0, 'tests')
    from wane.kernel.trustroot import TrustRoot
    from wane.kernel.crypto import SigningKey
    from wane.witness.store import WitnessConfig, WitnessStore
    a = json.loads(sys.argv[1])
    trust = TrustRoot.from_json(open(a['trust']).read())
    wk = SigningKey.load(a['wkey'])
    s = WitnessStore(a['db'], trust, wk, WitnessConfig(min_free_bytes=0), clock=lambda: 1000, free_bytes=lambda: 10**12)
    target = a.get('failpoint'); n = a.get('crash_after', 0); seen = {'n': 0}
    def fp(name):
        if name == target:
            seen['n'] += 1
            if seen['n'] > n:
                os.kill(os.getpid(), signal.SIGKILL)
    s._failpoint = fp
    recs = [json.loads(l) for l in open(a['records'])]
    with open(a['acks'], 'a') as out:
        for r in recs:
            res = s.submit(r, 'child')
            if res.ok:
                out.write(json.dumps(res.ack) + '\\n'); out.flush(); os.fsync(out.fileno())
""")


def _setup(tmp_path, n=40):
    env = make_env(tmp_path)
    (tmp_path / "trust.json").write_text(env.trust.to_json())
    env.witness_key.save(tmp_path / "w.key")
    recs = make_chain(env, "transitions", n)
    (tmp_path / "records.jsonl").write_text("\n".join(json.dumps(r) for r in recs))
    env.store.close()
    return env, recs


def _run_child(tmp_path, **extra):
    args = {"trust": str(tmp_path / "trust.json"), "wkey": str(tmp_path / "w.key"), "db": str(tmp_path / "witness.sqlite"),
            "records": str(tmp_path / "records.jsonl"), "acks": str(tmp_path / "acks.jsonl"), **extra}
    return subprocess.run([sys.executable, "-c", CHILD, json.dumps(args)], cwd=os.getcwd(), capture_output=True)


def _check_after_crash(tmp_path, env, recs):
    from wane.witness.store import WitnessConfig, WitnessStore
    s = WitnessStore(str(tmp_path / "witness.sqlite"), env.trust, env.witness_key, WitnessConfig(min_free_bytes=0), clock=lambda: 2000,
                     free_bytes=lambda: 10**12)
    assert s._cx.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    head_seq, _ = s.head("transitions")
    stored = [i["record"] for i in s.items("transitions", 1, 1000)]
    assert verify_chain(stored, env.trust.resolve_key) == []
    acks_file = tmp_path / "acks.jsonl"
    acked = [json.loads(l) for l in acks_file.read_text().splitlines()] if acks_file.exists() else []
    for a in acked:                                              # every acknowledgement the client saw is durably stored
        assert s.get_item("transitions", a["seq"])["ack"] == a
    return s, head_seq, acked


@pytest.mark.parametrize("failpoint", ["pre_commit", "post_commit"])
def test_kill_at_commit_boundary(tmp_path, failpoint):
    env, recs = _setup(tmp_path)
    p = _run_child(tmp_path, failpoint=failpoint, crash_after=5)
    assert p.returncode == -signal.SIGKILL
    s, head, acked = _check_after_crash(tmp_path, env, recs)
    if failpoint == "pre_commit":
        assert head == 5 and len(acked) == 5                       # the in-flight record is absent and was never acknowledged
        assert s.submit(recs[5], "retry").code == "ok"             # recoverable retry
    else:
        assert head == 6 and len(acked) == 5                       # committed, but the ack was never delivered
        again = s.submit(recs[5], "retry")
        assert again.code == "duplicate"                           # exact resubmission returns the original ack
    for r in recs[head:]:                                          # the whole chain can then be completed
        assert s.submit(r, "retry").ok or s.submit(r, "retry").code == "duplicate"
    assert s.head("transitions")[0] == 40


@pytest.mark.parametrize("seed", range(8))
def test_random_sigkill_never_loses_an_acknowledged_record(tmp_path, seed):
    """Kill the submitting process at a random point MID-RUN (polling the ack file), then check the witness copy."""
    N = 400
    env, recs = _setup(tmp_path, N)
    acks_file = tmp_path / "acks.jsonl"
    acks_file.write_text("")
    target = random.Random(seed).randint(3, 250)
    p = subprocess.Popen([sys.executable, "-c", CHILD, json.dumps({
        "trust": str(tmp_path / "trust.json"), "wkey": str(tmp_path / "w.key"), "db": str(tmp_path / "witness.sqlite"),
        "records": str(tmp_path / "records.jsonl"), "acks": str(acks_file)})], cwd=os.getcwd(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 20
    while time.time() < deadline and len(acks_file.read_text().splitlines()) < target:
        time.sleep(0.0005)
    p.send_signal(signal.SIGKILL)
    assert p.wait() == -signal.SIGKILL, "the child finished before the kill, so this run tested nothing"
    s, head, acked = _check_after_crash(tmp_path, env, recs)
    assert 0 < len(acked) < N
    assert head - len(acked) in (0, 1)                             # nothing acknowledged is missing; at most one committed-but-unacked
    for r in recs[head:]:
        assert s.submit(r, "retry").ok
    assert s.head("transitions")[0] == N
