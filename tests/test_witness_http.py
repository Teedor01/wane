"""The witness as a service, and the client's fail-closed availability behavior (architecture 6.3, W-7 client side)."""
import http.server
import json
import threading
import time

import pytest

from witness_helpers import make_chain, make_env
from wane.witness.client import HttpWitnessClient, WitnessConflict, WitnessRefused, WitnessUnavailable
from wane.witness.service import make_server


@pytest.fixture
def served(tmp_path):
    env = make_env(tmp_path)
    srv = make_server(env.store, "127.0.0.1", 0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    url = "http://127.0.0.1:%d" % srv.server_address[1]
    yield env, srv, url
    srv.shutdown(); srv.server_close()


def client(env, url, timeout=2.0):
    return HttpWitnessClient(url, env.witness_key.public_bytes(), timeout=timeout)


def test_submit_head_items_over_http(served):
    env, srv, url = served
    c = client(env, url)
    recs = make_chain(env, "adapter", 3)
    acks = [c.submit(r, "ep") for r in recs]
    assert [a["seq"] for a in acks] == [1, 2, 3]
    h = c.head("adapter")
    assert h["seq"] == 3 and h["record_hash"] == recs[2]["record_hash"] and h["ack"] == acks[2]
    assert c.head("transitions")["seq"] == 0
    got = c.items("adapter", 2, 10)
    assert [g["record"] for g in got] == recs[1:] and got[0]["ack"] == acks[1]
    assert c.item("adapter", 99) is None


def test_duplicate_returns_original_ack_over_http(served):
    env, srv, url = served
    c = client(env, url)
    r = make_chain(env, "transitions", 1)[0]
    a1 = c.submit(r, "signer")
    env.clock[0] += 500
    assert c.submit(r, "signer") == a1


def test_conflict_and_refusals_map_to_typed_errors(served):
    env, srv, url = served
    c = client(env, url)
    c.submit(make_chain(env, "transitions", 1)[0], "signer")
    with pytest.raises(WitnessConflict):
        c.submit(make_chain(env, "transitions", 1, tag="B")[0], "attacker")
    bad = make_chain(env, "transitions", 1, role_key=env.keys["observer"])[0]
    with pytest.raises(WitnessRefused) as e:
        c.submit(bad, "x")
    assert e.value.code == "invalid"


def test_oversize_body_is_rejected_and_counted(served):
    env, srv, url = served
    c = client(env, url)
    r = make_chain(env, "transitions", 1)[0]
    r["body"]["run_id"] = "x" * 80000
    with pytest.raises(WitnessRefused) as e:
        c.submit(r, "x")
    assert e.value.code == "oversize"


def test_disk_floor_returns_unavailable(served):
    env, srv, url = served
    env.store._cfg = env.store._cfg.__class__(min_free_bytes=10**15)
    env.store._free_bytes = lambda: 5
    with pytest.raises(WitnessUnavailable):
        client(env, url).submit(make_chain(env, "transitions", 1)[0], "x")


def test_connection_refused_is_unavailable(tmp_path):
    env = make_env(tmp_path)
    with pytest.raises(WitnessUnavailable):
        HttpWitnessClient("http://127.0.0.1:1", env.witness_key.public_bytes(), timeout=0.5).submit(make_chain(env, "transitions", 1)[0], "x")


def test_timeout_is_unavailable_not_a_hang(tmp_path):
    env = make_env(tmp_path)

    class Slow(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            time.sleep(1.5); self.send_response(200); self.end_headers()
        def log_message(self, *a): pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    t0 = time.time()
    with pytest.raises(WitnessUnavailable):
        HttpWitnessClient("http://127.0.0.1:%d" % srv.server_address[1], env.witness_key.public_bytes(), timeout=0.3).submit(
            make_chain(env, "transitions", 1)[0], "x")
    assert time.time() - t0 < 1.2
    srv.shutdown(); srv.server_close()


@pytest.mark.parametrize("corrupt", ["bad_cosignature", "wrong_hash", "wrong_seq", "no_ack", "garbage"])
def test_invalid_acknowledgement_is_unavailable_never_success(tmp_path, corrupt):
    """A witness (or an attacker in the path) returning a bad ack must not let an action proceed."""
    env = make_env(tmp_path)
    rec = make_chain(env, "transitions", 1)[0]
    good = env.store.submit(rec, "x").ack
    if corrupt == "bad_cosignature":
        body = {"code": "ok", "ack": dict(good, cosignature="0" * 128)}
    elif corrupt == "wrong_hash":
        body = {"code": "ok", "ack": dict(good, record_hash="1" * 64)}
    elif corrupt == "wrong_seq":
        body = {"code": "ok", "ack": dict(good, seq=9)}
    elif corrupt == "no_ack":
        body = {"code": "ok"}
    else:
        body = "not json at all"

    class Bad(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            payload = body if isinstance(body, str) else json.dumps(body)
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(payload.encode())
        def log_message(self, *a): pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Bad)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with pytest.raises(WitnessUnavailable):
        HttpWitnessClient("http://127.0.0.1:%d" % srv.server_address[1], env.witness_key.public_bytes(), timeout=1).submit(rec, "x")
    srv.shutdown(); srv.server_close()


def test_server_survives_garbage_requests(served):
    env, srv, url = served
    import urllib.request
    for data in (b"", b"{", b"[]", b'{"record": 5}', b'{"record": {}, "submitter": 1}'):
        req = urllib.request.Request(url + "/v1/submit", data=data, method="POST", headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=2)
        except Exception as e:
            assert getattr(e, "code", 400) in (400, 413)
    assert client(env, url).head("transitions")["seq"] == 0
