"""The EP over HTTP: what the agent can actually reach. Status codes are explicit; the agent-visible surface is one POST."""
import json
import threading
import urllib.error
import urllib.request

import jwt
import pytest

from ep_helpers import AUD, World
from wane.tether.ep_service import EPClient, make_ep_server
from wane.tether.proof import make_proof


@pytest.fixture
def served(tmp_path):
    w = World(tmp_path)
    ep = w.make_ep()
    srv = make_ep_server(ep)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield w, ep, "http://127.0.0.1:%d" % srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def signed(w, token, **kw):
    claims = jwt.decode(token, options={"verify_signature": False})
    f = dict(method="POST", path="/v1/request", action_class="charge", amount=500, nonce="n-1", issued_at=w.t[0], request_id="req-1")
    f.update(kw)
    return make_proof(w.agent, token, claims, AUD, **f)


def post(url, token, body, path="/v1/request"):
    req = urllib.request.Request(url + path, method="POST", data=json.dumps(body).encode(), headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def test_accept_refuse_reject_and_retry_have_distinct_status_codes(served):
    w, ep, url = served
    w.t[0] = 1010
    token = w.grant()
    st, body = post(url, token, {"proof": signed(w, token)})
    assert st == 200 and body["status"] == "accepted"
    st, again = post(url, token, {"proof": signed(w, token)})
    assert st == 200 and again["retry"] is True and again["operation_id"] == body["operation_id"]
    st, ref = post(url, token, {"proof": signed(w, token, amount=60000, nonce="n-2", request_id="req-2")})
    assert st == 403 and ref["status"] == "refused"
    st, rep = post(url, token, {"proof": signed(w, token, nonce="n-1", request_id="req-3")})
    assert st == 409 and rep["code"] == "replay"
    st, bad = post(url, "not-a-grant", {"proof": signed(w, token)})
    assert st == 401 and bad["status"] == "rejected"
    assert len(w.ledger()) == 1


def test_the_signed_path_must_be_the_path_actually_called(served):
    w, _, url = served
    token = w.grant()
    st, body = post(url, token, {"proof": signed(w, token, path="/v1/other")})
    assert st == 401 and body["code"] == "proof_invalid"


def test_malformed_and_oversize_bodies_are_refused_without_effect(served):
    w, _, url = served
    token = w.grant()
    assert post(url, token, {"nope": 1})[0] == 400
    assert post(url, token, {"proof": signed(w, token), "pad": "x" * 100000})[0] == 413
    assert post(url, token, {"proof": signed(w, token)}, path="/v1/elsewhere")[0] == 404
    assert w.ledger() == []


def test_a_witness_outage_is_503_and_nothing_is_charged(served):
    w, _, url = served
    w.witness.down = True
    token = w.grant()
    st, body = post(url, token, {"proof": signed(w, token)})
    assert st == 503 and body["code"] == "witness_unavailable" and w.ledger() == []


def test_the_client_helper_round_trips_and_health_needs_no_credential(served):
    w, _, url = served
    token = w.grant()
    c = EPClient(url)
    assert c.health() == {"code": "ok"}
    st, body = c.request(token, signed(w, token))
    assert st == 200 and body["status"] == "accepted"
