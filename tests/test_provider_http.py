"""Provider over HTTP: the credentials are enforced at the network edge, not only in the library."""
import json
import threading
import urllib.error
import urllib.request

import pytest

from wane.kernel.crypto import SigningKey
from wane.kernel.snapshot import verify_snapshot
from wane.tether.provider import MockProvider, ProviderError, Unauthorized
from wane.tether.provider_service import ProviderClient, ProviderUnavailable, make_provider_server

W, R = "write-credential-0123456789", "read-credential-0123456789a"


@pytest.fixture
def served():
    key = SigningKey.generate()
    p = MockProvider(":memory:", key, write_credential=W, read_credential=R, clock=lambda: 5000)
    srv = make_provider_server(p)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d" % srv.server_address[1]
    yield url, p, key
    srv.shutdown()
    srv.server_close()


def raw(url, path, method="GET", cred=None, body=None):
    req = urllib.request.Request(url + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers=({"Authorization": "Bearer " + cred} if cred else {}) | {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def test_charge_replay_and_lookup_over_http(served):
    url, _, _ = served
    c = ProviderClient(url, W)
    a = c.charge("idem-1", 500)
    b = c.charge("idem-1", 500)
    assert a["operation_id"] == b["operation_id"] and b["replayed"] and not a["replayed"]
    assert c.lookup("idem-1")["amount"] == 500 and c.lookup("absent") is None


def test_no_credential_is_401_wrong_credential_is_403_and_nothing_is_charged(served):
    url, p, _ = served
    assert raw(url, "/v1/charge", "POST", None, {"idempotency_ref": "i", "amount": 5})[0] == 401
    assert raw(url, "/v1/charge", "POST", "wrong-wrong-wrong-wrong", {"idempotency_ref": "i", "amount": 5})[0] == 403
    assert raw(url, "/v1/charge", "POST", R, {"idempotency_ref": "i", "amount": 5})[0] == 403      # the read credential cannot write
    assert p.snapshot(R)["cursor"] == 0


def test_snapshot_needs_the_read_credential_and_verifies(served):
    url, _, key = served
    ProviderClient(url, W).charge("idem-1", 5)
    assert raw(url, "/v1/snapshot", "GET", W)[0] == 403
    st, snap = raw(url, "/v1/snapshot", "GET", R)
    assert st == 200 and verify_snapshot(snap, key.public_bytes()) == []
    assert ProviderClient(url, R).snapshot()["cursor"] == 1


def test_mismatch_is_409_and_invalid_is_400(served):
    url, _, _ = served
    c = ProviderClient(url, W)
    c.charge("idem-1", 5)
    with pytest.raises(ProviderError) as e:
        c.charge("idem-1", 6)
    assert e.value.code == "idempotency_mismatch"
    assert raw(url, "/v1/charge", "POST", W, {"idempotency_ref": "i", "amount": -1})[0] == 400
    assert raw(url, "/v1/charge", "POST", W, {"nope": 1})[0] == 400


def test_client_maps_auth_failures_and_unreachable_provider(served):
    url, _, _ = served
    with pytest.raises(Unauthorized):
        ProviderClient(url, "wrong-wrong-wrong-wrong").charge("idem-1", 5)
    with pytest.raises(ProviderUnavailable):
        ProviderClient("http://127.0.0.1:1", W, timeout=0.5).charge("idem-1", 5)


def test_health_needs_no_credential_and_reveals_nothing(served):
    url, _, _ = served
    st, body = raw(url, "/v1/health")
    assert st == 200 and body == {"code": "ok"}


def test_unknown_paths_and_oversize_bodies_are_refused(served):
    url, _, _ = served
    assert raw(url, "/v1/nope", "GET", W)[0] == 404
    assert raw(url, "/v1/charge", "POST", W, {"idempotency_ref": "x", "amount": 1, "pad": "y" * 100000})[0] == 413
