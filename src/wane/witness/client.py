"""Witness clients. Every acknowledgement is validated (cosignature, chain, sequence, hash) before it is returned, and every
failure to obtain a validated acknowledgement is WitnessUnavailable. Nothing proceeds on an unvalidated acknowledgement."""
import json
import socket
import urllib.error
import urllib.request

from wane.witness.errors import WitnessConflict, WitnessRefused, WitnessUnavailable  # noqa: F401
from wane.witness.store import verify_ack

CONFLICT_CODES = ("conflict", "predecessor_mismatch")


def _head_view(chain, seq, rhash, ack):
    return {"chain_id": chain, "seq": seq, "record_hash": rhash, "ack": ack}


class LocalWitnessClient:
    """In-process client over a WitnessStore, with the same contract as the HTTP client (used by tests and tooling)."""

    def __init__(self, store):
        self._store = store
        self._pub = store.public_key

    def submit(self, record, submitter):
        res = self._store.submit(record, submitter)            # WitnessUnavailable (disk floor) propagates
        if res.ok:
            if not verify_ack(res.ack, self._pub, record):
                raise WitnessUnavailable("witness returned an invalid acknowledgement")
            return res.ack
        if res.code in CONFLICT_CODES:
            raise WitnessConflict(res.code, res.detail)
        raise WitnessRefused(res.code, res.detail)

    def head(self, chain):
        seq, rhash = self._store.head(chain)
        ack = self._store.get_item(chain, seq)["ack"] if seq else None
        if ack is not None and not verify_ack(ack, self._pub):
            raise WitnessUnavailable("invalid head acknowledgement")
        return _head_view(chain, seq, rhash, ack)

    def item(self, chain, seq):
        it = self._store.get_item(chain, seq)
        if it is not None and not verify_ack(it["ack"], self._pub, it["record"]):
            raise WitnessUnavailable("invalid acknowledgement on a stored record")
        return it

    def items(self, chain, from_seq=1, limit=100):
        out = self._store.items(chain, from_seq, limit)
        for it in out:
            if not verify_ack(it["ack"], self._pub, it["record"]):
                raise WitnessUnavailable("invalid acknowledgement on a stored record")
        return out


class HttpWitnessClient:
    def __init__(self, base_url, witness_public: bytes, timeout=3.0):
        self._base, self._pub, self._timeout = base_url.rstrip("/"), witness_public, timeout

    def _call(self, method, path, payload=None):
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(self._base + path, data=data, method=method, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError) as e:
            raise WitnessUnavailable("witness unreachable: %s" % type(e).__name__) from None
        try:
            body = json.loads(raw.decode("utf-8"))
            if not isinstance(body, dict):
                raise ValueError
        except (ValueError, UnicodeDecodeError):
            raise WitnessUnavailable("witness returned a malformed response") from None
        return status, body

    def submit(self, record, submitter):
        status, body = self._call("POST", "/v1/submit", {"record": record, "submitter": submitter})
        if status == 200 and body.get("code") in ("ok", "duplicate"):
            if not verify_ack(body.get("ack"), self._pub, record):
                raise WitnessUnavailable("witness returned an invalid acknowledgement")
            return body["ack"]
        code, detail = body.get("code", "error"), body.get("detail", "")
        if status == 503 or code == "unavailable" or status >= 500:
            raise WitnessUnavailable("witness unavailable: %s" % detail)
        if code in CONFLICT_CODES:
            raise WitnessConflict(code, detail)
        raise WitnessRefused(code, detail)

    def head(self, chain):
        status, body = self._call("GET", "/v1/head/%s" % chain)
        if status != 200 or type(body.get("seq")) is not int or not isinstance(body.get("record_hash"), str):
            raise WitnessUnavailable("witness head unavailable")
        if body["seq"] > 0 and not verify_ack(body.get("ack"), self._pub):
            raise WitnessUnavailable("invalid head acknowledgement")
        return _head_view(chain, body["seq"], body["record_hash"], body.get("ack"))

    def _checked(self, it):
        if not isinstance(it, dict) or not verify_ack(it.get("ack"), self._pub, it.get("record")):
            raise WitnessUnavailable("invalid acknowledgement on a stored record")
        return it

    def item(self, chain, seq):
        status, body = self._call("GET", "/v1/item/%s/%d" % (chain, seq))
        if status == 404:
            return None
        if status != 200:
            raise WitnessUnavailable("witness item unavailable")
        return self._checked(body)

    def items(self, chain, from_seq=1, limit=100):
        status, body = self._call("GET", "/v1/items/%s?from=%d&limit=%d" % (chain, from_seq, limit))
        if status != 200 or not isinstance(body.get("items"), list):
            raise WitnessUnavailable("witness items unavailable")
        return [self._checked(i) for i in body["items"]]
