import json
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 16 * 1024
REQUEST_PATH = "/v1/request"
STATUS_BY_CODE = {"grant_invalid": 401, "proof_invalid": 401, "policy_mismatch": 401, "replay": 409, "request_id_reused": 409, "capability_unregistered": 403}


def http_status(outcome: dict) -> int:
    s = outcome.get("status")
    if s == "accepted":
        return 200
    if s == "refused":
        return 403
    if s == "rejected":
        return STATUS_BY_CODE.get(outcome.get("code"), 400)
    if s == "unavailable":
        return 503
    return 502


def make_ep_server(ep, host="127.0.0.1", port=0):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, status, obj):
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/v1/health":
                return self._send(200, {"code": "ok"})
            return self._send(404, {"code": "not_found"})

        def do_POST(self):
            if self.path != REQUEST_PATH:
                return self._send(404, {"code": "not_found"})
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                self.close_connection = True
                return self._send(413, {"code": "oversize"})
            auth = self.headers.get("Authorization") or ""
            try:
                proof = json.loads(self.rfile.read(n).decode("utf-8"))["proof"]
                if not auth.startswith("Bearer ") or not isinstance(proof, dict):
                    raise ValueError
            except (ValueError, KeyError, TypeError, UnicodeDecodeError):
                return self._send(400, {"status": "rejected", "code": "malformed", "detail": "need Authorization: Bearer <grant> and a JSON body with a proof object"})
            try:
                out = ep.handle(auth[7:], proof, method="POST", path=REQUEST_PATH)
            except Exception as ex:
                return self._send(500, {"status": "error", "code": "internal", "detail": type(ex).__name__})
            return self._send(http_status(out), out)

    srv = ThreadingHTTPServer((host, port), H)
    srv.daemon_threads = True
    return srv


class EPClient:
    def __init__(self, base_url, timeout=10.0):
        self._url, self._timeout = base_url.rstrip("/"), timeout

    def health(self):
        with urllib.request.urlopen(self._url + "/v1/health", timeout=self._timeout) as r:
            return json.loads(r.read())

    def request(self, token, proof):
        req = urllib.request.Request(self._url + REQUEST_PATH, method="POST", data=json.dumps({"proof": proof}).encode(),
                                     headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")
