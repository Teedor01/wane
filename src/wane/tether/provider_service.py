import json
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from wane.tether.provider import ProviderError, Unauthorized

MAX_BODY = 4096
STATUS = {"invalid": 400, "unauthorized": 403, "idempotency_mismatch": 409}


class ProviderUnavailable(Exception):
    """The provider could not be reached or did not answer. The caller must not assume the operation did or did not happen."""


def make_provider_server(provider, host="127.0.0.1", port=0):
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

        def _cred(self):
            h = self.headers.get("Authorization") or ""
            return h[7:] if h.startswith("Bearer ") else None

        def _guard(self, fn):
            try:
                if self._cred() is None:
                    return self._send(401, {"code": "unauthorized", "detail": "credential required"})
                return fn()
            except Unauthorized as ex:
                return self._send(403, {"code": ex.code, "detail": ex.detail})
            except ProviderError as ex:
                return self._send(STATUS.get(ex.code, 400), {"code": ex.code, "detail": ex.detail})
            except Exception as ex:
                return self._send(500, {"code": "error", "detail": type(ex).__name__})

        def do_POST(self):
            if self.path != "/v1/charge":
                return self._send(404, {"code": "not_found"})
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                self.close_connection = True
                return self._send(413, {"code": "oversize"})
            raw = self.rfile.read(n)

            def go():
                try:
                    req = json.loads(raw.decode("utf-8"))
                    ref, amount = req["idempotency_ref"], req["amount"]
                except (ValueError, KeyError, TypeError, UnicodeDecodeError):
                    raise ProviderError("invalid", "body must be JSON with idempotency_ref and amount") from None
                return self._send(200, provider.charge(self._cred(), ref, amount))
            return self._guard(go)

        def do_GET(self):
            parts = [p for p in urllib.parse.urlparse(self.path).path.split("/") if p]
            if parts == ["v1", "health"]:
                return self._send(200, {"code": "ok"})
            if parts == ["v1", "snapshot"]:
                return self._guard(lambda: self._send(200, provider.snapshot(self._cred())))
            if len(parts) == 3 and parts[:2] == ["v1", "lookup"]:
                def go():
                    e = provider.lookup(self._cred(), urllib.parse.unquote(parts[2]))
                    return self._send(200, e) if e else self._send(404, {"code": "not_found"})
                return self._guard(go)
            return self._send(404, {"code": "not_found"})

    srv = ThreadingHTTPServer((host, port), H)
    srv.daemon_threads = True
    return srv


class ProviderClient:
    def __init__(self, base_url, credential, timeout=3.0):
        self._url, self._cred, self._timeout = base_url.rstrip("/"), credential, timeout

    def _call(self, method, path, payload=None):
        req = urllib.request.Request(self._url + path, method=method, data=None if payload is None else json.dumps(payload).encode(),
                                     headers={"Authorization": "Bearer " + self._cred, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except ValueError:
                raise ProviderUnavailable("provider returned an unreadable error (HTTP %d)" % e.code) from None
        except (urllib.error.URLError, OSError, ValueError) as ex:
            raise ProviderUnavailable("provider unreachable: %s" % type(ex).__name__) from None

    @staticmethod
    def _raise(status, body):
        if status in (401, 403):
            raise Unauthorized(body.get("detail", ""))
        if status >= 500:
            raise ProviderUnavailable("provider error HTTP %d" % status)
        raise ProviderError(body.get("code", "error"), body.get("detail", ""))

    def charge(self, idempotency_ref, amount):
        st, body = self._call("POST", "/v1/charge", {"idempotency_ref": idempotency_ref, "amount": amount})
        return body if st == 200 else self._raise(st, body)

    def lookup(self, idempotency_ref):
        st, body = self._call("GET", "/v1/lookup/" + urllib.parse.quote(idempotency_ref, safe=""))
        if st == 404:
            return None
        return body if st == 200 else self._raise(st, body)

    def snapshot(self):
        st, body = self._call("GET", "/v1/snapshot")
        return body if st == 200 else self._raise(st, body)
