"""HTTP service around a WitnessStore (stdlib only). JSON over HTTP; every failure mode has an explicit status code."""
import json
import os
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from wane.witness.errors import WitnessUnavailable
from wane.witness.store import CHAINS

STATUS = {"ok": 200, "duplicate": 200, "conflict": 409, "predecessor_mismatch": 409, "gap": 409, "invalid": 400,
          "oversize": 413, "rate_limited": 429}


def make_server(store, host="127.0.0.1", port=0):
    limit = store._cfg.max_record_bytes + 4096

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

        def do_POST(self):
            try:
                if self.path != "/v1/submit":
                    return self._send(404, {"code": "not_found"})
                n = int(self.headers.get("Content-Length") or 0)
                if n > limit:
                    store.note_oversize("unparsed")
                    self.close_connection = True
                    return self._send(413, {"code": "oversize", "detail": "request body too large"})
                try:
                    req = json.loads(self.rfile.read(n).decode("utf-8"))
                    rec, who = req["record"], req["submitter"]
                    if not isinstance(rec, dict) or not isinstance(who, str):
                        raise ValueError
                except (ValueError, KeyError, TypeError, UnicodeDecodeError):
                    return self._send(400, {"code": "invalid", "detail": "malformed request"})
                res = store.submit(rec, who)
                return self._send(STATUS.get(res.code, 400), {"code": res.code, "ack": res.ack, "detail": res.detail})
            except WitnessUnavailable as ex:
                return self._send(503, {"code": "unavailable", "detail": str(ex)})
            except Exception as ex:
                return self._send(500, {"code": "error", "detail": type(ex).__name__})

        def do_GET(self):
            try:
                u = urllib.parse.urlparse(self.path)
                parts = [p for p in u.path.split("/") if p]
                q = urllib.parse.parse_qs(u.query)
                if parts == ["v1", "health"]:
                    return self._send(200, {"code": "ok"})
                if parts == ["v1", "stats"]:
                    return self._send(200, store.stats())
                if len(parts) >= 3 and parts[:2] == ["v1", "head"] and parts[2] in CHAINS:
                    seq, h = store.head(parts[2])
                    it = store.get_item(parts[2], seq) if seq else None
                    return self._send(200, {"chain_id": parts[2], "seq": seq, "record_hash": h, "ack": it["ack"] if it else None})
                if len(parts) == 4 and parts[:2] == ["v1", "item"] and parts[2] in CHAINS:
                    it = store.get_item(parts[2], int(parts[3]))
                    return self._send(200, it) if it else self._send(404, {"code": "not_found"})
                if len(parts) == 3 and parts[:2] == ["v1", "items"] and parts[2] in CHAINS:
                    return self._send(200, {"items": store.items(parts[2], int(q.get("from", ["1"])[0]), int(q.get("limit", ["100"])[0]))})
                return self._send(404, {"code": "not_found"})
            except (ValueError, IndexError):
                return self._send(400, {"code": "invalid"})
            except WitnessUnavailable as ex:
                return self._send(503, {"code": "unavailable", "detail": str(ex)})
            except Exception as ex:
                return self._send(500, {"code": "error", "detail": type(ex).__name__})

    srv = ThreadingHTTPServer((host, port), H)
    srv.daemon_threads = True
    return srv
