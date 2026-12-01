import hashlib
import hmac
import re
import sqlite3
import threading
import time

from wane.kernel.snapshot import build_snapshot

MAX_AMOUNT = 2**63 - 1
_REF = re.compile(r"^[A-Za-z0-9._:\-]{1,200}$")
MIN_CREDENTIAL_LEN = 16


class ProviderError(Exception):
    def __init__(self, code, detail=""):
        super().__init__("%s: %s" % (code, detail))
        self.code, self.detail = code, detail


class Unauthorized(ProviderError):
    def __init__(self, detail="credential missing or not valid for this operation"):
        super().__init__("unauthorized", detail)


def _digest(s):
    return hashlib.sha256(s.encode("utf-8")).digest()


class MockProvider:
    def __init__(self, path, statement_key, *, write_credential, read_credential, provider_id="mock-provider", clock=None):
        for c in (write_credential, read_credential):
            if not isinstance(c, str) or len(c) < MIN_CREDENTIAL_LEN:
                raise ValueError("credentials must be strings of at least %d characters" % MIN_CREDENTIAL_LEN)
        if write_credential == read_credential:
            raise ValueError("the write credential and the read-only statement credential must differ")
        self._wd, self._rd = _digest(write_credential), _digest(read_credential)      # only digests are kept, in memory
        self._key, self.provider_id = statement_key, provider_id
        self._clock = clock or (lambda: int(time.time()))
        self._lock = threading.RLock()
        self._cx = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False, timeout=30)
        self._cx.execute("PRAGMA journal_mode=WAL")
        self._cx.execute("PRAGMA synchronous=FULL")
        self._cx.executescript("""
            CREATE TABLE IF NOT EXISTS ledger(
              cursor INTEGER PRIMARY KEY AUTOINCREMENT, idempotency_ref TEXT NOT NULL UNIQUE, operation_id TEXT NOT NULL,
              amount INTEGER NOT NULL, status TEXT NOT NULL, time INTEGER NOT NULL);
        """)

    def _failpoint(self, name):
        pass

    def close(self):
        self._cx.close()

    @staticmethod
    def _ok(presented, expected_digest):
        return isinstance(presented, str) and hmac.compare_digest(_digest(presented), expected_digest)

    def _entry(self, row, replayed):
        return {"cursor": row[0], "idempotency_ref": row[1], "operation_id": row[2], "amount": row[3], "status": row[4], "time": row[5],
                "replayed": replayed}

    def charge(self, credential, idempotency_ref, amount) -> dict:
        if not self._ok(credential, self._wd):
            raise Unauthorized()
        if not isinstance(idempotency_ref, str) or not _REF.match(idempotency_ref):
            raise ProviderError("invalid", "idempotency reference must be 1-200 characters of letters, digits and . _ : -")
        if type(amount) is not int or not 1 <= amount <= MAX_AMOUNT:
            raise ProviderError("invalid", "amount must be a positive integer number of minor units")
        with self._lock:
            self._cx.execute("BEGIN IMMEDIATE")
            try:
                row = self._cx.execute("SELECT cursor, idempotency_ref, operation_id, amount, status, time FROM ledger WHERE idempotency_ref=?",
                                       (idempotency_ref,)).fetchone()
                if row:
                    self._cx.execute("COMMIT")
                    if row[3] != amount:
                        raise ProviderError("idempotency_mismatch", "this reference was already used with a different amount")
                    return self._entry(row, True)
                n = self._cx.execute("SELECT COALESCE(MAX(cursor), 0) FROM ledger").fetchone()[0] + 1
                now = self._clock()
                self._cx.execute("INSERT INTO ledger(cursor, idempotency_ref, operation_id, amount, status, time) VALUES (?,?,?,?,?,?)",
                                 (n, idempotency_ref, "op-%d" % n, amount, "committed", now))
                self._failpoint("before_commit")
                self._cx.execute("COMMIT")
            except ProviderError:
                raise
            except BaseException:
                if self._cx.in_transaction:
                    self._cx.execute("ROLLBACK")
                raise
        self._failpoint("after_commit")
        return self._entry((n, idempotency_ref, "op-%d" % n, amount, "committed", now), False)

    def lookup(self, credential, idempotency_ref):
        if not self._ok(credential, self._wd):
            raise Unauthorized()
        with self._lock:
            row = self._cx.execute("SELECT cursor, idempotency_ref, operation_id, amount, status, time FROM ledger WHERE idempotency_ref=?",
                                   (str(idempotency_ref),)).fetchone()
        return self._entry(row, True) if row else None

    def snapshot(self, credential) -> dict:
        if not self._ok(credential, self._rd):
            raise Unauthorized("snapshots need the read-only statement credential")
        with self._lock:
            rows = self._cx.execute("SELECT cursor, idempotency_ref, operation_id, amount, status, time FROM ledger ORDER BY cursor").fetchall()
        entries = [{"cursor": r[0], "idempotency_ref": r[1], "operation_id": r[2], "amount": r[3], "status": r[4], "time": r[5]} for r in rows]
        return build_snapshot(self._key, self.provider_id, entries, self._clock())


class LocalProviderClient:
    """In-process client with the same charge/lookup interface as ProviderClient, bound to one credential."""
    def __init__(self, provider, credential):
        self._p, self._c = provider, credential

    def charge(self, idempotency_ref, amount):
        return self._p.charge(self._c, idempotency_ref, amount)

    def lookup(self, idempotency_ref):
        return self._p.lookup(self._c, idempotency_ref)


class LocalSnapshotClient:
    """In-process client holding ONLY the read-only statement credential: it can fetch signed snapshots and nothing else."""
    def __init__(self, provider, read_credential):
        self._p, self._c = provider, read_credential

    def snapshot(self):
        return self._p.snapshot(self._c)
