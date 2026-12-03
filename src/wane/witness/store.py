"""The record-receiving witness store (architecture section 6.1 and 6.2).

Validates signature, pinned author role, chain, sequence, predecessor and size; commits to its own durable SQLite copy
(synchronous=FULL) before acknowledging; returns the original acknowledgement for an exact duplicate; refuses and records
conflicts with bounded metadata only. A single-node witness: no quorum, no replication.
"""
import json
import os
import shutil
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Optional

from wane.kernel.canonical import CanonicalError, canonical_bytes
from wane.kernel.crypto import verify_signature
from wane.kernel.records import CHAIN_RULES, GENESIS, verify_record
from wane.witness.errors import WitnessUnavailable  # noqa: F401  (re-exported: the store raises it for the disk floor)

ACK_FIELDS = ("chain_id", "seq", "record_hash", "witness_receive_time", "witness_key_id", "cosignature")
CHAINS = tuple(CHAIN_RULES)


@dataclass(frozen=True)
class WitnessConfig:
    max_record_bytes: int = 64 * 1024
    max_conflicts_per_chain: int = 1000
    rate_limit_per_window: int = 1000
    rate_window_seconds: int = 1
    min_free_bytes: int = 64 * 1024 * 1024


@dataclass(frozen=True)
class SubmitResult:
    ok: bool
    code: str
    ack: Optional[dict] = None
    detail: str = ""


def ack_message(chain_id, seq, record_hash, receive_time, witness_key_id) -> bytes:
    return canonical_bytes({"chain_id": chain_id, "seq": seq, "record_hash": record_hash,
                            "witness_receive_time": receive_time, "witness_key_id": witness_key_id})


def verify_ack(ack, witness_public: bytes, record=None) -> bool:
    """True only if the cosignature is valid and (when a record is given) the ack is for exactly that record."""
    try:
        if not isinstance(ack, dict) or set(ack) != set(ACK_FIELDS):
            return False
        if type(ack["seq"]) is not int or type(ack["witness_receive_time"]) is not int:
            return False
        msg = ack_message(ack["chain_id"], ack["seq"], ack["record_hash"], ack["witness_receive_time"], ack["witness_key_id"])
        if not verify_signature(witness_public, "witness-ack", msg, ack["cosignature"]):
            return False
        if record is not None and (ack["chain_id"], ack["seq"], ack["record_hash"]) != (record["chain_id"], record["seq"], record["record_hash"]):
            return False
        return True
    except (CanonicalError, KeyError, TypeError):
        return False


class WitnessStore:
    def __init__(self, path, trust, witness_key, config=None, clock=None, free_bytes=None):
        self._path, self._trust, self._wkey = str(path), trust, witness_key
        self._cfg = config or WitnessConfig()
        self._clock = clock or (lambda: int(time.time()))
        self._free_bytes = free_bytes or (lambda: shutil.disk_usage(os.path.dirname(os.path.abspath(self._path))).free)
        self._lock = threading.RLock()
        self._rate = {}
        self._cx = sqlite3.connect(self._path, isolation_level=None, check_same_thread=False, timeout=30)
        self._cx.execute("PRAGMA journal_mode=WAL")
        self._cx.execute("PRAGMA synchronous=FULL")
        self._cx.executescript("""
            CREATE TABLE IF NOT EXISTS records(
              chain_id TEXT NOT NULL, seq INTEGER NOT NULL, record_hash TEXT NOT NULL, prev_hash TEXT NOT NULL,
              record_json TEXT NOT NULL, receive_time INTEGER NOT NULL, cosignature TEXT NOT NULL,
              PRIMARY KEY (chain_id, seq));
            CREATE TABLE IF NOT EXISTS conflicts(
              id INTEGER PRIMARY KEY AUTOINCREMENT, chain_id TEXT, seq INTEGER, claimed_hash TEXT, claimed_prev TEXT,
              signature TEXT, submitter TEXT, receive_time INTEGER, reason TEXT);
            CREATE TABLE IF NOT EXISTS counters(chain_id TEXT NOT NULL, name TEXT NOT NULL, value INTEGER NOT NULL,
              PRIMARY KEY (chain_id, name));
        """)

    # -- test seam: crash injection points. Inert in production.
    def _failpoint(self, name):
        pass

    def close(self):
        self._cx.close()

    def _bump(self, chain, name):
        self._cx.execute("INSERT INTO counters VALUES (?,?,1) ON CONFLICT(chain_id,name) DO UPDATE SET value=value+1", (chain, name))

    def note_oversize(self, chain="unparsed"):
        with self._lock:
            self._bump(chain, "oversize_rejected")

    def _ack_from_row(self, chain, seq, record_hash, receive_time, cosig):
        return {"chain_id": chain, "seq": seq, "record_hash": record_hash, "witness_receive_time": receive_time,
                "witness_key_id": self._wkey.key_id, "cosignature": cosig}

    def _head_locked(self, chain):
        r = self._cx.execute("SELECT seq, record_hash FROM records WHERE chain_id=? ORDER BY seq DESC LIMIT 1", (chain,)).fetchone()
        return (r[0], r[1]) if r else (0, GENESIS)

    def head(self, chain):
        with self._lock:
            return self._head_locked(chain)

    def get_item(self, chain, seq):
        with self._lock:
            r = self._cx.execute("SELECT record_json, record_hash, receive_time, cosignature FROM records WHERE chain_id=? AND seq=?",
                                 (chain, seq)).fetchone()
        if not r:
            return None
        return {"record": json.loads(r[0]), "ack": self._ack_from_row(chain, seq, r[1], r[2], r[3])}

    def items(self, chain, from_seq=1, limit=100):
        with self._lock:
            rows = self._cx.execute("SELECT seq FROM records WHERE chain_id=? AND seq>=? ORDER BY seq LIMIT ?",
                                    (chain, max(1, from_seq), max(1, min(limit, 1000)))).fetchall()
        return [self.get_item(chain, r[0]) for r in rows]

    def stats(self):
        out = {}
        with self._lock:
            for c in CHAINS:
                counters = dict(self._cx.execute("SELECT name, value FROM counters WHERE chain_id=?", (c,)).fetchall())
                out[c] = {"head_seq": self._head_locked(c)[0],
                          "conflicts_total": counters.get("conflicts_total", 0),
                          "conflicts_dropped": counters.get("conflicts_dropped", 0),
                          "conflicts_retained": self._cx.execute("SELECT COUNT(*) FROM conflicts WHERE chain_id=?", (c,)).fetchone()[0],
                          "oversize_rejected": counters.get("oversize_rejected", 0),
                          "rate_limited": counters.get("rate_limited", 0)}
            out["unparsed"] = {"oversize_rejected": dict(self._cx.execute(
                "SELECT name, value FROM counters WHERE chain_id='unparsed'").fetchall()).get("oversize_rejected", 0)}
        return out

    def _record_conflict(self, chain, seq, rec, submitter, reason):
        self._bump(chain, "conflicts_total")
        n = self._cx.execute("SELECT COUNT(*) FROM conflicts WHERE chain_id=?", (chain,)).fetchone()[0]
        if n >= self._cfg.max_conflicts_per_chain:
            self._bump(chain, "conflicts_dropped")
            return
        self._cx.execute("INSERT INTO conflicts(chain_id, seq, claimed_hash, claimed_prev, signature, submitter, receive_time, reason)"
                         " VALUES (?,?,?,?,?,?,?,?)",
                         (chain, seq, rec["record_hash"], rec["prev_hash"], rec["signature"], submitter, self._clock(), reason))

    def _rate_limited(self, chain) -> bool:
        win = self._clock() // max(1, self._cfg.rate_window_seconds)
        w, n = self._rate.get(chain, (win, 0))
        if w != win:
            w, n = win, 0
        if n >= self._cfg.rate_limit_per_window:
            self._rate[chain] = (w, n)
            return True
        self._rate[chain] = (w, n + 1)
        return False

    def submit(self, record, submitter) -> SubmitResult:
        if self._free_bytes() < self._cfg.min_free_bytes:
            raise WitnessUnavailable("free disk space is below the configured floor")
        chain = record.get("chain_id") if isinstance(record, dict) else None
        chain_key = chain if chain in CHAIN_RULES else "unparsed"
        with self._lock:
            try:
                size = len(canonical_bytes(record))
            except CanonicalError:
                return SubmitResult(False, "invalid", None, "record is not canonically serializable")
            if size > self._cfg.max_record_bytes:
                self._bump(chain_key, "oversize_rejected")
                return SubmitResult(False, "oversize", None, "record exceeds %d bytes" % self._cfg.max_record_bytes)
            if chain_key != "unparsed" and self._rate_limited(chain_key):
                self._bump(chain_key, "rate_limited")
                return SubmitResult(False, "rate_limited", None, "per-chain request rate exceeded")
            problem = self._validate(record)
            if problem:
                return SubmitResult(False, "invalid", None, problem)
            seq, prev, rhash = record["seq"], record["prev_hash"], record["record_hash"]
            self._cx.execute("BEGIN IMMEDIATE")
            try:
                existing = self._cx.execute("SELECT record_hash, receive_time, cosignature FROM records WHERE chain_id=? AND seq=?",
                                            (chain, seq)).fetchone()
                if existing:
                    if existing[0] == rhash:
                        self._cx.execute("ROLLBACK")
                        return SubmitResult(True, "duplicate", self._ack_from_row(chain, seq, *existing))
                    self._record_conflict(chain, seq, record, submitter, "different record already witnessed at this sequence")
                    self._cx.execute("COMMIT")
                    return SubmitResult(False, "conflict", None, "a different record occupies sequence %d" % seq)
                head_seq, head_hash = self._head_locked(chain)
                if seq != head_seq + 1:
                    self._cx.execute("ROLLBACK")
                    return SubmitResult(False, "gap", None, "expected sequence %d" % (head_seq + 1))
                if prev != head_hash:
                    self._record_conflict(chain, seq, record, submitter, "predecessor hash does not match the witnessed head")
                    self._cx.execute("COMMIT")
                    return SubmitResult(False, "predecessor_mismatch", None, "prev_hash does not match the witnessed head")
                now = self._clock()
                cosig = self._wkey.sign("witness-ack", ack_message(chain, seq, rhash, now, self._wkey.key_id))
                self._cx.execute("INSERT INTO records VALUES (?,?,?,?,?,?,?)",
                                 (chain, seq, rhash, prev, canonical_bytes(record).decode("utf-8"), now, cosig))
                self._failpoint("pre_commit")
                self._cx.execute("COMMIT")
                self._failpoint("post_commit")
                return SubmitResult(True, "ok", self._ack_from_row(chain, seq, rhash, now, cosig))
            except BaseException:
                try:
                    self._cx.execute("ROLLBACK")
                except sqlite3.OperationalError:
                    pass
                raise

    def _validate(self, record):
        try:
            if not isinstance(record, dict) or record.get("chain_id") not in CHAIN_RULES:
                return "unknown chain"
            kid = record.get("author_key_id")
            pub = self._trust.resolve_key(kid)
            if pub is None:
                return "author key is not pinned in the trust root"
            if self._trust.role_of_key_id(kid) != CHAIN_RULES[record["chain_id"]]["role"]:
                return "author key does not hold the role authorized for chain %s" % record["chain_id"]
            errors = verify_record(record, pub)
            return "; ".join(errors) if errors else None
        except Exception as ex:   # any malformed input is simply invalid
            return "malformed record: %s" % type(ex).__name__

    @property
    def public_key(self) -> bytes:
        return self._wkey.public_bytes()
