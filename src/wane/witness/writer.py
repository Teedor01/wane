"""Single-writer chain persistence with witness-before-effect (architecture sections 5.3 and 6.4).

Protocol for one record: (1) persist the exact signed record locally as `pending`, (2) submit exactly that record to the witness,
(3) validate the acknowledgement, (4) only then mark it `witnessed`. The caller may produce the record's effect only after (4).
A lost acknowledgement is retried by resubmitting the identical record; the witness answers an exact duplicate with the original
acknowledgement. Sequence ownership: one writer per chain (role-authorized key); the writer allocates `seq` under a lock and a
SQLite transaction. A second writer with the same key produces a conflict at the witness, which halts the writer.
"""
import json
import sqlite3
import threading

from wane.kernel.canonical import canonical_bytes
from wane.kernel.records import GENESIS, build_record, verify_record
from wane.witness.errors import WitnessConflict, WitnessRefused, WitnessUnavailable


class WriterBlocked(Exception):
    """The writer may not append now (halted, a record is pending, or local state is behind the witness)."""


class ForkSuspected(Exception):
    def __init__(self, reason="FORK_SUSPECTED", detail=""):
        super().__init__("%s: %s" % (reason, detail))
        self.reason, self.detail = reason, detail


class ChainWriter:
    def __init__(self, path, chain_id, key, resolve_key):
        self.chain_id, self._key, self._resolve = chain_id, key, resolve_key
        self._lock = threading.RLock()
        self._cx = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False, timeout=30)
        self._cx.execute("PRAGMA journal_mode=WAL")
        self._cx.execute("PRAGMA synchronous=FULL")
        self._cx.executescript("""
            CREATE TABLE IF NOT EXISTS records(seq INTEGER PRIMARY KEY, record_hash TEXT NOT NULL, record_json TEXT NOT NULL,
              state TEXT NOT NULL CHECK (state IN ('pending','witnessed')), ack_json TEXT);
            CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
        """)

    # ---- local state
    def head(self):
        with self._lock:
            r = self._cx.execute("SELECT seq, record_hash FROM records ORDER BY seq DESC LIMIT 1").fetchone()
        return (r[0], r[1]) if r else (0, GENESIS)

    def state(self, seq):
        with self._lock:
            r = self._cx.execute("SELECT state FROM records WHERE seq=?", (seq,)).fetchone()
        return r[0] if r else None

    def record(self, seq):
        with self._lock:
            r = self._cx.execute("SELECT record_json FROM records WHERE seq=?", (seq,)).fetchone()
        return json.loads(r[0]) if r else None

    def records(self):
        """All locally held records in sequence order (witnessed and pending)."""
        with self._lock:
            return [json.loads(r[0]) for r in self._cx.execute("SELECT record_json FROM records ORDER BY seq")]

    def pending_records(self):
        with self._lock:
            return [json.loads(r[0]) for r in self._cx.execute("SELECT record_json FROM records WHERE state='pending' ORDER BY seq")]

    def halted(self):
        with self._lock:
            r = self._cx.execute("SELECT v FROM meta WHERE k='halted'").fetchone()
        return r[0] if r else None

    def _halt(self, reason):
        with self._lock:
            self._cx.execute("INSERT INTO meta VALUES ('halted', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (reason,))

    def clear_halt(self):
        """Operator action after the fork has been investigated and resolved."""
        with self._lock:
            self._cx.execute("DELETE FROM meta WHERE k='halted'")

    def rollback_local_to(self, seq):
        """Simulates restoring an old database backup (used by tests and the recovery drill)."""
        with self._lock:
            self._cx.execute("DELETE FROM records WHERE seq>?", (seq,))

    # ---- append
    def _guard(self):
        h = self.halted()
        if h:
            raise WriterBlocked("writer is halted: %s" % h)
        if self.pending_records():
            raise WriterBlocked("a record is pending; resubmit it (submit_pending or recover) before appending")

    def append_local_unwitnessed(self, kind, body, author_time):
        """Persist the next record locally as pending. Producing any effect from it before it is witnessed is forbidden."""
        with self._lock:
            self._guard()
            seq, prev = self.head()
            rec = build_record(self._key, self.chain_id, seq + 1, prev, kind, body, author_time)
            self._cx.execute("INSERT INTO records VALUES (?,?,?, 'pending', NULL)",
                             (rec["seq"], rec["record_hash"], canonical_bytes(rec).decode("utf-8")))
            return rec

    def append_witnessed(self, kind, body, author_time, client, submitter):
        """Returns (record, ack) only after a validated witness acknowledgement. Raises on any failure; nothing proceeds."""
        with self._lock:
            self._guard()
            wh = client.head(self.chain_id)                    # never sign while behind (or diverged from) the witness
            seq, h = self.head()
            if wh["seq"] > seq:
                raise WriterBlocked("local state is behind the witness (%d < %d); run recover()" % (seq, wh["seq"]))
            if wh["seq"] == seq and seq > 0 and wh["record_hash"] != h:
                self._halt("FORK_SUSPECTED")
                raise ForkSuspected("FORK_SUSPECTED", "local head differs from the witness head at sequence %d" % seq)
            rec = self.append_local_unwitnessed(kind, body, author_time)
            acks = self.submit_pending(client, submitter)
            return rec, acks[-1]

    # ---- submission and recovery
    def _mark(self, rec, ack):
        self._cx.execute("UPDATE records SET state='witnessed', ack_json=? WHERE seq=?", (json.dumps(ack, sort_keys=True), rec["seq"]))

    def submit_pending(self, client, submitter):
        acks = []
        with self._lock:
            for rec in self.pending_records():
                try:
                    ack = client.submit(rec, submitter)
                except WitnessConflict as ex:
                    self._halt("FORK_SUSPECTED")
                    raise ForkSuspected("FORK_SUSPECTED", str(ex)) from None
                if (ack.get("chain_id"), ack.get("seq"), ack.get("record_hash")) != (rec["chain_id"], rec["seq"], rec["record_hash"]):
                    raise WitnessUnavailable("acknowledgement does not match the submitted record")
                self._mark(rec, ack)
                acks.append(ack)
        return acks

    def _store_witnessed(self, rec, ack):
        self._cx.execute("INSERT INTO records VALUES (?,?,?, 'witnessed', ?) ON CONFLICT(seq) DO UPDATE SET state='witnessed', ack_json=excluded.ack_json",
                         (rec["seq"], rec["record_hash"], canonical_bytes(rec).decode("utf-8"), json.dumps(ack, sort_keys=True)))

    def recover(self, client, submitter):
        """Startup / post-restore reconciliation against the witness head. Returns 'equal', 'caught_up' or 'resubmitted'."""
        with self._lock:
            if self.halted():
                raise ForkSuspected(self.halted(), "writer is halted; an operator must resolve it")
            wh = client.head(self.chain_id)
            lseq, lhash = self.head()
            # any local record the witness already holds must be identical; records marked witnessed must still exist at the witness
            with_pending = {r["seq"] for r in self.pending_records()}
            for seq in sorted(with_pending | ({lseq} if lseq else set())):
                if seq > wh["seq"]:
                    continue
                it = client.item(self.chain_id, seq)
                mine = self.record(seq)
                if it is None or it["record"]["record_hash"] != mine["record_hash"]:
                    self._halt("FORK_SUSPECTED")
                    raise ForkSuspected("FORK_SUSPECTED", "local and witnessed records differ at sequence %d" % seq)
                if self.state(seq) == "pending":
                    self._mark(mine, it["ack"])
            with self._lock:
                local_witnessed_max = self._cx.execute("SELECT COALESCE(MAX(seq),0) FROM records WHERE state='witnessed'").fetchone()[0]
            if local_witnessed_max > wh["seq"]:
                self._halt("WITNESS_ROLLBACK_SUSPECTED")
                raise ForkSuspected("WITNESS_ROLLBACK_SUSPECTED", "local records were acknowledged but the witness no longer holds them")
            lseq, lhash = self.head()
            if lseq < wh["seq"]:                                # local behind: fetch, verify, append from the witness copy
                nxt, prev = lseq + 1, lhash
                while nxt <= wh["seq"]:
                    for it in client.items(self.chain_id, nxt, 100):
                        rec, ack = it["record"], it["ack"]
                        pub = self._resolve(rec.get("author_key_id"))
                        if rec["seq"] != nxt or rec["prev_hash"] != prev or pub is None or verify_record(rec, pub):
                            self._halt("FORK_SUSPECTED")
                            raise ForkSuspected("FORK_SUSPECTED", "witness copy does not extend the local chain at sequence %d" % nxt)
                        self._store_witnessed(rec, ack)
                        nxt, prev = nxt + 1, rec["record_hash"]
                return "caught_up"
            if self.pending_records():
                self.submit_pending(client, submitter)
                return "resubmitted"
            return "equal"
