"""Minimal simulation of an Ossuary aggregate store plus the attacker's channels.

Store: SQLite with a `records` table (ciphertext placeholders, monotonic rowids) and an `agg` table
(one row per decade bucket). Ingestion inserts a record; a flush policy decides when pending
increments are applied to `agg`.

Channels the attacker can read after the fact (no AES involved):
  final     the persisted histogram at the end
  release   histograms the app published every r ingestions
  snap      copies of the db (+wal) files taken every s ingestions (volume snapshots)
  wal       every agg page image found in the live -wal file, including stale frames
  main      the agg page in the main db file (last checkpointed state)
"""
import math
import os
import random
import shutil
import sqlite3
import struct
import tempfile
from collections import Counter

PRIOR = [0.08, 0.26, 0.22, 0.17, 0.12, 0.08, 0.05, 0.02]
NB = len(PRIOR)
PRIOR_ORDER = sorted(range(NB), key=lambda b: -PRIOR[b])  # tie-break order for guesses


# ---------- SQLite page parsing (table b-tree leaf, no overflow) ----------

def _varint(buf, pos):
    v = 0
    for i in range(8):
        b = buf[pos + i]
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            return v, pos + i + 1
    v = (v << 8) | buf[pos + 8]
    return v, pos + 9


def _serial_size(t):
    if t in (0, 8, 9):
        return 0
    if t <= 4:
        return t
    if t == 5:
        return 6
    if t in (6, 7):
        return 8
    return (t - 12) // 2 if t % 2 == 0 else (t - 13) // 2


def _read_int(buf, pos, t):
    if t in (0,):
        return None
    if t == 8:
        return 0
    if t == 9:
        return 1
    size = _serial_size(t)
    return int.from_bytes(buf[pos:pos + size], "big", signed=True)


def parse_agg_page(page):
    """Return (total, [count per bucket]) from a leaf-table page of `agg`, or None."""
    if page[0] != 0x0D:
        return None
    ncell = struct.unpack(">H", page[3:5])[0]
    hist = [0] * NB
    seen = 0
    for i in range(ncell):
        ptr = struct.unpack(">H", page[8 + 2 * i: 10 + 2 * i])[0]
        _plen, p = _varint(page, ptr)
        rowid, p = _varint(page, p)
        hlen, hp = _varint(page, p)
        hend = p + hlen
        types = []
        while hp < hend:
            t, hp = _varint(page, hp)
            types.append(t)
        vp = hend
        vals = []
        for t in types:
            vals.append(_read_int(page, vp, t))
            vp += _serial_size(t)
        if 0 <= rowid < NB and vals and vals[-1] is not None:
            hist[rowid] = vals[-1]
            seen += 1
    if seen == 0:
        return None
    return sum(hist), hist


def wal_agg_states(wal_path, agg_root):
    """All agg page images in the WAL file (stale frames included). Returns list of (T, H)."""
    try:
        with open(wal_path, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        return []
    if len(data) < 32:
        return []
    ps = struct.unpack(">I", data[8:12])[0]
    states, off = [], 32
    while off + 24 + ps <= len(data):
        pgno = struct.unpack(">I", data[off:off + 4])[0]
        if pgno == agg_root:
            st = parse_agg_page(data[off + 24: off + 24 + ps])
            if st:
                states.append(st)
        off += 24 + ps
    return states


def main_db_state(db_path, agg_root, page_size=4096):
    try:
        with open(db_path, "rb") as f:
            f.seek((agg_root - 1) * page_size)
            page = f.read(page_size)
    except FileNotFoundError:
        return None
    if len(page) < page_size:
        return None
    return parse_agg_page(page)


# ---------- The store ----------

class Store:
    def __init__(self, workdir, wal_mode="default", snap_every=(), release_every=()):
        self.dir = workdir
        self.db = os.path.join(workdir, "agg.db")
        self.wal_mode = wal_mode
        self.cx = sqlite3.connect(self.db, isolation_level=None)
        self.cx.execute("PRAGMA page_size=4096")
        if wal_mode == "delete":
            self.cx.execute("PRAGMA journal_mode=DELETE")
        else:
            self.cx.execute("PRAGMA journal_mode=WAL")
            if wal_mode == "nockpt":
                self.cx.execute("PRAGMA wal_autocheckpoint=0")
        self.cx.execute("PRAGMA synchronous=OFF")
        self.cx.execute("CREATE TABLE records(id INTEGER PRIMARY KEY, ct BLOB)")
        self.cx.execute("CREATE TABLE agg(bucket INTEGER PRIMARY KEY, n INTEGER NOT NULL)")
        self.cx.execute("BEGIN")
        for b in range(NB):
            self.cx.execute("INSERT INTO agg VALUES (?,0)", (b,))
        self.cx.execute("COMMIT")
        self.agg_root = self.cx.execute("SELECT rootpage FROM sqlite_master WHERE name='agg'").fetchone()[0]
        self.pending = []
        self.count = 0
        self.snap_every = tuple(snap_every)
        self.release_every = tuple(release_every)
        self.snap_paths = {s: [] for s in self.snap_every}
        self.releases = {r: [] for r in self.release_every}

    def persisted(self):
        rows = self.cx.execute("SELECT bucket, n FROM agg ORDER BY bucket").fetchall()
        hist = [n for _b, n in rows]
        return sum(hist), hist

    def ingest(self, bucket):
        self.cx.execute("BEGIN")
        self.cx.execute("INSERT INTO records(ct) VALUES (?)", (os.urandom(32),))
        self.cx.execute("COMMIT")
        self.pending.append(bucket)
        self.count += 1

    def flush(self):
        if not self.pending:
            return
        c = Counter(self.pending)
        self.cx.execute("BEGIN")
        for b, k in c.items():
            self.cx.execute("UPDATE agg SET n=n+? WHERE bucket=?", (k, b))
        self.cx.execute("COMMIT")
        self.pending = []
        if self.wal_mode == "truncate":
            self.cx.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def after_ingest_hooks(self):
        """Called after each ingestion (and any flush it triggered): take snapshots and releases."""
        for r in self.release_every:
            if self.count % r == 0:
                self.releases[r].append(self.persisted())
        for s in self.snap_every:
            if self.count % s == 0:
                d = os.path.join(self.dir, "snap_%d_%d" % (s, self.count))
                os.makedirs(d)
                shutil.copy(self.db, os.path.join(d, "agg.db"))
                if os.path.exists(self.db + "-wal"):
                    shutil.copy(self.db + "-wal", os.path.join(d, "agg.db-wal"))
                self.snap_paths[s].append(d)

    def observations(self):
        """Everything an attacker could read from storage after the run (store still open: a live snapshot)."""
        obs = {"final": self.persisted(), "release": {}, "snap": {}}
        for r, lst in self.releases.items():
            obs["release"][r] = list(lst)
        for s, paths in self.snap_paths.items():
            states = []
            for d in paths:
                cx = sqlite3.connect(os.path.join(d, "agg.db"))
                rows = cx.execute("SELECT bucket, n FROM agg ORDER BY bucket").fetchall()
                cx.close()
                hist = [n for _b, n in rows]
                states.append((sum(hist), hist))
            obs["snap"][s] = states
        d = os.path.join(self.dir, "final_copy")
        os.makedirs(d)
        shutil.copy(self.db, os.path.join(d, "agg.db"))
        if os.path.exists(self.db + "-wal"):
            shutil.copy(self.db + "-wal", os.path.join(d, "agg.db-wal"))
        obs["wal"] = wal_agg_states(os.path.join(d, "agg.db-wal"), self.agg_root)
        m = main_db_state(os.path.join(d, "agg.db"), self.agg_root)
        obs["main"] = [m] if m else []
        return obs

    def close(self):
        self.cx.close()


# ---------- Trials ----------

def poisson(lam, rng):
    L, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= L:
            return k
        k += 1


def run_trial(seed, n_records, policy, wal_mode, snap_every=(), release_every=()):
    """policy: ('count', B) | ('timer', lam, kmin). Returns (truth_buckets, observations)."""
    rng = random.Random(seed)
    truth = rng.choices(range(NB), weights=PRIOR, k=n_records)
    tmp = tempfile.mkdtemp(prefix="x1_")
    try:
        st = Store(tmp, wal_mode, snap_every, release_every)
        i = 0
        if policy[0] == "count":
            B = policy[1]
            while i < n_records:
                st.ingest(truth[i]); i += 1
                if len(st.pending) >= B:
                    st.flush()
                st.after_ingest_hooks()
        else:
            _, lam, kmin = policy
            while i < n_records:
                k = poisson(lam, rng)
                for _ in range(k):
                    if i >= n_records:
                        break
                    st.ingest(truth[i]); i += 1
                    st.after_ingest_hooks()
                if len(st.pending) >= kmin:
                    st.flush()
        obs = st.observations()
        st.close()
        return truth, obs
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
