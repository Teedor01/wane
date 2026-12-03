"""X3 core: a signed hash-chained log, two witness designs, and the checkers. Small on purpose."""
import copy
import hashlib
import json
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()


def H(b):
    return hashlib.sha256(b).hexdigest()


class Key:
    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()
        self.pub = self._sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def sign(self, msg):
        return self._sk.sign(msg).hex()


def ok_sig(pub, msg, sig):
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(bytes.fromhex(sig), msg)
        return True
    except (InvalidSignature, ValueError):
        return False


# ------------------------------------------------------------------ records and the signer

def make_record(key, seq, prev, kind, payload):
    core = {"seq": seq, "prev": prev, "kind": kind, "payload": payload}
    sig = key.sign(canon(core))
    return dict(core, sig=sig, hash=H(canon(core) + sig.encode()))


def rec_ok(rec, pub):
    core = {k: rec[k] for k in ("seq", "prev", "kind", "payload")}
    return ok_sig(pub, canon(core), rec["sig"]) and rec["hash"] == H(canon(core) + rec["sig"].encode())


class Signer:
    def __init__(self, key):
        self.key, self.records = key, []
        self.last_witnessed_head = None   # what this signer believes the witness holds (V1)

    def head(self):
        return self.records[-1]["hash"] if self.records else GENESIS

    def append(self, kind, payload):
        r = make_record(self.key, len(self.records), self.head(), kind, payload)
        self.records.append(r)
        return r

    def branch(self, at, payloads, kind="transition"):
        """A compromised signer (it has the key) builds an alternative history: records[:at] + new records."""
        recs = copy.deepcopy(self.records[:at])
        for p in payloads:
            prev = recs[-1]["hash"] if recs else GENESIS
            recs.append(make_record(self.key, len(recs), prev, kind, p))
        return recs

    def backup(self):
        return copy.deepcopy(self.records)

    def restore(self, records):
        self.records = copy.deepcopy(records)


# ------------------------------------------------------------------ V1: the v0.2 witness (checkpoints only)

def cp_msg(cp):
    return canon({"seq": cp["seq"], "head": cp["head"], "prev_head": cp["prev_head"]})


def make_checkpoint(signer, seq, prev_head="__use_signer__"):
    rec = signer.records[seq]
    ph = signer.last_witnessed_head if prev_head == "__use_signer__" else prev_head
    cp = {"seq": seq, "head": rec["hash"], "prev_head": ph}
    cp["sig"] = signer.key.sign(cp_msg(cp))
    return cp


class WitnessV1:
    name = "V1"

    def __init__(self, key, signer_pub, path=None):
        self.key, self.signer_pub, self.path = key, signer_pub, path
        self.cps, self.equivocations = {}, []
        if path and os.path.exists(path):
            with open(path) as f:
                d = json.load(f)
            self.cps = {int(k): v for k, v in d["cps"].items()}
            self.equivocations = d["equivocations"]

    def _save(self):
        if self.path:
            with open(self.path, "w") as f:
                json.dump({"cps": self.cps, "equivocations": self.equivocations}, f)

    def last(self):
        if not self.cps:
            return -1, None
        s = max(self.cps)
        return s, self.cps[s]["head"]

    def submit(self, cp):
        """Returns (accepted, reason, cosignature)."""
        if not ok_sig(self.signer_pub, cp_msg(cp), cp["sig"]):
            return False, "bad signer signature", None
        last_seq, last_head = self.last()
        if cp["seq"] in self.cps:
            if self.cps[cp["seq"]]["head"] == cp["head"]:
                return True, "idempotent", self.cps[cp["seq"]]["cosig"]
            self.equivocations.append(cp)
            self._save()
            return False, "equivocation: conflicting head at seq %d" % cp["seq"], None
        if cp["seq"] <= last_seq:
            return False, "sequence not increasing", None
        if cp["prev_head"] != last_head:
            return False, "prev_head does not match the latest witnessed head", None
        cosig = self.key.sign(canon({"seq": cp["seq"], "head": cp["head"]}))
        self.cps[cp["seq"]] = dict(cp, cosig=cosig)
        self._save()
        return True, "ok", cosig

    def artifacts(self):
        return [self.cps[s] for s in sorted(self.cps)]


# ------------------------------------------------------------------ V2: the proposed witness (receives every record)

class WitnessV2:
    name = "V2"

    def __init__(self, key, signer_pub, path=None):
        self.key, self.signer_pub, self.path = key, signer_pub, path
        self.records = []
        if path and os.path.exists(path):
            with open(path) as f:
                self.records = json.load(f)

    def _save(self):
        if self.path:
            with open(self.path, "w") as f:
                json.dump(self.records, f)

    def last(self):
        return len(self.records) - 1, (self.records[-1]["hash"] if self.records else None)

    def submit(self, rec):
        if not rec_ok(rec, self.signer_pub):
            return False, "bad signature or hash", None
        if rec["seq"] != len(self.records):
            return False, "expected seq %d, got %d" % (len(self.records), rec["seq"]), None
        prev = self.records[-1]["hash"] if self.records else GENESIS
        if rec["prev"] != prev:
            return False, "predecessor hash mismatch", None
        self.records.append(copy.deepcopy(rec))
        self._save()
        return True, "ok", self.key.sign(canon({"seq": rec["seq"], "head": rec["hash"]}))

    def get_records(self, from_seq=0):
        return copy.deepcopy(self.records[from_seq:])

    def artifacts(self):
        return self.records


# ------------------------------------------------------------------ driving a witness from a signer

def publish(signer, witness, rec, cadence=1, only_transitions=True):
    """How the signer delivers a freshly appended record under each design. Returns the submission result or None."""
    if witness.name == "V2":
        return witness.submit(rec)
    if (rec["seq"] + 1) % cadence != 0 or (only_transitions and rec["kind"] != "transition"):
        return None
    cp = make_checkpoint(signer, rec["seq"])
    res = witness.submit(cp)
    if res[0]:
        signer.last_witnessed_head = cp["head"]
    return res


# ------------------------------------------------------------------ checkers

def full_verify(log, signer_pub, witness_pub, design, artifacts):
    """Full-log verifier. Returns a list of findings (empty means no finding)."""
    out, prev = [], GENESIS
    for i, r in enumerate(log):
        if not rec_ok(r, signer_pub):
            out.append("bad signature or hash at %d" % i)
        if r["seq"] != i:
            out.append("sequence gap at %d" % i)
        if r["prev"] != prev:
            out.append("broken link at %d" % i)
        prev = r["hash"]
    if design == "V1":
        for cp in artifacts:
            if not ok_sig(witness_pub, canon({"seq": cp["seq"], "head": cp["head"]}), cp["cosig"]):
                out.append("bad witness cosignature at seq %d" % cp["seq"])
            elif cp["seq"] >= len(log):
                out.append("witnessed checkpoint %d is beyond the log" % cp["seq"])
            elif log[cp["seq"]]["hash"] != cp["head"]:
                out.append("log disagrees with witnessed checkpoint %d" % cp["seq"])
    else:
        if len(log) < len(artifacts):
            out.append("log is shorter than the witness's copy (%d < %d)" % (len(log), len(artifacts)))
        for a, b in zip(log, artifacts):
            if a["hash"] != b["hash"]:
                out.append("log differs from the witness's copy at %d" % a["seq"])
                break
    return out


def rp_accepts(seq, head, cosig, witness_pub):
    """Witness-only relying party: trusts a head if the witness cosigned it. Nothing else is checked."""
    return ok_sig(witness_pub, canon({"seq": seq, "head": head}), cosig)
