"""Minimal evidence core for X2: signed hash chains, policy evaluation, signer, witness, verifier.

Deliberately tiny. Nothing here observes enforcement: it only checks records against a policy.
"""
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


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


def verify_sig(pub, msg, sig_hex):
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(bytes.fromhex(sig_hex), msg)
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------- signed hash chain ----------------

class Chain:
    def __init__(self, name, key):
        self.name, self.key, self.records = name, key, []

    def head(self):
        return self.records[-1]["hash"] if self.records else "0" * 64

    def append(self, kind, body, t):
        core = {"chain": self.name, "seq": len(self.records), "prev": self.head(), "kind": kind, "body": body, "t": t}
        sig = self.key.sign(canon(core))
        rec = dict(core, sig=sig)
        rec["hash"] = H(canon(core) + sig.encode())
        self.records.append(rec)
        return rec

    def rewrite_from(self, i, mutate):
        """An attacker holding the key rewrites history from record i and re-signs everything after it."""
        old = self.records[i:]
        self.records = self.records[:i]
        for r in old:
            kind, body, t = mutate(r)
            if kind is not None:
                self.append(kind, body, t)

    def truncate(self, n):
        self.records = self.records[:n]


def verify_chain(records, pub):
    """Signature, sequence and hash-link checks. Returns a list of finding strings."""
    out, prev = [], "0" * 64
    for i, r in enumerate(records):
        core = {k: r[k] for k in ("chain", "seq", "prev", "kind", "body", "t")}
        if r["seq"] != i:
            out.append("seq gap at %d" % i)
        if r["prev"] != prev:
            out.append("broken hash link at %d" % i)
        if not verify_sig(pub, canon(core), r["sig"]):
            out.append("bad signature at %d" % i)
        if r["hash"] != H(canon(core) + r["sig"].encode()):
            out.append("bad record hash at %d" % i)
        prev = r["hash"]
    return out


# ---------------- policy ----------------

def level_due(policy, anchor, now):
    due = policy["levels"][0]
    for lv in policy["levels"]:
        if now >= anchor + policy["offsets"][lv]:
            due = lv
    return due


def next_level(policy, lv):
    i = policy["levels"].index(lv)
    return policy["levels"][i + 1] if i + 1 < len(policy["levels"]) else None


def validate_policy(policy, mode):
    """mode 'index': v0.2 as written (levels are ordered labels; nothing about power is checked).
    mode 'dims': generic check of declared dimensions, trusting each dimension's declared direction.
    mode 'strict': like 'dims' but the kernel hard-codes decay semantics: power may never increase, whatever is declared.
    Only dimensions listed in policy['dims'] are ever checked."""
    if mode == "index":
        return []
    out = []
    for dim, spec in policy.get("dims", {}).items():
        vals = [spec["values"][lv] for lv in policy["levels"]]
        direction = "down" if mode == "strict" else spec["direction"]
        for a, b in zip(vals, vals[1:]):
            if direction == "down" and b > a:
                out.append("dimension %s increases along the ladder (%s -> %s)" % (dim, a, b))
            if direction == "up" and b < a:
                out.append("dimension %s decreases along the ladder (%s -> %s)" % (dim, a, b))
    return out


# ---------------- witness (improved design: receives every record) ----------------

class Witness:
    def __init__(self):
        self.copies = {}

    def receive(self, rec):
        lst = self.copies.setdefault(rec["chain"], [])
        if rec["seq"] != len(lst):
            return False, "seq %d expected %d" % (rec["seq"], len(lst))
        if rec["prev"] != (lst[-1]["hash"] if lst else "0" * 64):
            return False, "predecessor hash mismatch"
        lst.append(rec)
        return True, "ok"

    def compare(self, chain_name, records):
        mine = self.copies.get(chain_name, [])
        out = []
        if len(records) < len(mine):
            out.append("log shorter than witnessed copy (%d < %d)" % (len(records), len(mine)))
        for a, b in zip(records, mine):
            if a["hash"] != b["hash"]:
                out.append("record %d differs from witnessed copy" % a["seq"])
                break
        return out


# ---------------- signer (sign-after-verify for transitions) ----------------

class Signer:
    def __init__(self, policies, key, witness):
        self.policies, self.chain, self.witness = policies, Chain("transitions", key), witness
        self.anchors, self.rejections = {}, []

    def _emit(self, kind, body, t):
        rec = self.chain.append(kind, body, t)
        ok, why = self.witness.receive(rec)
        if not ok:
            raise RuntimeError("witness refused: " + why)
        return rec

    def register(self, cap, policy_name, anchor, t):
        self.anchors[cap] = (policy_name, anchor)
        return self._emit("register", {"cap": cap, "policy": policy_name, "anchor": anchor}, t)

    def propose(self, cap, frm, to, now, attest=None):
        pname, anchor = self.anchors[cap]
        pol = self.policies[pname]
        if next_level(pol, frm) != to:
            self.rejections.append((cap, "not the next level"))
            return None
        due_at = anchor + pol["offsets"][to]
        if now < due_at:
            self.rejections.append((cap, "premature: due at %d, proposed at %d" % (due_at, now)))
            return None
        return self._emit("transition", {"cap": cap, "from": frm, "to": to, "due_at": due_at, "applied_at": now,
                                         "attest": attest}, now)


# ---------------- verifier (log-only: policy compliance and recorded consistency) ----------------

def verify_logs(chains, pubs, policies, witness=None):
    """Return {'policy': [...], 'recorded': [...], 'chain': [...], 'witness': [...]} findings. Uses only the logs."""
    f = {"policy": [], "recorded": [], "chain": [], "witness": []}
    for name, recs in chains.items():
        f["chain"] += ["%s: %s" % (name, x) for x in verify_chain(recs, pubs[name])]
        if witness is not None:
            f["witness"] += ["%s: %s" % (name, x) for x in witness.compare(name, recs)]
    tr = chains.get("transitions", [])
    anchors = {r["body"]["cap"]: (r["body"]["policy"], r["body"]["anchor"]) for r in tr if r["kind"] == "register"}
    last_level = {}
    for r in tr:
        if r["kind"] != "transition":
            continue
        b = r["body"]
        pol = policies[anchors[b["cap"]][0]]
        if next_level(pol, b["from"]) != b["to"] or b["due_at"] != anchors[b["cap"]][1] + pol["offsets"][b["to"]]:
            f["policy"].append("transition %s %s->%s not valid under policy" % (b["cap"], b["from"], b["to"]))
        if b["applied_at"] < b["due_at"]:
            f["policy"].append("transition %s applied before due" % b["cap"])
        last_level.setdefault(b["cap"], []).append((b["applied_at"], b["to"]))
    for r in chains.get("ep", []):
        if r["kind"] != "decision":
            continue
        b = r["body"]
        pname, anchor = anchors[b["cap"]]
        pol = policies[pname]
        due = level_due(pol, anchor, b["t"])
        cap_amt = pol["dims"]["spend_cap"]["values"][due]
        if b["decision"] == "accept" and b["amount"] > cap_amt:
            f["policy"].append("accepted %s above cap %s for due level %s at t=%s" % (b["amount"], cap_amt, due, b["t"]))
        recorded_level = pol["levels"][0]
        for t_applied, lv in last_level.get(b["cap"], []):
            if t_applied <= b["t"]:
                recorded_level = lv
        if b["level"] != recorded_level:
            f["recorded"].append("decision tag %s but transition chain says %s at t=%s" % (b["level"], recorded_level, b["t"]))
    return f
