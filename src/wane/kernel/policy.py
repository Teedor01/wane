import copy
from collections.abc import Mapping

from .canonical import CanonicalError, canonical_bytes
from .crypto import domain_hash, key_id, verify_signature

TOP_KEYS = {"policy_id", "version", "monetary_unit", "time_unit", "anchor", "dimensions", "levels", "restoration_ceiling", "per_action"}
DIM_KEYS = {"type", "applies_to"}
LEVEL_KEYS = {"name", "offset", "limits"}


class PolicyError(ValueError):
    pass


class LimitAccessError(KeyError):
    """Raised when enforcement code asks for a limit the policy never declared."""


def _is_int(v):
    return type(v) is int


def _nonempty_str(v):
    return isinstance(v, str) and v != ""


def validate_policy_body(body) -> list:
    """Return a list of error strings (empty means valid)."""
    e = []
    if not isinstance(body, dict):
        return ["policy must be an object"]
    extra, missing = set(body) - TOP_KEYS, TOP_KEYS - set(body)
    if extra:
        e.append("unknown policy fields: %s" % sorted(extra))
    if missing:
        e.append("missing policy fields: %s" % sorted(missing))
    if missing:
        return e
    if not _nonempty_str(body["policy_id"]):
        e.append("policy_id must be a non-empty string")
    if not _is_int(body["version"]) or body["version"] < 1:
        e.append("version must be an integer >= 1")
    if not _nonempty_str(body["monetary_unit"]):
        e.append("monetary_unit must be a non-empty string")
    if body["time_unit"] != "seconds":
        e.append("time_unit must be 'seconds'")
    if body["anchor"] != {"kind": "registration"}:
        e.append("anchor must be {'kind': 'registration'}")
    pa = body["per_action"]
    if not isinstance(pa, dict) or set(pa) - {"min_amount"}:
        e.append("per_action may only contain min_amount")
    elif "min_amount" in pa and (not _is_int(pa["min_amount"]) or pa["min_amount"] < 1):
        e.append("per_action.min_amount must be an integer >= 1")

    dims = body["dimensions"]
    dim_ok = isinstance(dims, dict) and len(dims) > 0
    if not dim_ok:
        e.append("dimensions must be a non-empty object")
        dims = {}
    for name, spec in dims.items():
        if not _nonempty_str(name):
            e.append("dimension names must be non-empty strings")
        if not isinstance(spec, dict) or set(spec) != DIM_KEYS:
            e.append("dimension %s must have exactly keys %s" % (name, sorted(DIM_KEYS)))
            continue
        if spec["type"] not in ("max", "set"):
            e.append("dimension %s has unknown type %r" % (name, spec["type"]))
        if not _nonempty_str(spec["applies_to"]):
            e.append("dimension %s applies_to must be a non-empty string" % name)

    levels = body["levels"]
    if not isinstance(levels, list) or len(levels) == 0:
        e.append("levels must be a non-empty list")
        return e
    names, prev_off = [], None
    for i, lv in enumerate(levels):
        if not isinstance(lv, dict) or set(lv) != LEVEL_KEYS:
            e.append("level %d must have exactly keys %s" % (i, sorted(LEVEL_KEYS)))
            continue
        if not _nonempty_str(lv["name"]):
            e.append("level %d name must be a non-empty string" % i)
        names.append(lv["name"])
        if not _is_int(lv["offset"]) or lv["offset"] < 0:
            e.append("level %s offset must be an integer >= 0" % lv["name"])
        else:
            if i == 0 and lv["offset"] != 0:
                e.append("the first level's offset must be 0")
            if prev_off is not None and lv["offset"] <= prev_off:
                e.append("level offsets must strictly increase (level %s)" % lv["name"])
            prev_off = lv["offset"]
        lim = lv["limits"]
        if not isinstance(lim, dict):
            e.append("level %s limits must be an object" % lv["name"])
            continue
        for d in sorted(set(dims) - set(lim)):
            e.append("level %s is missing declared dimension %s" % (lv["name"], d))
        for d in sorted(set(lim) - set(dims)):
            e.append("level %s has undeclared dimension %s" % (lv["name"], d))
        for d, spec in dims.items():
            if d not in lim or not isinstance(spec, dict) or "type" not in spec:
                continue
            v = lim[d]
            if spec["type"] == "max" and (not _is_int(v) or v < 0):
                e.append("level %s dimension %s must be an integer >= 0" % (lv["name"], d))
            elif spec["type"] == "set":
                if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                    e.append("level %s dimension %s must be a list of strings" % (lv["name"], d))
                elif v != sorted(set(v)):
                    e.append("level %s dimension %s must be sorted with no duplicates" % (lv["name"], d))
    if len(set(names)) != len(names):
        e.append("level names must be unique")
    if not _nonempty_str(body["restoration_ceiling"]) or body["restoration_ceiling"] not in names:
        e.append("restoration_ceiling must name a level in the ladder")
    if e:
        return e

    # power order: for each adjacent pair, no declared dimension may gain power
    for a, b in zip(levels, levels[1:]):
        for d, spec in dims.items():
            va, vb = a["limits"][d], b["limits"][d]
            if spec["type"] == "max" and vb > va:
                e.append("dimension %s would increase between %s and %s (%d -> %d)" % (d, a["name"], b["name"], va, vb))
            if spec["type"] == "set" and not set(vb) <= set(va):
                e.append("dimension %s would gain members between %s and %s: %s" % (d, a["name"], b["name"], sorted(set(vb) - set(va))))
    return e


def policy_hash(body) -> str:
    try:
        return domain_hash("policy", canonical_bytes(body))
    except CanonicalError as ex:
        raise PolicyError("policy is not canonically serializable: %s" % ex) from None


class Limits(Mapping):
    """The only way enforcement code reads limits. Undeclared names raise; every read is reported to `reader`."""

    def __init__(self, values, declared, reader=None):
        self._v, self._declared, self._reader = values, frozenset(declared), reader

    def _check(self, name):
        if name not in self._declared:
            raise LimitAccessError("limit %r was never declared by the policy" % (name,))
        if self._reader is not None:
            self._reader(name)

    def __getitem__(self, name):
        self._check(name)
        v = self._v[name]
        return frozenset(v) if isinstance(v, list) else v

    def get(self, name, default=None):
        self._check(name)
        return self[name] if name in self._v else default

    def __iter__(self):
        return iter(sorted(self._declared))

    def __len__(self):
        return len(self._declared)


class Policy:
    def __init__(self, body):
        errors = validate_policy_body(body)
        if errors:
            raise PolicyError("; ".join(errors))
        self._body = copy.deepcopy(body)
        self._index = {lv["name"]: i for i, lv in enumerate(self._body["levels"])}
        self.policy_hash = policy_hash(self._body)

    @classmethod
    def from_body(cls, body) -> "Policy":
        return cls(body)

    @property
    def body(self):
        return copy.deepcopy(self._body)

    @property
    def policy_id(self):
        return self._body["policy_id"]

    @property
    def version(self):
        return self._body["version"]

    @property
    def level_names(self):
        return tuple(lv["name"] for lv in self._body["levels"])

    @property
    def dimensions(self):
        return copy.deepcopy(self._body["dimensions"])

    @property
    def per_action(self):
        return dict(self._body["per_action"])

    @property
    def restoration_ceiling(self):
        return self._body["restoration_ceiling"]

    def has_level(self, name):
        return name in self._index

    def index(self, name):
        try:
            return self._index[name]
        except KeyError:
            raise PolicyError("unknown level %r" % (name,)) from None

    def offset(self, name):
        return self._body["levels"][self.index(name)]["offset"]

    def limits(self, level, reader=None) -> Limits:
        lv = self._body["levels"][self.index(level)]
        return Limits(lv["limits"], self._body["dimensions"].keys(), reader)


def sign_policy(body, authority_key) -> dict:
    errors = validate_policy_body(body)
    if errors:
        raise PolicyError("refusing to sign an invalid policy: " + "; ".join(errors))
    h = policy_hash(body)
    return {"policy": copy.deepcopy(body), "policy_hash": h, "authority_key_id": authority_key.key_id,
            "signature": authority_key.sign("policy", bytes.fromhex(h))}


def verify_signed_policy(signed, authority_public: bytes) -> Policy:
    """Verify the Policy Authority's signature and return the policy. Raises PolicyError on any defect."""
    try:
        body, h, kid, sig = signed["policy"], signed["policy_hash"], signed["authority_key_id"], signed["signature"]
    except (TypeError, KeyError):
        raise PolicyError("malformed signed policy") from None
    if kid != key_id(authority_public):
        raise PolicyError("policy was not signed by the pinned Policy Authority key")
    if policy_hash(body) != h:
        raise PolicyError("policy hash does not match the policy content")
    if not verify_signature(authority_public, "policy", bytes.fromhex(h), sig):
        raise PolicyError("invalid Policy Authority signature")
    return Policy(body)
