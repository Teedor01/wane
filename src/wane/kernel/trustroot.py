import json

from .canonical import canonical_bytes
from .crypto import domain_hash, key_id
from .records import CHAIN_RULES

ROLES = ("policy_authority", "signer", "adapter", "witness", "observer", "approver", "provider_statement")
FORMAT = "wane-trust-root-1"


class TrustRootError(ValueError):
    pass


class TrustRoot:
    def __init__(self, roles: dict):
        self._roles = roles                    
        self._by_id = {v["key_id"]: r for r, v in roles.items()}
        self.hash = domain_hash("trust-root", canonical_bytes(roles))

    @classmethod
    def build(cls, pubs: dict) -> "TrustRoot":
        if set(pubs) != set(ROLES):
            raise TrustRootError("trust root must define exactly the roles %s (missing %s, unknown %s)" % (
                list(ROLES), sorted(set(ROLES) - set(pubs)), sorted(set(pubs) - set(ROLES))))
        roles = {}
        for r in ROLES:
            p = pubs[r]
            if not isinstance(p, (bytes, bytearray)) or len(p) != 32:
                raise TrustRootError("role %s needs a 32-byte Ed25519 public key" % r)
            roles[r] = {"key_id": key_id(bytes(p)), "public_key": bytes(p).hex()}
        ids = [v["key_id"] for v in roles.values()]
        if len(set(ids)) != len(ids):
            raise TrustRootError("a key may hold only one role (independence of roles)")
        return cls(roles)

    def to_json(self) -> str:
        return json.dumps({"format": FORMAT, "roles": self._roles, "trust_root_hash": self.hash}, indent=1, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "TrustRoot":
        try:
            d = json.loads(text)
            if d["format"] != FORMAT:
                raise TrustRootError("unknown trust root format")
            tr = cls.build({r: bytes.fromhex(v["public_key"]) for r, v in d["roles"].items()})
            claimed_ids = {r: v["key_id"] for r, v in d["roles"].items()}
        except (KeyError, ValueError, TypeError, AttributeError) as ex:
            raise TrustRootError("malformed trust root: %s" % ex) from None
        if d.get("trust_root_hash") != tr.hash or claimed_ids != {r: v["key_id"] for r, v in tr._roles.items()}:
            raise TrustRootError("trust root hash does not match its contents")
        return tr

    def public_key(self, role: str) -> bytes:
        try:
            return bytes.fromhex(self._roles[role]["public_key"])
        except KeyError:
            raise TrustRootError("unknown role %r" % role) from None

    def key_id_of(self, role: str) -> str:
        return self._roles[role]["key_id"]

    def role_of_key_id(self, kid):
        return self._by_id.get(kid)

    def resolve_key(self, kid):
        r = self._by_id.get(kid)
        return self.public_key(r) if r else None

    def chain_author_role(self, chain_id: str) -> str:
        try:
            return CHAIN_RULES[chain_id]["role"]
        except KeyError:
            raise TrustRootError("unknown chain %r" % chain_id) from None
