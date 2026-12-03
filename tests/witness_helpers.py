"""Test scaffolding for witness-related tests."""
from dataclasses import dataclass

from helpers import CHAIN_OF, sample_body
from wane.kernel.crypto import SigningKey
from wane.kernel.records import GENESIS, build_record
from wane.kernel.trustroot import ROLES, TrustRoot
from wane.witness.store import WitnessConfig, WitnessStore


@dataclass
class Env:
    keys: dict
    trust: TrustRoot
    witness_key: SigningKey
    store: WitnessStore
    path: str
    clock: list          # [now] mutable so tests can move time


def make_env(tmp_path, **cfg):
    keys = {r: SigningKey.generate() for r in ROLES}
    trust = TrustRoot.build({r: k.public_bytes() for r, k in keys.items()})
    clock = [1000]
    defaults = dict(min_free_bytes=0)
    defaults.update(cfg)
    path = str(tmp_path / "witness.sqlite")
    store = WitnessStore(path, trust, keys["witness"], WitnessConfig(**defaults), clock=lambda: clock[0], free_bytes=lambda: 10**12)
    return Env(keys, trust, keys["witness"], store, path, clock)


ROLE_OF_CHAIN = {"transitions": "signer", "adapter": "adapter", "observations": "observer"}
KIND_OF_CHAIN = {"transitions": "register", "adapter": "request_decision", "observations": "observation"}


def make_chain(env, chain, n, role_key=None, tag=""):
    """n valid records for `chain`, correctly linked and signed by the chain's authorized role."""
    key = role_key or env.keys[ROLE_OF_CHAIN[chain]]
    kind = KIND_OF_CHAIN[chain]
    recs, prev = [], GENESIS
    for i in range(1, n + 1):
        body = dict(sample_body(kind))
        for f in ("capability_id", "action_id", "request_nonce", "idempotency_ref"):
            if f in body:
                body[f] = "%s%s-%d" % (f, tag, i)
        r = build_record(key, chain, i, prev, kind, body, 1000 + i)
        recs.append(r); prev = r["record_hash"]
    return recs
