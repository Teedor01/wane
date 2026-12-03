"""A real Tether world for tests: real keys, file-backed witness, chain writers, provider and enforcement point. Only the clock is fake."""
import copy

from wane.evidence.bundle import write_bundle
from wane.kernel.crypto import SigningKey
from wane.kernel.policy import Policy, sign_policy
from wane.kernel.records import CHAIN_RULES
from wane.kernel.trustroot import ROLES, TrustRoot
from wane.tether.ep import TetherEP
from wane.tether.grants import issue_grant
from wane.tether.proof import make_proof
from wane.tether.observer import LedgerObserver
from wane.tether.provider import LocalProviderClient, LocalSnapshotClient, MockProvider
from wane.witness.client import LocalWitnessClient
from wane.witness.errors import WitnessUnavailable
from wane.witness.export import export_witness
from wane.witness.store import WitnessConfig, WitnessStore
from wane.witness.writer import ChainWriter

AUD = "tether-ep"
W, R = "write-credential-0123456789", "read-credential-0123456789a"
POLICY = {
    "policy_id": "tether-test", "version": 1, "monetary_unit": "USD-cents", "time_unit": "seconds", "anchor": {"kind": "registration"},
    "dimensions": {"spend_cap": {"type": "max", "applies_to": "amount"}, "actions": {"type": "set", "applies_to": "action_class"}},
    "levels": [{"name": "L0", "offset": 0, "limits": {"spend_cap": 50000, "actions": ["charge", "refund"]}},
               {"name": "L1", "offset": 100, "limits": {"spend_cap": 10000, "actions": ["charge"]}},
               {"name": "L2", "offset": 200, "limits": {"spend_cap": 0, "actions": []}}],
    "restoration_ceiling": "L0", "per_action": {"min_amount": 1},
}


class FlakyWitness:
    """Wraps a witness client; `down=True` makes every call raise WitnessUnavailable. Records the order of submits."""
    def __init__(self, inner):
        self.inner, self.down, self.submit_down = inner, False, False

    def _chk(self):
        if self.down:
            raise WitnessUnavailable("witness is down (test)")

    def head(self, c):
        self._chk()
        return self.inner.head(c)

    def submit(self, rec, who):
        self._chk()
        if self.submit_down:
            raise WitnessUnavailable("witness cannot accept submissions (test)")
        return self.inner.submit(rec, who)

    def items(self, c, f=1, limit=100):
        self._chk()
        return self.inner.items(c, f, limit)

    def item(self, c, s):
        self._chk()
        return self.inner.item(c, s)


class SpyProvider:
    """Wraps the provider client and records, at the moment of each charge, how many adapter records the witness already held."""
    def __init__(self, inner, witness_inner):
        self.inner, self.w, self.log = inner, witness_inner, []

    def charge(self, ref, amount):
        self.log.append(("charge", ref, amount, self.w.head("adapter")["seq"]))
        return self.inner.charge(ref, amount)

    def lookup(self, ref):
        return self.inner.lookup(ref)


class World:
    def __init__(self, tmp_path, policy_body=None):
        self.tmp = tmp_path
        self.keys = {r: SigningKey.generate() for r in ROLES}
        self.trust = TrustRoot.build({r: k.public_bytes() for r, k in self.keys.items()})
        self.body = copy.deepcopy(policy_body or POLICY)
        self.signed_policy, self.policy = sign_policy(self.body, self.keys["policy_authority"]), Policy.from_body(self.body)
        self.t = [1000]
        self.store = WitnessStore(str(tmp_path / "witness.sqlite"), self.trust, self.keys["witness"], WitnessConfig(min_free_bytes=0, rate_limit_per_window=10**9),
                                  clock=lambda: self.t[0], free_bytes=lambda: 10**12)
        self.client = LocalWitnessClient(self.store)
        self.witness = FlakyWitness(self.client)
        self.provider = MockProvider(str(tmp_path / "provider.sqlite"), self.keys["provider_statement"], write_credential=W, read_credential=R,
                                     clock=lambda: self.t[0])
        self.spy = SpyProvider(LocalProviderClient(self.provider, W), self.client)
        self.tw = ChainWriter(str(tmp_path / "transitions.sqlite"), "transitions", self.keys["signer"], self.trust.resolve_key)
        self.agent = SigningKey.generate()
        self.n = 0
        self.register()

    def register(self, cap="cap-1", anchor=1000):
        self.t[0] = max(self.t[0], anchor)
        self.tw.append_witnessed("register", {"capability_id": cap, "policy_hash": self.policy.policy_hash, "anchor": anchor, "run_id": "run-1"},
                                 self.t[0], self.client, "transitions")

    def writer(self):
        return ChainWriter(str(self.tmp / "adapter.sqlite"), "adapter", self.keys["adapter"], self.trust.resolve_key)

    def make_ep(self, state="ep-state.sqlite", provider=None, writer=None, **kw):
        return TetherEP(trust=self.trust, policy=self.policy, audience=AUD, grant_issuer_public=self.keys["signer"].public_bytes(),
                        adapter_writer=writer or self.writer(), witness=self.witness, provider=provider or self.spy, state_path=str(self.tmp / state),
                        clock=lambda: self.t[0], **kw)

    def grant(self, cap="cap-1", exp=10**6, aud=AUD, policy_hash=None, subject=None, grant_id="g-1", issued_at=1000):
        return issue_grant(self.keys["signer"], issuer_id="signer", audience=aud, subject=subject or self.agent.key_id, grant_id=grant_id,
                           capability_id=cap, policy_hash=policy_hash or self.policy.policy_hash, run_id="run-1", issued_at=issued_at, expires_at=exp)

    def request(self, ep, *, amount=500, cls="charge", nonce=None, request_id=None, at=None, token=None, method="POST", path="/v1/request",
                sign_method=None, sign_path=None, agent=None):
        """Builds a correctly signed request and sends it. Returns (response, token, proof)."""
        import jwt
        self.n += 1
        if at is not None:
            self.t[0] = at
        token = token or self.grant()
        claims = jwt.decode(token, options={"verify_signature": False})        # a test client may deliberately send a grant the EP must reject
        proof = make_proof(agent or self.agent, token, claims, AUD, method=sign_method or method, path=sign_path or path, action_class=cls,
                           amount=amount, nonce=nonce or "n-%d" % self.n, issued_at=self.t[0], request_id=request_id or "req-%d" % self.n)
        return ep.handle(token, proof, method=method, path=path), token, proof

    def chains(self):
        return {c: [it["record"] for it in self.client.items(c, 1, 1000)] for c in CHAIN_RULES}

    def local_chains(self):
        w = {"adapter": self.writer(), "transitions": self.tw}
        return {c: (w[c].records() if c in w else []) for c in CHAIN_RULES}

    def bundle(self, name="bundle", snapshots=()):
        return write_bundle(self.tmp / name, run_id="run-1", signed_policy=self.signed_policy, local_chains=self.local_chains(),
                            witness_export=export_witness(self.client, exported_time=self.t[0]), snapshots=list(snapshots), created_time=self.t[0])

    def ledger(self):
        return self.provider.snapshot(R)["entries"]

    # ---- observer
    def observer_writer(self):
        return ChainWriter(str(self.tmp / "observations.sqlite"), "observations", self.keys["observer"], self.trust.resolve_key)

    def make_observer(self, provider=None, witness=None, **kw):
        return LedgerObserver(trust=self.trust, observer_key=self.keys["observer"], observations_writer=self.observer_writer(),
                              witness=witness or self.witness, provider=provider or LocalSnapshotClient(self.provider, R), clock=lambda: self.t[0], **kw)

    def local_chains_all(self):
        out = self.local_chains()
        out["observations"] = self.observer_writer().records()
        return out

    def bundle_all(self, snapshot=None, name="bundle", **kw):
        snaps = [snapshot] if snapshot else []
        return write_bundle(self.tmp / name, run_id="run-1", signed_policy=self.signed_policy, local_chains=self.local_chains_all(),
                            witness_export=export_witness(self.client, exported_time=self.t[0]), snapshots=snaps, created_time=self.t[0], **kw)
