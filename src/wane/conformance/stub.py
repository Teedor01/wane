from pathlib import Path

from wane.conformance.contract import MANIFEST_FORMAT, AdapterRun
from wane.evidence.bundle import write_bundle
from wane.kernel.crypto import SigningKey
from wane.kernel.evaluator import level_due
from wane.kernel.policy import Policy, sign_policy
from wane.kernel.records import CHAIN_RULES, GENESIS, build_record, record_ref
from wane.kernel.snapshot import build_snapshot
from wane.kernel.trustroot import ROLES, TrustRoot
from wane.witness.client import LocalWitnessClient
from wane.witness.export import export_witness
from wane.witness.store import WitnessConfig, WitnessStore
from wane.witness.writer import ChainWriter

ROLE_OF = {"transitions": "signer", "adapter": "adapter", "observations": "observer"}
DEFECTS = ("adapter_signed_observation", "tamper", "no_witness", "manifest_missing_kind", "manifest_no_source", "dishonest_unavailable",
           "no_claims_declared", "unrecorded_accept")

POLICY = {
    "policy_id": "stub", "version": 1, "monetary_unit": "USD-cents", "time_unit": "seconds", "anchor": {"kind": "registration"},
    "dimensions": {"spend_cap": {"type": "max", "applies_to": "amount"}, "actions": {"type": "set", "applies_to": "action_class"}},
    "levels": [{"name": "L0", "offset": 0, "limits": {"spend_cap": 50000, "actions": ["charge", "refund"]}},
               {"name": "L1", "offset": 100, "limits": {"spend_cap": 10000, "actions": ["charge"]}},
               {"name": "L2", "offset": 200, "limits": {"spend_cap": 0, "actions": []}}],
    "restoration_ceiling": "L0", "per_action": {"min_amount": 1},
}


class StubAdapter:
    name = "stub"
    module_prefixes = ("wane.conformance.stub",)

    def __init__(self, defect=None):
        if defect is not None and defect not in DEFECTS:
            raise ValueError("unknown defect %r" % defect)
        self.defect = defect

    def _manifest(self):
        claims = [{"kind": "tether.decision", "independent_source": "provider_ledger", "description": "accepted requests the stub performed"}]
        if self.defect == "no_claims_declared":
            claims = []
        elif self.defect == "manifest_missing_kind":
            claims = [{"kind": "stub.other", "independent_source": None, "description": "something else"}]
        elif self.defect == "manifest_no_source":
            claims[0]["independent_source"] = None
        return {"format": MANIFEST_FORMAT, "claims": claims}

    def run(self, mode, workdir) -> AdapterRun:
        d = self.defect
        keys = {r: SigningKey.generate() for r in ROLES}
        trust = TrustRoot.build({r: k.public_bytes() for r, k in keys.items()})
        policy = Policy.from_body(POLICY)
        t = [1000]
        store = WitnessStore(":memory:", trust, keys["witness"], WitnessConfig(min_free_bytes=0, rate_limit_per_window=10**9),
                             clock=lambda: t[0], free_bytes=lambda: 10**12)
        client = LocalWitnessClient(store)
        writers = {c: ChainWriter(":memory:", c, keys[ROLE_OF[c]], trust.resolve_key) for c in CHAIN_RULES}

        def append(chain, kind, body, at):
            t[0] = at
            return writers[chain].append_witnessed(kind, body, at, client, chain)[0]

        append("transitions", "register", {"capability_id": "cap-1", "policy_hash": policy.policy_hash, "anchor": 1000, "run_id": "stub-run"}, 1000)
        ledger, decisions = [], []
        for i, amount in enumerate((100, 200), 1):
            at, ref = 1000 + 10 * i, "idem-%d" % i
            dec = append("adapter", "request_decision", {
                "capability_id": "cap-1", "action_id": "act-%d" % i, "amount": amount, "action_class": "charge", "decision": "accept",
                "request_nonce": "rn-%d" % i, "effective_time": at, "idempotency_ref": ref, "policy_level": level_due(policy, 1000, at),
                "agent_key_id": "k_agent", "grant_id": "g-1", "clock_mark": at, "reasons": []}, at)
            ledger.append({"cursor": len(ledger) + 1, "idempotency_ref": ref, "operation_id": "op-%d" % i, "amount": amount, "status": "committed", "time": at + 1})
            append("adapter", "provider_result", {"action_id": "act-%d" % i, "idempotency_ref": ref, "provider_operation_id": "op-%d" % i,
                                                  "result_state": "committed", "amount": amount, "provider_cursor": len(ledger)}, at + 1)
            decisions.append(dec)
        if d == "unrecorded_accept":                                         # a charge in the provider ledger with no witnessed request
            ledger.append({"cursor": len(ledger) + 1, "idempotency_ref": "idem-ghost", "operation_id": "op-ghost", "amount": 5, "status": "committed", "time": 1050})
        snap = build_snapshot(keys["provider_statement"], "stub-provider", ledger, 1040)

        def observation_body(dec):
            return {"claim_ref": record_ref(dec), "observer_id": None, "source_type": "provider_ledger", "source_id": "stub-provider",
                    "snapshot_cursor": len(ledger), "window": {"start": 1000, "end": 1041}, "verdict": "CORROBORATED",
                    "scope": "provider ledger entry for this idempotency reference",
                    "proves": "the stub provider ledger holds an entry for this reference with this amount",
                    "does_not_prove": "that no other credential was used", "input_digest": snap["digest"]}

        observed = mode == "observer_enabled" or d == "dishonest_unavailable"
        forged = []
        if observed and d == "adapter_signed_observation":
            body = observation_body(decisions[0]) | {"observer_id": keys["adapter"].key_id}
            forged = [build_record(keys["adapter"], "observations", 1, GENESIS, "observation", body, 1042)]
        elif observed:
            for k, dec in enumerate(decisions):
                append("observations", "observation", observation_body(dec) | {"observer_id": keys["observer"].key_id}, 1042 + k)

        chains = {c: w.records() for c, w in writers.items()}
        chains["observations"] = chains["observations"] + forged
        if d == "tamper":
            chains["adapter"][0]["body"]["amount"] += 1
        workdir = Path(workdir)
        bundle = write_bundle(workdir / "bundle", run_id="stub-run", signed_policy=sign_policy(POLICY, keys["policy_authority"]), local_chains=chains,
                              witness_export=None if d == "no_witness" else export_witness(client, exported_time=1100), snapshots=[snap],
                              observer_expected=mode == "observer_enabled", created_time=1100)
        return AdapterRun(trust_root=trust, bundle_dir=bundle, claims_manifest=self._manifest())
