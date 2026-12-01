import time

from wane.kernel.records import record_ref, verify_chain
from wane.kernel.snapshot import verify_snapshot
from wane.tether.provider import ProviderError
from wane.tether.provider_service import ProviderUnavailable
from wane.verifier.reconcile import ACCEPTED_NO_CHARGE, MATCHED, MISMATCHED, PENDING, reconcile
from wane.witness.errors import WitnessRefused, WitnessUnavailable
from wane.witness.writer import ForkSuspected, WriterBlocked

VERDICT = {MATCHED: "CORROBORATED", MISMATCHED: "CONTRADICTED", ACCEPTED_NO_CHARGE: "CONTRADICTED", PENDING: "INCONCLUSIVE"}
DOES_NOT_PROVE = ("that the mock provider is itself honest or complete beyond its signed snapshot, that no other credential or provider "
                  "exists, or anything about a real payment system")


class LedgerObserver:
    def __init__(self, *, trust, observer_key, observations_writer, witness, provider, clock=None, completion_window=0, submitter="observations"):
        self._trust, self._key, self._w, self._witness, self._provider = trust, observer_key, observations_writer, witness, provider
        self._clock, self._window, self._submitter = clock or (lambda: int(time.time())), completion_window, submitter

    def _chain(self, chain_id):
        head = self._witness.head(chain_id)
        out, nxt = [], 1
        while nxt <= head["seq"]:
            got = self._witness.items(chain_id, nxt, 100)
            if not got:
                break
            out.extend(it["record"] for it in got)
            nxt = got[-1]["record"]["seq"] + 1
        if len(out) != head["seq"] or verify_chain(out, self._trust.resolve_key, self._trust.role_of_key_id):
            raise WitnessUnavailable("the witnessed %s chain is incomplete or does not verify" % chain_id)
        return out

    def observe_once(self) -> dict:
        res = {"status": None, "snapshot": None, "observations": [], "unattributed": [], "states": {}}
        try:
            snap = self._provider.snapshot()
        except (ProviderUnavailable, ProviderError) as ex:
            res["status"] = "provider_unavailable"
            res["detail"] = str(ex)
            return res
        errs = verify_snapshot(snap, self._trust.public_key("provider_statement"))
        if errs:
            res.update(status="snapshot_invalid", detail="; ".join(errs))
            return res
        res["snapshot"] = snap
        try:
            adapter, existing = self._chain("adapter"), self._chain("observations")
        except (WitnessUnavailable, WitnessRefused) as ex:
            res.update(status="witness_unavailable", detail=str(ex))
            return res
        decisions = [{"ref": record_ref(r), "body": r["body"], "rec": r} for r in adapter if r["kind"] == "request_decision"]
        states, unattributed = reconcile([{"ref": d["ref"], "body": d["body"]} for d in decisions], snap, self._window)
        res["unattributed"], res["states"] = unattributed, states
        latest = {}
        for o in existing:
            b = o["body"]
            latest[(b["claim_ref"]["chain_id"], b["claim_ref"]["seq"], b["claim_ref"]["record_hash"])] = b["verdict"]
        try:
            for d in decisions:
                key = (d["ref"]["chain_id"], d["ref"]["seq"], d["ref"]["record_hash"])
                state, detail = states[key]
                verdict = VERDICT[state]
                if latest.get(key) == verdict:
                    continue
                refused = d["body"]["decision"] == "refuse"
                body = {"claim_ref": d["ref"], "observer_id": self._key.key_id, "source_type": "provider_ledger", "source_id": snap["provider_id"],
                        "snapshot_cursor": snap["cursor"], "window": {"start": min(d["body"]["effective_time"], snap["created_time"]), "end": snap["created_time"]},
                        "verdict": verdict,
                        "scope": "signed mock-provider ledger snapshot through cursor %d (complete_through_cursor %d)" % (snap["cursor"], snap["complete_through_cursor"]),
                        "proves": ("%s: %s" % (state, detail)) + ("" if not refused else " (refusal: no provider entry exists for this reference in that snapshot)"),
                        "does_not_prove": DOES_NOT_PROVE, "input_digest": snap["digest"]}
                rec, _ = self._w.append_witnessed("observation", body, self._clock(), self._witness, self._submitter)
                res["observations"].append(rec["seq"])
        except (WitnessUnavailable, WitnessRefused, WriterBlocked) as ex:
            res.update(status="witness_unavailable", detail=str(ex))
            return res
        except ForkSuspected as ex:
            res.update(status="fork_suspected", detail=str(ex))
            return res
        res["status"] = "observed"
        return res
