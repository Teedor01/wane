"""Witness export (architecture 6.1 and 8.1): a file copy of the witness's history, readable by the verifier offline.

An export is a COPY, trusted only as far as each witness cosignature verifies. Every record in it carries the acknowledgement the
witness signed; the view below re-verifies each one (the verifier itself never calls verify_ack, so this is where the check lives,
exactly as it lives in the live clients). An export cannot show freshness, and it cannot show rollback by itself: only a trusted
checkpoint held outside the witness host can (architecture 6.5). The tests keep that blind spot visible on purpose.
"""
import json
from pathlib import Path

from wane.kernel.canonical import CanonicalError
from wane.kernel.records import CHAIN_RULES, CORE_FIELDS, GENESIS, compute_record_hash
from wane.witness.errors import WitnessUnavailable
from wane.witness.store import verify_ack

EXPORT_FORMAT = "wane-witness-export-1"


class ExportError(ValueError):
    """The export file is not a well-formed witness export (nothing in it is used)."""


def export_witness(view, exported_time: int, chain_ids=tuple(CHAIN_RULES)) -> dict:
    """Read every chain through a witness view (live client or store client) into an export document."""
    chains = {}
    for cid in chain_ids:
        head = view.head(cid)
        items, nxt = [], 1
        while nxt <= head["seq"]:
            got = view.items(cid, nxt, 100)
            if not got:
                break
            items.extend(got)
            nxt = got[-1]["record"]["seq"] + 1
        chains[cid] = items
    return {"format": EXPORT_FORMAT, "exported_time": exported_time, "chains": chains}


def save_export(path, export: dict):
    Path(path).write_text(json.dumps(export, indent=1, sort_keys=True))


def load_export(path) -> dict:
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError) as ex:
        raise ExportError("cannot read witness export %s: %s" % (path, ex)) from None


class ExportedWitnessView:
    """Same read contract as LocalWitnessClient (head, item, items); raises WitnessUnavailable on any invalid acknowledgement."""

    def __init__(self, export, witness_public: bytes):
        if not isinstance(export, dict) or export.get("format") != EXPORT_FORMAT:
            raise ExportError("not a %s document" % EXPORT_FORMAT)
        t = export.get("exported_time")
        if type(t) is not int:
            raise ExportError("exported_time must be an integer")
        chains = export.get("chains")
        if not isinstance(chains, dict) or not all(isinstance(v, list) for v in chains.values()):
            raise ExportError("chains must map each chain id to a list of items")
        self._pub = witness_public
        self._chains = chains
        self.exported_time = t
        self._ok = {}

    def _checked(self, cid):
        """The chain's items, each with a verified acknowledgement for exactly that record, in strictly increasing seq order."""
        if cid in self._ok:
            return self._ok[cid]
        out, last = [], 0
        for it in self._chains.get(cid, []):
            rec = it.get("record") if isinstance(it, dict) else None
            ack = it.get("ack") if isinstance(it, dict) else None
            if not isinstance(rec, dict) or rec.get("chain_id") != cid or type(rec.get("seq")) is not int or rec["seq"] <= last:
                raise WitnessUnavailable("witness export holds a malformed or out-of-order item on chain %s" % cid)
            try:
                intact = compute_record_hash({k: rec[k] for k in CORE_FIELDS}) == rec.get("record_hash")
            except (KeyError, TypeError, CanonicalError):
                intact = False
            if not intact:
                raise WitnessUnavailable("witness export holds a record on chain %s seq %s whose content does not match its hash" % (cid, rec["seq"]))
            if not verify_ack(ack, self._pub, rec):
                raise WitnessUnavailable("witness export holds an invalid acknowledgement on chain %s seq %s" % (cid, rec["seq"]))
            out.append({"record": rec, "ack": ack})
            last = rec["seq"]
        self._ok[cid] = out
        return out

    def head(self, cid):
        items = self._checked(cid)
        if not items:
            return {"chain_id": cid, "seq": 0, "record_hash": GENESIS, "ack": None}
        last = items[-1]
        return {"chain_id": cid, "seq": last["record"]["seq"], "record_hash": last["record"]["record_hash"], "ack": last["ack"]}

    def item(self, cid, seq):
        return next((it for it in self._checked(cid) if it["record"]["seq"] == seq), None)

    def items(self, cid, from_seq=1, limit=100):
        return [it for it in self._checked(cid) if it["record"]["seq"] >= max(1, from_seq)][:max(1, min(limit, 1000))]
