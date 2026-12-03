"""Reconcile witnessed request decisions against a signed, cursor-continuous provider snapshot (architecture section 7.6).

Shared by the verifier and by observers. A missing entry in an incomplete snapshot is never treated as proof of no charge.
"""
MATCHED, ACCEPTED_NO_CHARGE, UNATTRIBUTED_CHARGE, MISMATCHED, PENDING = "MATCHED", "ACCEPTED_NO_CHARGE", "UNATTRIBUTED_CHARGE", "MISMATCHED", "PENDING"


def reconcile(decisions, snap, completion_window=0):
    """decisions: list of request_decision bodies plus their record refs: [{'ref':..., 'body':...}].

    Returns ({decision_ref_key: (state, detail)}, [unattributed entries]).
    """
    by_ref = {e["idempotency_ref"]: e for e in snap["entries"]}
    complete = snap["complete_through_cursor"] == snap["cursor"]
    out, attributed = {}, set()
    for d in decisions:
        b, key = d["body"], (d["ref"]["chain_id"], d["ref"]["seq"], d["ref"]["record_hash"])
        entry = by_ref.get(b["idempotency_ref"])
        if entry is not None:
            attributed.add(b["idempotency_ref"])
        if b["decision"] == "accept":
            if entry is not None:
                if entry["status"] == "pending":
                    out[key] = (PENDING, "provider entry %d is still pending" % entry["cursor"])
                elif entry["amount"] == b["amount"] and entry["status"] == "committed":
                    out[key] = (MATCHED, "provider ledger entry %d agrees on reference and amount" % entry["cursor"])
                else:
                    out[key] = (MISMATCHED, "provider entry %d has amount %d and status %s; the accepted request was for %d" % (
                        entry["cursor"], entry["amount"], entry["status"], b["amount"]))
            elif complete and snap["created_time"] >= b["effective_time"] + completion_window:
                out[key] = (ACCEPTED_NO_CHARGE, "no provider entry in a snapshot complete through cursor %d" % snap["cursor"])
            else:
                out[key] = (PENDING, "snapshot is not yet complete for this request")
        else:
            if entry is not None:
                out[key] = (MISMATCHED, "provider entry %d charges %d for a request the enforcement point recorded as refused" % (
                    entry["cursor"], entry["amount"]))
            elif complete:
                out[key] = (MATCHED, "no provider entry for this refused request in a snapshot complete through cursor %d" % snap["cursor"])
            else:
                out[key] = (PENDING, "snapshot is incomplete; absence is not proof of no charge")
    unattributed = [e for e in snap["entries"] if e["idempotency_ref"] not in attributed]
    return out, unattributed
