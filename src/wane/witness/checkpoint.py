"""Trusted checkpoints (architecture section 6.5).

A checkpoint is saved OUTSIDE the witness host. It detects: rollback past the checkpoint, a different head at the checkpoint
sequence, and tampering with the checkpoint. It does NOT detect rollback to a state after the checkpoint, a rollback combined
with replacing the checkpoint, or rollback for a party that never kept a checkpoint (tests show each limit).
"""
import json
from pathlib import Path

from wane.witness.store import ack_message
from wane.kernel.crypto import verify_signature

FIELDS = ("chain_id", "seq", "head_hash", "witness_receive_time", "witness_key_id", "cosignature", "saved_time")


def make_checkpoint(view, chain_id, saved_time) -> dict:
    h = view.head(chain_id)
    if h["seq"] == 0:
        raise ValueError("an empty chain cannot be checkpointed")
    it = view.item(chain_id, h["seq"])
    ack = it["ack"]
    return {"chain_id": chain_id, "seq": h["seq"], "head_hash": h["record_hash"], "witness_receive_time": ack["witness_receive_time"],
            "witness_key_id": ack["witness_key_id"], "cosignature": ack["cosignature"], "saved_time": saved_time}


def _finding(code, detail):
    return {"code": code, "detail": detail}


def check_checkpoint(cp, view, witness_public: bytes) -> list:
    """Return findings (empty list means the witness is consistent with the checkpoint)."""
    try:
        if not isinstance(cp, dict) or set(cp) != set(FIELDS) or type(cp["seq"]) is not int or type(cp["witness_receive_time"]) is not int:
            return [_finding("CHECKPOINT_TAMPERED", "checkpoint is malformed")]
        msg = ack_message(cp["chain_id"], cp["seq"], cp["head_hash"], cp["witness_receive_time"], cp["witness_key_id"])
        if not verify_signature(witness_public, "witness-ack", msg, cp["cosignature"]):
            return [_finding("CHECKPOINT_TAMPERED", "witness cosignature on the checkpoint does not verify")]
    except Exception:
        return [_finding("CHECKPOINT_TAMPERED", "checkpoint is malformed")]
    findings = []
    head = view.head(cp["chain_id"])
    if head["seq"] < cp["seq"]:
        return [_finding("WITNESS_ROLLBACK", "witness holds %d records but the checkpoint was taken at %d" % (head["seq"], cp["seq"]))]
    it = view.item(cp["chain_id"], cp["seq"])
    if it is None or it["record"]["record_hash"] != cp["head_hash"]:
        findings.append(_finding("WITNESS_ROLLBACK", "the witness holds a different record at checkpoint sequence %d" % cp["seq"]))
    elif it["ack"]["witness_receive_time"] != cp["witness_receive_time"]:
        findings.append(_finding("WITNESS_ROLLBACK", "the recorded receive time differs from the checkpoint"))
    return findings


def save_checkpoint(path, cp):
    Path(path).write_text(json.dumps(cp, indent=1, sort_keys=True))


def load_checkpoint(path) -> dict:
    return json.loads(Path(path).read_text())
