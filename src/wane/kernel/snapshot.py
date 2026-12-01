from .canonical import CanonicalError, canonical_bytes
from .crypto import domain_hash, key_id, verify_signature

FORMAT = "wane-provider-snapshot-1"
ENTRY_FIELDS = ("cursor", "idempotency_ref", "operation_id", "amount", "status", "time")
SNAP_FIELDS = ("format", "provider_id", "signing_key_id", "cursor", "entries", "created_time", "complete_through_cursor", "digest", "signature")


def _digest(snap) -> str:
    core = {k: snap[k] for k in SNAP_FIELDS if k not in ("digest", "signature")}
    return domain_hash("provider-snapshot", canonical_bytes(core))


def build_snapshot(provider_key, provider_id, entries, created_time, complete_through_cursor=None) -> dict:
    cursor = len(entries)
    snap = {"format": FORMAT, "provider_id": provider_id, "signing_key_id": provider_key.key_id, "cursor": cursor,
            "entries": [dict(e) for e in entries], "created_time": created_time,
            "complete_through_cursor": cursor if complete_through_cursor is None else complete_through_cursor}
    snap["digest"] = _digest(snap)
    snap["signature"] = provider_key.sign("provider-snapshot", bytes.fromhex(snap["digest"]))
    return snap


def verify_snapshot(snap, provider_public: bytes) -> list:
    """Return a list of error strings (empty means signature, digest and cursor continuity all check out)."""
    try:
        if not isinstance(snap, dict) or set(snap) != set(SNAP_FIELDS) or snap["format"] != FORMAT:
            return ["snapshot is malformed"]
        errors = []
        if snap["signing_key_id"] != key_id(provider_public):
            errors.append("snapshot is not signed by the pinned provider statement key")
        if _digest(snap) != snap["digest"]:
            errors.append("snapshot digest does not match its contents")
        elif not verify_signature(provider_public, "provider-snapshot", bytes.fromhex(snap["digest"]), snap["signature"]):
            errors.append("invalid provider signature")
        ents = snap["entries"]
        if not isinstance(ents, list) or snap["cursor"] != len(ents):
            errors.append("cursor does not equal the number of entries")
        else:
            for i, e in enumerate(ents, 1):
                if not isinstance(e, dict) or set(e) != set(ENTRY_FIELDS) or e["cursor"] != i:
                    errors.append("entry %d breaks cursor continuity or shape" % i)
                    break
        if type(snap["complete_through_cursor"]) is not int or not 0 <= snap["complete_through_cursor"] <= snap["cursor"]:
            errors.append("complete_through_cursor is out of range")
        return errors
    except (CanonicalError, KeyError, TypeError, ValueError):
        return ["snapshot is malformed"]
