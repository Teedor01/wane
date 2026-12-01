import re

from .canonical import CanonicalError, canonical_bytes
from .crypto import domain_hash, key_id, verify_signature

GENESIS = "0" * 64
MAX_RECORD_BYTES = 64 * 1024
FIELDS = ("chain_id", "seq", "prev_hash", "kind", "body", "author_key_id", "author_time", "record_hash", "signature")
CORE_FIELDS = ("chain_id", "seq", "prev_hash", "kind", "body", "author_key_id", "author_time")

CHAIN_RULES = {
    "transitions": {"role": "signer", "kinds": {"register", "decay_transition", "approval", "restoration", "revocation_snapshot"}},
    "adapter": {"role": "adapter", "kinds": {"request_decision", "provider_result"}},
    "observations": {"role": "observer", "kinds": {"observation"}},
}


class RecordError(ValueError):
    pass


_HEX64, _HEX128 = re.compile(r"^[0-9a-f]{64}$"), re.compile(r"^[0-9a-f]{128}$")


def _s(v): return isinstance(v, str) and v != ""
def _i(v): return type(v) is int
def _h64(v): return isinstance(v, str) and bool(_HEX64.match(v))
def _h128(v): return isinstance(v, str) and bool(_HEX128.match(v))
def _ls(v): return isinstance(v, list) and all(isinstance(x, str) for x in v)
def _ref(v): return isinstance(v, dict) and set(v) == {"chain_id", "seq", "record_hash"} and _s(v["chain_id"]) and _i(v["seq"]) and v["seq"] >= 1 and _h64(v["record_hash"])
def _win(v): return isinstance(v, dict) and set(v) == {"start", "end"} and _i(v["start"]) and _i(v["end"]) and v["start"] <= v["end"]
def _enum(*opts): return lambda v: isinstance(v, str) and v in opts
def _s_or_none(v): return v is None or _s(v)


BODY_SCHEMAS = {
    "register": {"capability_id": _s, "policy_hash": _h64, "anchor": _i, "run_id": _s},
    "decay_transition": {"capability_id": _s, "from_level": _s, "to_level": _s, "due_time": _i, "effective_time": _i},
    "approval": {"capability_id": _s, "target_level": _s, "scope": _s, "expiry": _i, "approver_id": _s, "evidence_digest": _h64,
                 "nonce": _s, "approver_signature": _h128},
    "restoration": {"capability_id": _s, "from_level": _s, "target_level": _s, "approval_ref": _ref, "effective_time": _i},
    "request_decision": {"capability_id": _s, "action_id": _s, "amount": _i, "action_class": _s, "decision": _enum("accept", "refuse"),
                         "request_nonce": _s, "effective_time": _i, "idempotency_ref": _s, "policy_level": _s, "agent_key_id": _s,
                         "grant_id": _s, "clock_mark": _i, "reasons": _ls},
    "provider_result": {"action_id": _s, "idempotency_ref": _s, "provider_operation_id": _s_or_none,
                        "result_state": _enum("committed", "failed"), "amount": _i, "provider_cursor": _i},
    "revocation_snapshot": {"issuer": _s, "version": _i, "issued_time": _i, "staleness_bound": _i, "revoked_grants": _ls, "digest": _h64},
    "observation": {"claim_ref": _ref, "observer_id": _s, "source_type": _s, "source_id": _s, "snapshot_cursor": _i, "window": _win,
                    "verdict": _enum("CORROBORATED", "CONTRADICTED", "INCONCLUSIVE"), "scope": _s, "proves": _s, "does_not_prove": _s,
                    "input_digest": _h64},
}


def validate_body(kind, body) -> list:
    schema = BODY_SCHEMAS.get(kind)
    if schema is None:
        return ["unknown record kind %r" % (kind,)]
    if not isinstance(body, dict):
        return ["body must be an object"]
    errors = []
    for f in sorted(set(schema) - set(body)):
        errors.append("body is missing field %s" % f)
    for f in sorted(set(body) - set(schema)):
        errors.append("body has unexpected field %s" % f)
    for f, check in schema.items():
        if f in body and not check(body[f]):
            errors.append("body field %s has an invalid value" % f)
    return errors


def signature_context(chain_id: str) -> str:
    return "record/" + chain_id


def _core(rec):
    return {k: rec[k] for k in CORE_FIELDS}


def compute_record_hash(core) -> str:
    return domain_hash("record-hash", canonical_bytes(core))


def build_record(key, chain_id, seq, prev_hash, kind, body, author_time) -> dict:
    rule = CHAIN_RULES.get(chain_id)
    if rule is None:
        raise RecordError("unknown chain %r" % (chain_id,))
    if kind not in rule["kinds"]:
        raise RecordError("kind %r is not allowed on chain %r" % (kind, chain_id))
    if type(seq) is not int or seq < 1:
        raise RecordError("seq must be an integer >= 1")
    if not _h64(prev_hash):
        raise RecordError("prev_hash must be 64 lowercase hex characters")
    if type(author_time) is not int:
        raise RecordError("author_time must be an integer")
    errors = validate_body(kind, body)
    if errors:
        raise RecordError("; ".join(errors))
    core = {"chain_id": chain_id, "seq": seq, "prev_hash": prev_hash, "kind": kind, "body": body, "author_key_id": key.key_id,
            "author_time": author_time}
    try:
        h = compute_record_hash(core)
    except CanonicalError as ex:
        raise RecordError(str(ex)) from None
    rec = dict(core, record_hash=h, signature=key.sign(signature_context(chain_id), bytes.fromhex(h)))
    if len(canonical_bytes(rec)) > MAX_RECORD_BYTES:
        raise RecordError("record exceeds the %d byte limit" % MAX_RECORD_BYTES)
    return rec


def verify_record(rec, public_key: bytes) -> list:
    """Structural, hash and signature checks for one record. Returns error strings; never raises on junk input."""
    if not isinstance(rec, dict) or set(rec) != set(FIELDS):
        return ["record must have exactly the fields %s" % (FIELDS,)]
    errors = []
    rule = CHAIN_RULES.get(rec["chain_id"])
    if rule is None:
        return ["unknown chain %r" % (rec["chain_id"],)]
    if rec["kind"] not in rule["kinds"]:
        errors.append("kind %r is not allowed on chain %r" % (rec["kind"], rec["chain_id"]))
    if type(rec["seq"]) is not int or rec["seq"] < 1:
        errors.append("seq must be an integer >= 1")
    if not _h64(rec["prev_hash"]):
        errors.append("prev_hash is malformed")
    if type(rec["author_time"]) is not int:
        errors.append("author_time must be an integer")
    errors += validate_body(rec["kind"], rec["body"])
    try:
        if len(canonical_bytes(rec)) > MAX_RECORD_BYTES:
            errors.append("record exceeds the size limit")
        expected = compute_record_hash(_core(rec))
    except (CanonicalError, TypeError, ValueError) as ex:
        return errors + ["record is not canonically serializable: %s" % ex]
    if rec["record_hash"] != expected:
        errors.append("record_hash does not match the record content")
    if rec["author_key_id"] != key_id(public_key):
        errors.append("author_key_id does not match the verifying key")
    if not _h64(rec["record_hash"]) or not verify_signature(public_key, signature_context(rec["chain_id"]),
                                                            bytes.fromhex(rec["record_hash"]), rec["signature"]):
        errors.append("invalid signature")
    return errors


def verify_chain(records, resolve_key, role_of_key_id=None) -> list:
    """Verify sequence, links, per-record validity and (optionally) the author's role for a whole chain."""
    errors, prev, chain_id = [], GENESIS, None
    for i, rec in enumerate(records):
        expected_seq = i + 1
        if not isinstance(rec, dict) or "seq" not in rec:
            errors.append("record %d is malformed" % expected_seq)
            continue
        chain_id = chain_id or rec.get("chain_id")
        if rec.get("chain_id") != chain_id:
            errors.append("record at position %d belongs to another chain" % expected_seq)
        if rec["seq"] != expected_seq:
            errors.append("seq %r found where %d was expected" % (rec["seq"], expected_seq))
        if rec.get("prev_hash") != prev:
            errors.append("prev_hash at seq %r does not link to the previous record%s" % (rec.get("seq"), " (genesis expected)" if i == 0 else ""))
        pub = resolve_key(rec.get("author_key_id"))
        if pub is None:
            errors.append("unknown author key at seq %r" % rec.get("seq"))
        else:
            errors += ["seq %r: %s" % (rec.get("seq"), e) for e in verify_record(rec, pub)]
            if role_of_key_id is not None and chain_id in CHAIN_RULES and role_of_key_id(rec["author_key_id"]) != CHAIN_RULES[chain_id]["role"]:
                errors.append("seq %r: author key does not hold the %s role" % (rec.get("seq"), CHAIN_RULES[chain_id]["role"]))
        prev = rec.get("record_hash", prev)
    return errors


def record_ref(rec) -> dict:
    return {"chain_id": rec["chain_id"], "seq": rec["seq"], "record_hash": rec["record_hash"]}
