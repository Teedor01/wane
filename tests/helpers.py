"""Shared test fixtures. Everything here is test scaffolding, not part of the system under test."""
import copy

from wane.kernel.crypto import SigningKey


def sample_policy_body():
    return {
        "policy_id": "tether-demo",
        "version": 1,
        "monetary_unit": "USD-cents",
        "time_unit": "seconds",
        "anchor": {"kind": "registration"},
        "dimensions": {
            "spend_cap": {"type": "max", "applies_to": "amount"},
            "actions": {"type": "set", "applies_to": "action_class"},
        },
        "levels": [
            {"name": "L0", "offset": 0, "limits": {"spend_cap": 50000, "actions": ["charge", "refund"]}},
            {"name": "L1", "offset": 100, "limits": {"spend_cap": 10000, "actions": ["charge"]}},
            {"name": "L2", "offset": 200, "limits": {"spend_cap": 0, "actions": []}},
        ],
        "restoration_ceiling": "L0",
        "per_action": {"min_amount": 1},
    }


def mutated(body, fn):
    b = copy.deepcopy(body)
    fn(b)
    return b


def make_keys(*names):
    return {n: SigningKey.generate() for n in names}


def sample_body(kind):
    """A schema-valid body for every record kind (test scaffolding)."""
    ref = {"chain_id": "adapter", "seq": 1, "record_hash": "a" * 64}
    return {
        "register": {"capability_id": "cap-1", "policy_hash": "b" * 64, "anchor": 1000, "run_id": "run-1"},
        "decay_transition": {"capability_id": "cap-1", "from_level": "L0", "to_level": "L1", "due_time": 1100, "effective_time": 1105},
        "approval": {"capability_id": "cap-1", "target_level": "L0", "scope": "restore", "expiry": 5000, "approver_id": "k_approver",
                     "evidence_digest": "c" * 64, "nonce": "n-1", "approver_signature": "d" * 128},
        "restoration": {"capability_id": "cap-1", "from_level": "L2", "target_level": "L0",
                        "approval_ref": {"chain_id": "transitions", "seq": 3, "record_hash": "e" * 64}, "effective_time": 1300},
        "request_decision": {"capability_id": "cap-1", "action_id": "act-1", "amount": 500, "action_class": "charge", "decision": "accept",
                             "request_nonce": "rn-1", "effective_time": 1050, "idempotency_ref": "idem-1", "policy_level": "L0",
                             "agent_key_id": "k_agent", "grant_id": "g-1", "clock_mark": 1050, "reasons": []},
        "provider_result": {"action_id": "act-1", "idempotency_ref": "idem-1", "provider_operation_id": "op-1", "result_state": "committed",
                            "amount": 500, "provider_cursor": 1},
        "revocation_snapshot": {"issuer": "k_signer", "version": 1, "issued_time": 1000, "staleness_bound": 60,
                                "revoked_grants": [], "digest": "f" * 64},
        "observation": {"claim_ref": ref, "observer_id": "k_observer", "source_type": "provider_ledger", "source_id": "mock-provider",
                        "snapshot_cursor": 1, "window": {"start": 1000, "end": 1100}, "verdict": "CORROBORATED",
                        "scope": "provider ledger entry for this idempotency reference", "proves": "provider committed this amount",
                        "does_not_prove": "that no other credential was used", "input_digest": "9" * 64},
    }[kind]


CHAIN_OF = {"register": "transitions", "decay_transition": "transitions", "approval": "transitions", "restoration": "transitions",
            "revocation_snapshot": "transitions", "request_decision": "adapter", "provider_result": "adapter", "observation": "observations"}
