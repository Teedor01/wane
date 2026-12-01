def demo_policy(l1_offset=300, l2_offset=600):
    return {
        "policy_id": "wane-tether-demo", "version": 1, "monetary_unit": "USD-cents", "time_unit": "seconds", "anchor": {"kind": "registration"},
        "dimensions": {"spend_cap": {"type": "max", "applies_to": "amount"}, "actions": {"type": "set", "applies_to": "action_class"}},
        "levels": [{"name": "L0", "offset": 0, "limits": {"spend_cap": 50000, "actions": ["charge", "refund"]}},
                   {"name": "L1", "offset": l1_offset, "limits": {"spend_cap": 10000, "actions": ["charge"]}},
                   {"name": "L2", "offset": l2_offset, "limits": {"spend_cap": 0, "actions": []}}],
        "restoration_ceiling": "L0", "per_action": {"min_amount": 1},
    }
