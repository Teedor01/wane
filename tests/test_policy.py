import pytest
from hypothesis import given, strategies as st

from helpers import make_keys, mutated, sample_policy_body
from wane.kernel.crypto import SigningKey
from wane.kernel.policy import (LimitAccessError, Policy, PolicyError, policy_hash, sign_policy, validate_policy_body,
                                verify_signed_policy)

B = sample_policy_body


def errs(body):
    return validate_policy_body(body)


def test_sample_policy_is_valid():
    assert errs(B()) == []


def test_equal_values_between_levels_are_allowed():
    b = mutated(B(), lambda x: x["levels"][1]["limits"].update(spend_cap=50000, actions=["charge", "refund"]))
    assert errs(b) == []


def test_max_increase_rejected():
    b = mutated(B(), lambda x: x["levels"][1]["limits"].update(spend_cap=50001))
    assert any("spend_cap" in e and "increase" in e for e in errs(b))


def test_set_gaining_member_rejected():
    b = mutated(B(), lambda x: x["levels"][1]["limits"].update(actions=["charge", "refund", "void"]))
    assert any("actions" in e and "gain" in e for e in errs(b))


def test_no_tradeoff_one_dimension_up_while_other_down():
    def f(x):
        x["levels"][1]["limits"].update(spend_cap=60000, actions=[])   # cap up, actions down
    assert any("spend_cap" in e for e in errs(mutated(B(), f)))


def test_declared_direction_cannot_be_overridden():
    b = mutated(B(), lambda x: x["dimensions"]["spend_cap"].update(direction="up"))
    assert errs(b)   # unknown field in a dimension declaration is an error, not an escape hatch


@pytest.mark.parametrize("fn", [
    lambda x: x["levels"][1]["limits"].pop("spend_cap"),                       # missing dimension
    lambda x: x["levels"][1]["limits"].update(extra=1),                        # undeclared dimension
    lambda x: x["dimensions"].update(weird={"type": "range", "applies_to": "z"}),   # unknown type
    lambda x: x["levels"][1]["limits"].update(spend_cap=-1),                   # negative max
    lambda x: x["levels"][1]["limits"].update(spend_cap=1.5),                  # float
    lambda x: x["levels"][1]["limits"].update(spend_cap=True),                 # bool is not an int
    lambda x: x["levels"][0]["limits"].update(actions=["refund", "charge"]),   # unsorted set
    lambda x: x["levels"][0]["limits"].update(actions=["charge", "charge"]),   # duplicate member
    lambda x: x["levels"][0]["limits"].update(actions="charge"),               # set must be a list
    lambda x: x["levels"][0].update(offset=5),                                 # first offset must be 0
    lambda x: x["levels"][1].update(offset=0),                                 # offsets must strictly increase
    lambda x: x["levels"][2].update(name="L1"),                                # duplicate level name
    lambda x: x.update(restoration_ceiling="L9"),                              # ceiling not in ladder
    lambda x: x.update(levels=[]),                                             # no levels
    lambda x: x.update(version=0),
    lambda x: x.update(monetary_unit=""),
    lambda x: x["per_action"].update(min_amount=0),
    lambda x: x.update(unexpected="field"),
    lambda x: x["dimensions"]["spend_cap"].update(applies_to=""),
])
def test_invalid_policies_are_rejected(fn):
    assert errs(mutated(B(), fn)), "validator accepted an invalid policy"


def _ref_valid(vals_max, sets):
    """Independent oracle: a ladder is valid iff every adjacent pair is non-increasing in max and subset in sets."""
    return all(a >= b for a, b in zip(vals_max, vals_max[1:])) and all(set(a) >= set(b) for a, b in zip(sets, sets[1:]))


@given(st.lists(st.integers(min_value=0, max_value=50), min_size=2, max_size=6),
       st.lists(st.sets(st.sampled_from(["a", "b", "c", "d"])), min_size=2, max_size=6))
def test_validator_matches_independent_oracle(maxes, sets):
    n = min(len(maxes), len(sets))
    maxes, sets = maxes[:n], [sorted(s) for s in sets[:n]]
    body = B()
    body["levels"] = [{"name": "L%d" % i, "offset": i * 10, "limits": {"spend_cap": maxes[i], "actions": sets[i]}} for i in range(n)]
    body["restoration_ceiling"] = "L0"
    assert (errs(body) == []) == _ref_valid(maxes, sets)


def test_signed_policy_verifies_and_hash_is_stable_under_key_order():
    auth = SigningKey.generate()
    sp = sign_policy(B(), auth)
    pol = verify_signed_policy(sp, auth.public_bytes())
    assert isinstance(pol, Policy) and pol.policy_hash == policy_hash(B())
    reordered = dict(reversed(list(B().items())))
    assert policy_hash(reordered) == policy_hash(B())


def test_tampered_or_wrongly_signed_policy_is_rejected():
    auth, other = SigningKey.generate(), SigningKey.generate()
    sp = sign_policy(B(), auth)
    with pytest.raises(PolicyError):
        verify_signed_policy(sp, other.public_bytes())                      # wrong authority
    tam = {**sp, "policy": mutated(sp["policy"], lambda x: x["levels"][0]["limits"].update(spend_cap=10**9))}
    with pytest.raises(PolicyError):
        verify_signed_policy(tam, auth.public_bytes())                      # content changed after signing
    tam2 = {**sp, "policy_hash": "0" * 64}
    with pytest.raises(PolicyError):
        verify_signed_policy(tam2, auth.public_bytes())


def test_cannot_sign_an_invalid_policy():
    with pytest.raises(PolicyError):
        sign_policy(mutated(B(), lambda x: x["levels"][1]["limits"].update(spend_cap=10**6)), SigningKey.generate())


def test_new_version_has_a_different_hash():
    assert policy_hash(mutated(B(), lambda x: x.update(version=2))) != policy_hash(B())


def test_limits_accessor_returns_declared_dimensions_and_records_reads():
    pol = Policy.from_body(B())
    reads = []
    lim = pol.limits("L1", reader=reads.append)
    assert reads == []                                   # building the accessor reads nothing
    assert lim["spend_cap"] == 10000
    assert reads == ["spend_cap"]                        # exactly one read so far
    assert lim["actions"] == frozenset({"charge"})
    assert reads == ["spend_cap", "actions"]


def test_limits_accessor_refuses_undeclared_dimension():
    lim = Policy.from_body(B()).limits("L0")
    with pytest.raises(LimitAccessError):
        lim["secret_admin_power"]
    with pytest.raises(LimitAccessError):
        lim.get("also_undeclared")


def test_limits_for_unknown_level_raises():
    with pytest.raises(PolicyError):
        Policy.from_body(B()).limits("L9")
