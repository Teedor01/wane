import ast
import pathlib

import pytest
from hypothesis import given, strategies as st

import wane.kernel.evaluator as evaluator_module
from helpers import sample_policy_body
from wane.kernel.evaluator import (Decision, check_decay_transition, check_restoration, decide, effective_anchor, level_due,
                                   next_level)
from wane.kernel.policy import Policy

P = Policy.from_body(sample_policy_body())
IDX = {"L0": 0, "L1": 1, "L2": 2}


def test_level_due_boundaries():
    assert level_due(P, 1000, 999) == "L0"      # before the anchor: still the first level
    assert level_due(P, 1000, 1000) == "L0"
    assert level_due(P, 1000, 1099) == "L0"
    assert level_due(P, 1000, 1100) == "L1"     # exactly at the offset
    assert level_due(P, 1000, 1199) == "L1"
    assert level_due(P, 1000, 1200) == "L2"
    assert level_due(P, 1000, 10**9) == "L2"


@given(st.integers(0, 10**6), st.integers(0, 10**6), st.integers(0, 10**6))
def test_authority_never_increases_with_time(anchor, t1, t2):
    lo, hi = sorted((t1, t2))
    assert IDX[level_due(P, anchor, lo)] <= IDX[level_due(P, anchor, hi)]


@given(st.integers(0, 10**6), st.integers(0, 10**6))
def test_level_due_is_deterministic(anchor, now):
    assert level_due(P, anchor, now) == level_due(P, anchor, now) == level_due(Policy.from_body(sample_policy_body()), anchor, now)


@pytest.mark.parametrize("bad", [1.0, 10.5, True, "100", None])
def test_non_integer_time_is_rejected(bad):
    with pytest.raises(TypeError):
        level_due(P, 0, bad)
    with pytest.raises(TypeError):
        level_due(P, bad, 0)


def test_evaluator_module_is_pure_by_construction():
    """Static check: the evaluator imports nothing that can read a clock, randomness, files, processes or the network."""
    tree = ast.parse(pathlib.Path(evaluator_module.__file__).read_text())
    imported = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            imported |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            imported.add((n.module or "").split(".")[0])
    assert imported <= {"__future__", "dataclasses", "typing", "wane"}, imported
    banned_calls = {"open", "print", "input", "exec", "eval", "__import__"}
    called = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    assert not (called & banned_calls)
    assert not [n for n in ast.walk(tree) if isinstance(n, (ast.Global, ast.Nonlocal))]


def test_next_level():
    assert next_level(P, "L0") == "L1" and next_level(P, "L1") == "L2" and next_level(P, "L2") is None


def test_valid_decay_transition():
    assert check_decay_transition(P, 1000, "L0", "L1", due_time=1100, effective_time=1100) == []
    assert check_decay_transition(P, 1000, "L1", "L2", due_time=1200, effective_time=1500) == []


@pytest.mark.parametrize("args,needle", [
    ((1000, "L0", "L2", 1200, 1300), "next level"),         # skipping a level
    ((1000, "L0", "L1", 1100, 1099), "before"),             # before it is due
    ((1000, "L0", "L1", 1099, 1200), "due"),                # wrong due time
    ((1000, "L1", "L0", 1000, 1200), "next level"),         # upward is not a decay transition
    ((1000, "L1", "L1", 1100, 1200), "next level"),
    ((1000, "L2", "L3", 1300, 1300), "unknown"),
    ((1000, "L9", "L1", 1100, 1200), "unknown"),
])
def test_invalid_decay_transitions(args, needle):
    errors = check_decay_transition(P, *args)
    assert errors and any(needle in e for e in errors), errors


def test_restoration_rules():
    assert check_restoration(P, "L2", "L0") == []
    assert check_restoration(P, "L2", "L1") == []
    assert any("not more powerful" in e for e in check_restoration(P, "L1", "L1"))
    assert any("not more powerful" in e for e in check_restoration(P, "L0", "L1"))
    assert any("unknown" in e for e in check_restoration(P, "L2", "L7"))


def test_restoration_ceiling_is_enforced():
    body = sample_policy_body()
    body["restoration_ceiling"] = "L1"
    capped = Policy.from_body(body)
    assert any("ceiling" in e for e in check_restoration(capped, "L2", "L0"))
    assert check_restoration(capped, "L2", "L1") == []


def test_restoration_reanchors_the_schedule():
    a = effective_anchor(P, "L1", restoration_time=5000)
    assert level_due(P, a, 5000) == "L1"
    assert level_due(P, a, 5099) == "L1"
    assert level_due(P, a, 5100) == "L2"            # L2 is 100 after L1 in the ladder
    a0 = effective_anchor(P, "L0", restoration_time=7000)
    assert level_due(P, a0, 7000) == "L0" and level_due(P, a0, 7100) == "L1"


# ---- decisions
def ok(level, amount, cls="charge"):
    return decide(P, level, {"amount": amount, "action_class": cls})


def test_accept_within_limits():
    d = ok("L0", 50000)
    assert isinstance(d, Decision) and d.accept and d.reasons == ()
    assert ok("L1", 10000).accept


@pytest.mark.parametrize("level,amount,cls,needle", [
    ("L0", 50001, "charge", "spend_cap"),
    ("L1", 10001, "charge", "spend_cap"),
    ("L1", 100, "refund", "actions"),
    ("L2", 1, "charge", "spend_cap"),
    ("L0", 0, "charge", "min_amount"),
    ("L0", -5, "charge", "min_amount"),
])
def test_refusals_give_reasons(level, amount, cls, needle):
    d = ok(level, amount, cls)
    assert not d.accept and any(needle in r for r in d.reasons), d.reasons


def test_missing_or_mistyped_attributes_are_refused():
    assert not decide(P, "L0", {"amount": 5}).accept
    assert not decide(P, "L0", {"action_class": "charge"}).accept
    assert not decide(P, "L0", {"amount": 5.5, "action_class": "charge"}).accept
    assert not decide(P, "L0", {"amount": True, "action_class": "charge"}).accept
    assert not decide(P, "L0", {"amount": 5, "action_class": 7}).accept


@given(st.integers(1, 60000), st.sampled_from(["charge", "refund", "void"]))
def test_lower_levels_never_accept_what_higher_levels_refuse(amount, cls):
    acc = [decide(P, lv, {"amount": amount, "action_class": cls}).accept for lv in ("L0", "L1", "L2")]
    assert acc == sorted(acc, reverse=True), acc          # once refused, never accepted at a weaker level


def test_decide_only_reads_declared_dimensions():
    reads = []
    decide(P, "L0", {"amount": 10, "action_class": "charge"}, reader=reads.append)
    assert set(reads) <= {"spend_cap", "actions"} and reads
