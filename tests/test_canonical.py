import json

import pytest
from hypothesis import given, strategies as st

from wane.kernel.canonical import CanonicalError, canonical_bytes

json_leaf = st.one_of(st.none(), st.booleans(), st.integers(min_value=-(2**63 - 1), max_value=2**63 - 1),
                      st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=20))
json_val = st.recursive(json_leaf, lambda c: st.one_of(st.lists(c, max_size=4),
                        st.dictionaries(st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=8), c, max_size=4)),
                        max_leaves=15)


def test_known_answer_vector():
    assert canonical_bytes({"b": [True, None, "é"], "a": 1}) == '{"a":1,"b":[true,null,"é"]}'.encode("utf-8")


def test_key_order_does_not_matter():
    assert canonical_bytes({"x": 1, "y": {"b": 2, "a": 3}}) == canonical_bytes({"y": {"a": 3, "b": 2}, "x": 1})


def test_tuples_and_lists_are_equivalent():
    assert canonical_bytes({"k": (1, 2)}) == canonical_bytes({"k": [1, 2]})


@pytest.mark.parametrize("bad", [1.0, {"a": 1.5}, [0.1], float("nan"), float("inf"), {"a": {"b": [2.0]}}])
def test_floats_are_rejected_anywhere(bad):
    with pytest.raises(CanonicalError):
        canonical_bytes(bad)


@pytest.mark.parametrize("bad", [2**63, -(2**63), 10**30])
def test_out_of_range_integers_rejected(bad):
    with pytest.raises(CanonicalError):
        canonical_bytes({"n": bad})


@pytest.mark.parametrize("bad", [{1: "a"}, {"a": {1, 2}}, {"a": b"bytes"}, {"a": object()}, {None: 1}])
def test_unsupported_types_rejected(bad):
    with pytest.raises(CanonicalError):
        canonical_bytes(bad)


def test_lone_surrogate_rejected():
    with pytest.raises(CanonicalError):
        canonical_bytes({"a": "\ud800"})


def test_bool_is_not_confused_with_int():
    assert canonical_bytes([True, 1]) == b"[true,1]"


@given(json_val)
def test_roundtrip_and_idempotence(v):
    b = canonical_bytes(v)
    assert json.loads(b.decode("utf-8")) == v
    assert canonical_bytes(json.loads(b.decode("utf-8"))) == b


@given(st.dictionaries(st.text(min_size=1, max_size=6), st.integers(min_value=0, max_value=1000), min_size=2, max_size=6), st.randoms())
def test_permuting_insertion_order_is_irrelevant(d, rnd):
    items = list(d.items())
    rnd.shuffle(items)
    assert canonical_bytes(dict(items)) == canonical_bytes(d)
