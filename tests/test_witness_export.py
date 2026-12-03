"""Witness export (architecture 6.1, 8.1): a file copy of the witness's history that the verifier can read offline.

An export is only a COPY. It is trusted exactly as far as its witness cosignatures verify; it cannot prove freshness, and it
cannot show rollback by itself (only a separately held checkpoint can). These tests pin that.
"""
import copy
import json

import pytest

from scenario import Scenario, codes
from wane.kernel.crypto import SigningKey
from wane.kernel.records import CHAIN_RULES, GENESIS
from wane.witness.checkpoint import make_checkpoint
from wane.witness.errors import WitnessUnavailable
from wane.witness.export import EXPORT_FORMAT, ExportError, ExportedWitnessView, export_witness, load_export, save_export
from wane.witness.store import ack_message


def populated():
    s = Scenario()
    s.register()
    d = s.decision("a1", t=1010)
    r = s.result(d)
    s.observation(d, snap=s.snapshot())
    return s, d, r


def wpub(s):
    return s.trust.public_key("witness")


def test_export_has_the_documented_shape_and_every_chain():
    s, _, _ = populated()
    ex = export_witness(s.client, exported_time=4000)
    assert ex["format"] == EXPORT_FORMAT
    assert ex["exported_time"] == 4000
    assert set(ex["chains"]) == set(CHAIN_RULES)
    assert [it["record"]["seq"] for it in ex["chains"]["adapter"]] == [1, 2]
    assert set(ex["chains"]["adapter"][0]) == {"record", "ack"}


def test_view_reproduces_the_live_witness_exactly():
    s, _, _ = populated()
    view = ExportedWitnessView(export_witness(s.client, exported_time=4000), wpub(s))
    for cid in CHAIN_RULES:
        assert view.head(cid) == s.client.head(cid)
        assert view.items(cid, 1, 100) == s.client.items(cid, 1, 100)
        for seq in (1, 2, 99):
            assert view.item(cid, seq) == s.client.item(cid, seq)


def test_verifier_gives_the_same_report_from_the_export_as_from_the_live_witness():
    s, _, _ = populated()
    snap = s.snapshot()
    live = s.run(snapshots=[snap])
    from_export = s.run(snapshots=[snap], witness=ExportedWitnessView(export_witness(s.client, exported_time=4000), wpub(s)))
    assert from_export == live


def test_file_round_trip(tmp_path):
    s, _, _ = populated()
    p = tmp_path / "witness_export.json"
    save_export(p, export_witness(s.client, exported_time=4000))
    view = ExportedWitnessView(load_export(p), wpub(s))
    assert view.head("adapter") == s.client.head("adapter")


def test_an_empty_chain_has_the_genesis_head():
    s = Scenario()
    s.register()
    view = ExportedWitnessView(export_witness(s.client, exported_time=1), wpub(s))
    h = view.head("adapter")
    assert (h["seq"], h["record_hash"], h["ack"]) == (0, GENESIS, None)
    assert view.items("adapter", 1, 100) == []


# ---------------------------------------------------------------- the loader must not trust the file
def tamper(s, fn):
    ex = copy.deepcopy(export_witness(s.client, exported_time=4000))
    fn(ex)
    return ExportedWitnessView(ex, wpub(s))


def test_edited_receive_time_invalidates_the_cosignature():
    s, _, _ = populated()
    view = tamper(s, lambda ex: ex["chains"]["adapter"][0]["ack"].__setitem__("witness_receive_time", 1))
    with pytest.raises(WitnessUnavailable):
        view.items("adapter", 1, 100)


def test_an_ack_signed_by_some_other_key_is_rejected():
    s, _, _ = populated()
    evil = SigningKey.generate()

    def fn(ex):
        it = ex["chains"]["adapter"][0]
        a = it["ack"]
        a["witness_key_id"] = evil.key_id
        a["cosignature"] = evil.sign("witness-ack", ack_message(a["chain_id"], a["seq"], a["record_hash"], a["witness_receive_time"], evil.key_id))
    with pytest.raises(WitnessUnavailable):
        tamper(s, fn).items("adapter", 1, 100)


def test_a_valid_ack_cannot_be_attached_to_a_different_record():
    s, _, _ = populated()

    def fn(ex):
        ex["chains"]["adapter"][0]["record"]["body"]["amount"] = 1          # record edited; ack still the original, genuine one
    with pytest.raises(WitnessUnavailable):
        tamper(s, fn).items("adapter", 1, 100)


def test_a_missing_ack_is_rejected():
    s, _, _ = populated()
    with pytest.raises(WitnessUnavailable):
        tamper(s, lambda ex: ex["chains"]["adapter"][0].__setitem__("ack", None)).items("adapter", 1, 100)


@pytest.mark.parametrize("bad", [
    {}, {"format": "wane-witness-export-0", "exported_time": 1, "chains": {}},
    {"format": EXPORT_FORMAT, "exported_time": "x", "chains": {}}, {"format": EXPORT_FORMAT, "exported_time": 1, "chains": []},
    {"format": EXPORT_FORMAT, "exported_time": 1, "chains": {"adapter": {}}}, [], "x", None,
])
def test_malformed_exports_are_refused_up_front(bad):
    with pytest.raises(ExportError):
        ExportedWitnessView(bad, b"\x00" * 32)


def test_load_export_rejects_non_json(tmp_path):
    p = tmp_path / "x.json"
    p.write_text("{not json")
    with pytest.raises(ExportError):
        load_export(p)


# ---------------------------------------------------------------- what an export can and cannot show
def test_a_tampered_export_makes_the_verifier_report_the_witness_unreachable_and_corroborate_nothing():
    s, d, _ = populated()
    ex = copy.deepcopy(export_witness(s.client, exported_time=4000))
    ex["chains"]["observations"][0]["ack"]["witness_receive_time"] += 1
    r = s.run(snapshots=[s.snapshot()], witness=ExportedWitnessView(ex, wpub(s)))
    assert "WITNESS_UNREACHABLE" in codes(r)
    assert r["summary"]["level3"]["CORROBORATED"] == 0


def test_truncating_the_export_is_visible_as_an_unwitnessed_suffix():
    s, _, _ = populated()
    ex = copy.deepcopy(export_witness(s.client, exported_time=4000))
    ex["chains"]["adapter"] = ex["chains"]["adapter"][:1]                     # drop the provider_result
    r = s.run(witness=ExportedWitnessView(ex, wpub(s)))
    assert "UNWITNESSED_SUFFIX" in codes(r)


def test_checkpoint_detects_rollback_of_an_export_taken_from_a_rolled_back_witness():
    s, _, _ = populated()
    cp = make_checkpoint(s.client, "adapter", saved_time=3000)               # seq 2, held outside the witness host
    ex = copy.deepcopy(export_witness(s.client, exported_time=4000))
    ex["chains"]["adapter"] = ex["chains"]["adapter"][:1]                     # an export of a witness that was rolled back to seq 1
    r = s.run(witness=ExportedWitnessView(ex, wpub(s)), checkpoints={"adapter": cp})
    assert "WITNESS_ROLLBACK" in codes(r)


def test_the_documented_blind_spot_remains_an_export_alone_cannot_show_rollback():
    """With no checkpoint, a coherent shorter history looks like a witness that simply never received the rest. The only signal
    is the local chain being longer (UNWITNESSED_SUFFIX); the verifier does not claim a rollback it cannot show."""
    s, _, _ = populated()
    ex = copy.deepcopy(export_witness(s.client, exported_time=4000))
    ex["chains"]["adapter"] = ex["chains"]["adapter"][:1]
    r = s.run(witness=ExportedWitnessView(ex, wpub(s)))
    assert "WITNESS_ROLLBACK" not in codes(r)


def test_export_is_plain_json_serializable():
    s, _, _ = populated()
    json.dumps(export_witness(s.client, exported_time=1))


def test_duplicate_or_out_of_order_items_are_rejected():
    s, _, _ = populated()
    with pytest.raises(WitnessUnavailable):
        tamper(s, lambda ex: ex["chains"]["adapter"].append(copy.deepcopy(ex["chains"]["adapter"][0]))).items("adapter", 1, 100)
    with pytest.raises(WitnessUnavailable):
        tamper(s, lambda ex: ex["chains"]["adapter"].reverse()).items("adapter", 1, 100)


def test_an_item_filed_under_the_wrong_chain_is_rejected():
    s, _, _ = populated()
    with pytest.raises(WitnessUnavailable):
        # the only thing wrong is the chain id: seq 1 is otherwise fine on its own, and the ack is genuine for this exact record
        tamper(s, lambda ex: ex["chains"].__setitem__("transitions", [copy.deepcopy(ex["chains"]["adapter"][0])])).items("transitions", 1, 100)
