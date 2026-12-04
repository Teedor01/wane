"""The observer service must keep the exact snapshot an observation cites (its `input_digest`), not only a rolling latest file."""
import json

from wane.tether.services import archive_snapshots


def snap(cursor, digest, created):
    return {"cursor": cursor, "digest": digest, "created_time": created, "entries": []}


def test_snapshot_behind_an_observation_survives_the_next_cycle(tmp_path):
    d = tmp_path / "snapshots"
    first, later = snap(3, "a" * 64, 100), snap(3, "b" * 64, 200)
    archive_snapshots(d, {"snapshot": first, "observations": [7]})
    archive_snapshots(d, {"snapshot": later, "observations": []})          # same cursor, later poll: overwrites the rolling file only
    assert json.loads((d / "snapshot-000003.json").read_text())["digest"] == "b" * 64
    assert json.loads((d / ("cited-%s.json" % ("a" * 64))).read_text()) == first


def test_cycles_without_an_observation_add_no_archive_file(tmp_path):
    d = tmp_path / "snapshots"
    for i in range(5):
        archive_snapshots(d, {"snapshot": snap(0, "%064x" % i, i), "observations": []})
    assert sorted(p.name for p in d.iterdir()) == ["snapshot-000000.json"]


def test_cited_snapshot_is_never_overwritten_and_no_snapshot_is_a_noop(tmp_path):
    d = tmp_path / "snapshots"
    archive_snapshots(d, {"snapshot": None, "observations": []})
    assert not d.exists()
    s = snap(1, "c" * 64, 5)
    archive_snapshots(d, {"snapshot": s, "observations": [1]})
    path = d / ("cited-%s.json" % ("c" * 64))
    path.write_text("sentinel")
    archive_snapshots(d, {"snapshot": s, "observations": [2]})
    assert path.read_text() == "sentinel"
