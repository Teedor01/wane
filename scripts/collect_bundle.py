import argparse
import json
import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from wane.evidence.bundle import write_bundle  # noqa: E402
from wane.kernel.crypto import SigningKey  # noqa: E402
from wane.kernel.trustroot import TrustRoot  # noqa: E402
from wane.witness.client import LocalWitnessClient  # noqa: E402
from wane.witness.export import export_witness  # noqa: E402
from wane.witness.store import WitnessConfig, WitnessStore  # noqa: E402


def read_chain(db):
    p = Path(db)
    if not p.exists():
        return []
    cx = sqlite3.connect("file:%s?mode=ro" % p, uri=True)
    try:
        return [json.loads(r[0]) for r in cx.execute("SELECT record_json FROM records ORDER BY seq")]
    finally:
        cx.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True)
    ap.add_argument("--bundle", required=True)
    ap.add_argument("--created-time", type=int, help="defaults to the current time (this is operator tooling, so it may read the clock)")
    ap.add_argument("--observer-expected", action="store_true", default=True)
    a = ap.parse_args()
    run = Path(a.run)
    cfg = json.loads((run / "config/run.json").read_text())
    trust = TrustRoot.from_json((run / "config/trust_root.json").read_text())
    now = a.created_time if a.created_time is not None else int(time.time())
    store = WitnessStore(str(run / "witness/data/witness.sqlite"), trust, SigningKey.load(run / "witness/witness.key"),
                         WitnessConfig(min_free_bytes=0), clock=lambda: now, free_bytes=lambda: 10**12)
    export = export_witness(LocalWitnessClient(store), exported_time=now)
    store.close()
    snap_dir = run / "observer/out/snapshots"
    # rolling latest files plus the snapshots the observations cite (cited-<digest>.json); a digest is included once
    by_digest = {}
    for pattern in ("cited-*.json", "snapshot-*.json"):
        for p in sorted(snap_dir.glob(pattern)) if snap_dir.is_dir() else []:
            snap = json.loads(p.read_text())
            by_digest.setdefault(snap["digest"], snap)
    snaps = list(by_digest.values())
    write_bundle(a.bundle, run_id=cfg["run_id"], signed_policy=json.loads((run / "config/policy.json").read_text()),
                 local_chains={"transitions": read_chain(run / "registrar/data/transitions.sqlite"), "adapter": read_chain(run / "ep/data/adapter.sqlite"),
                               "observations": read_chain(run / "observer/data/observations.sqlite")},
                 witness_export=export, snapshots=snaps, observer_expected=a.observer_expected, created_time=now)
    print("bundle written to %s (%d snapshots, run %s)" % (a.bundle, len(snaps), cfg["run_id"]))


if __name__ == "__main__":
    main()
