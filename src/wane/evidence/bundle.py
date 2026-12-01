import json
from pathlib import Path

from wane.kernel.records import CHAIN_RULES
from wane.kernel.trustroot import TrustRoot
from wane.verifier.verify import VerifierInput
from wane.witness.checkpoint import load_checkpoint, save_checkpoint
from wane.witness.export import ExportError, ExportedWitnessView, load_export, save_export

BUNDLE_FORMAT = "wane-evidence-bundle-1"
_MANIFEST_KEYS = {"format", "run_id", "observer_expected", "completion_window", "created_time"}


class BundleError(ValueError):
    """The bundle cannot be loaded or written. No report can be produced from it (and none is ever treated as success)."""


def _read_json(path, what):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError) as ex:
        raise BundleError("cannot read %s (%s): %s" % (what, path, ex)) from None


def _dump(path, obj):
    Path(path).write_text(json.dumps(obj, indent=1, sort_keys=True))


def write_bundle(path, *, run_id, signed_policy, local_chains, witness_export=None, checkpoints=None, snapshots=(), local_enqueue_times=None,
                 observer_expected=False, completion_window=0, created_time=None):
    root = Path(path)
    try:
        root.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        raise BundleError("%s already exists; a bundle is never overwritten" % root) from None
    manifest = {"format": BUNDLE_FORMAT, "run_id": run_id, "observer_expected": observer_expected, "completion_window": completion_window}
    if created_time is not None:
        manifest["created_time"] = created_time
    _dump(root / "bundle.json", manifest)
    _dump(root / "policy.json", signed_policy)
    (root / "chains").mkdir()
    for cid in CHAIN_RULES:
        recs = local_chains.get(cid, [])
        (root / "chains" / (cid + ".jsonl")).write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in recs))
    if witness_export is not None:
        save_export(root / "witness_export.json", witness_export)
    if checkpoints:
        (root / "checkpoints").mkdir()
        for cid, cp in checkpoints.items():
            save_checkpoint(root / "checkpoints" / (cid + ".json"), cp)
    if snapshots:
        (root / "snapshots").mkdir()
        for i, snap in enumerate(snapshots, 1):
            _dump(root / "snapshots" / ("snapshot-%04d.json" % i), snap)
    if local_enqueue_times:
        _dump(root / "enqueue_times.json", {c: {str(k): v for k, v in m.items()} for c, m in local_enqueue_times.items()})
    return root


def _manifest(root):
    m = _read_json(root / "bundle.json", "bundle manifest")
    if not isinstance(m, dict) or m.get("format") != BUNDLE_FORMAT:
        raise BundleError("bundle.json is not a %s manifest" % BUNDLE_FORMAT)
    extra = set(m) - _MANIFEST_KEYS
    if extra:
        raise BundleError("bundle.json has unknown keys %s (the manifest names no paths and carries no extra settings)" % sorted(extra))
    if not isinstance(m.get("run_id"), str) or not m["run_id"]:
        raise BundleError("run_id must be a non-empty string")
    if type(m.get("observer_expected")) is not bool:
        raise BundleError("observer_expected must be true or false")
    if type(m.get("completion_window")) is not int or m["completion_window"] < 0:
        raise BundleError("completion_window must be a non-negative integer")
    if "created_time" in m and type(m["created_time"]) is not int:
        raise BundleError("created_time must be an integer")
    return m


def _chain(root, cid):
    p = root / "chains" / (cid + ".jsonl")
    if not p.exists():
        return []
    out = []
    try:
        for n, line in enumerate(p.read_text().splitlines(), 1):
            if line.strip():
                out.append(json.loads(line))
    except (OSError, ValueError) as ex:
        raise BundleError("chain file %s line %d is not valid JSON: %s" % (p, n, ex)) from None
    return out


def _enqueue_times(root):
    p = root / "enqueue_times.json"
    if not p.exists():
        return {}
    raw = _read_json(p, "enqueue times")
    try:
        out = {c: {int(k): v for k, v in m.items()} for c, m in raw.items()}
    except (AttributeError, ValueError) as ex:
        raise BundleError("enqueue_times.json is malformed: %s" % ex) from None
    if not all(type(v) is int for m in out.values() for v in m.values()):
        raise BundleError("enqueue_times.json must map sequence numbers to integer times")
    return out


def load_bundle(path, trust_root: TrustRoot, *, witness_export_path=None, now=None) -> VerifierInput:
    root = Path(path)
    if not root.is_dir():
        raise BundleError("%s is not a directory" % root)
    m = _manifest(root)
    policy = _read_json(root / "policy.json", "signed policy")
    if not isinstance(policy, dict):
        raise BundleError("policy.json must hold a signed policy object")
    chains = {cid: _chain(root, cid) for cid in CHAIN_RULES}

    ex_path = Path(witness_export_path) if witness_export_path is not None else root / "witness_export.json"
    witness = None
    if ex_path.exists() or witness_export_path is not None:
        try:
            witness = ExportedWitnessView(load_export(ex_path), trust_root.public_key("witness"))
        except ExportError as ex:
            raise BundleError(str(ex)) from None

    checkpoints = {}
    for cid in CHAIN_RULES:
        p = root / "checkpoints" / (cid + ".json")
        if p.exists():
            try:
                checkpoints[cid] = load_checkpoint(p)
            except (OSError, ValueError) as ex:
                raise BundleError("cannot read checkpoint %s: %s" % (p, ex)) from None
    snapshots = [_read_json(p, "provider snapshot") for p in sorted((root / "snapshots").glob("*.json"))] if (root / "snapshots").is_dir() else []

    if now is None:
        now = m.get("created_time")
    if now is None:
        raise BundleError("no evaluation time: pass `now` (CLI: --now) or give the bundle a created_time (the loader never reads the clock)")
    return VerifierInput(trust_root=trust_root, signed_policy=policy, local_chains=chains, witness=witness, now=now, checkpoints=checkpoints,
                         snapshots=snapshots, run_id=m["run_id"], local_enqueue_times=_enqueue_times(root),
                         observer_expected=m["observer_expected"], completion_window=m["completion_window"])
