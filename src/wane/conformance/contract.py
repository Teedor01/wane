from dataclasses import dataclass
from pathlib import Path

from wane.kernel.trustroot import TrustRoot

MODES = ("observer_enabled", "observer_unavailable")
MANIFEST_FORMAT = "wane-claims-manifest-1"


@dataclass
class AdapterRun:
    """One run of an adapter in one mode.

    trust_root       the pinned trust root for this run (in real use it is supplied out of band)
    bundle_dir       an evidence bundle directory (wane.evidence.bundle) holding the run's signed policy, chains, witness export and snapshots
    claims_manifest  {"format": "wane-claims-manifest-1", "claims": [{"kind", "independent_source" (a source name or None), "description"}]}
    """
    trust_root: TrustRoot
    bundle_dir: Path
    claims_manifest: dict


@dataclass
class ConformanceResult:
    check_id: str
    title: str
    passed: bool
    detail: str = ""
