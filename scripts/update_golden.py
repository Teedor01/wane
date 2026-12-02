import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]
from test_verifier_report import GOLDEN, report  # noqa: E402

GOLDEN.write_text(json.dumps(report(), indent=1, sort_keys=True) + "\n")
print("wrote", GOLDEN)
