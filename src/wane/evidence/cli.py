import argparse
import json
from pathlib import Path

from wane.evidence.bundle import BundleError, load_bundle
from wane.kernel.trustroot import TrustRoot, TrustRootError
from wane.verifier.report import ReportInvariantError
from wane.verifier.verify import verify_bundle

EXIT_CODES = """\
exit codes:
  0  a report was produced and it has no integrity findings. This does not mean enforcement was proven:
     read the evidence levels in the report.
  2  inputs could not be read (bad bundle, bad trust root, bad arguments). No report is produced.
  3  a report was produced and it contains integrity findings. It still contains the full evidence picture.
  4  the verifier refused to emit a report that violated a report invariant. No report is produced.
  (any other nonzero code is an internal error; no report should be relied on)
"""


def _parser():
    p = argparse.ArgumentParser(
        prog="python -m wane.verifier", formatter_class=argparse.RawDescriptionHelpFormatter, epilog=EXIT_CODES,
        description="Read an evidence bundle and print the structured assurance report (JSON). The trust root is pinned out of band "
                    "and is never read from the bundle.")
    p.add_argument("--trust-root", required=True, help="path to the pinned trust root file (required; never taken from the bundle)")
    p.add_argument("--bundle", required=True, help="path to the evidence bundle directory")
    p.add_argument("--witness-export", help="path to a witness export to use instead of the bundle's own witness_export.json")
    p.add_argument("--now", type=int, help="evaluation time in integer seconds; defaults to the bundle's created_time "
                                           "(the verifier never reads the clock, so the same inputs always give the same report)")
    p.add_argument("--out", help="write the report to this file instead of stdout (an existing file is never overwritten)")
    return p


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    try:
        trust = TrustRoot.from_json(Path(args.trust_root).read_text())
    except (OSError, TrustRootError) as ex:
        print("cannot load the trust root: %s" % ex, file=_stderr())
        return 2
    try:
        inp = load_bundle(args.bundle, trust, witness_export_path=args.witness_export, now=args.now)
    except BundleError as ex:
        print("cannot load the bundle: %s" % ex, file=_stderr())
        return 2
    try:
        report = verify_bundle(inp)
    except ReportInvariantError as ex:
        print("the verifier refused to emit a report that violates a report invariant: %s" % ex, file=_stderr())
        return 4
    text = json.dumps(report, indent=1, sort_keys=True) + "\n"
    if args.out:
        try:
            with open(args.out, "x") as f:
                f.write(text)
        except FileExistsError:
            print("%s already exists; refusing to overwrite it" % args.out, file=_stderr())
            return 2
        except OSError as ex:
            print("cannot write %s: %s" % (args.out, ex), file=_stderr())
            return 2
    else:
        print(text, end="")
    return 3 if report["integrity"]["findings"] else 0


def _stderr():
    import sys
    return sys.stderr
