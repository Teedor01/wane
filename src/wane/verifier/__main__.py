"""`python -m wane.verifier`. The CLI itself lives in wane.evidence.cli so this package keeps its strict import rules."""
from wane.evidence.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
