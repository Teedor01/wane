# Wane experiments X1 to X3

Three small, independent test projects that test whether the Wane shared-engine architecture deserves implementation.
Each directory has its own README with the threat model, the predictions written BEFORE running, the actual results, the
predictions that turned out wrong, limitations and what the result means.

    cd x1_differencing && python3 test_x1.py && python3 run_x1.py      # standard library only
    cd x2_lying_adapter && python3 test_x2.py && python3 scenarios.py  # needs `cryptography`
    cd x3_witness       && python3 test_x3.py && python3 attacks.py     # needs `cryptography`

Environment used: Python 3.12.3, SQLite 3.45.1, cryptography 50.0.2, Linux container, one CPU.
