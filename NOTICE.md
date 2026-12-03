# Third-party notices

Runtime dependencies (installed from PyPI, not vendored):

| Package | Purpose | License (as published by the project) |
|---|---|---|
| cryptography | Ed25519, SHA-256 | Apache-2.0 OR BSD-3-Clause |
| PyJWT | signed grants (EdDSA pinned) | MIT |

Development only: pytest (MIT), hypothesis (MPL-2.0). Docker images use a Python base image (PSF license). Table checked against the installed package metadata on 2026-12-02.
current metadata (`pip show -f <package>`) before final submission; this table was written from the projects' published licenses, not generated.
