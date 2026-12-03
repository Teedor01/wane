# How Kiro was used (draft: complete the bracketed parts from the real `.kiro/` before submitting)

State only what happened. Kiro did not implement this application.

**Confirmed from the project record (docs/STATUS.md, docs/IMPLEMENTATION_NOTES.md, tests):** in a Kiro session, Kiro was used to inspect how the
verifier handles the restoration timeline, to identify two untested edges of decision D-05 (restoration re-anchoring), to add two regression tests
in `tests/test_verifier_levels.py`
(`test_decision_before_restoration_uses_the_decayed_level_not_the_restored_one`,
`test_partial_restoration_to_l1_reanchors_and_next_decay_uses_the_new_anchor`), and to update `docs/STATUS.md` and `docs/IMPLEMENTATION_NOTES.md`.

**[CONFIRM] Specs, steering and hooks.** The architecture planned Kiro specs, steering files for non-claims and threat boundaries, and a test-running hook,
and the README lists `.kiro/`. The archive reviewed on 2026-12-02 contained **no `.kiro/` directory**, and `docs/STATUS.md` lists Kiro specs and hooks as not started.
Before submitting: locate the real `.kiro/` (it may exist only in your Windows checkout), commit it at the repo root, make sure it is not gitignored, and
describe only the files that exist. Do not add specs or steering after the fact and present them as how the project was built.
- Specs: [list the real files, or write "none"]
- Steering: [list, or "none"]
- Hooks: [list, or "none"]

**Everything else** (kernel, witness, verifier, Tether, Docker topology, experiments) was written outside Kiro unless the `.kiro/` history shows otherwise. [State who wrote what, honestly.]
Do not claim property-testing integration, MCP, powers or Kiro Crew usage unless you actually used them.
