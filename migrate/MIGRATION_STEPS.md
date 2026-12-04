# Migration (about 5 minutes + the Docker run)

Run everything from your wane checkout root, in WSL. Nothing here touches run-demo/, .kiro/, experiments/ or any key/credential.

1. Commit or stash your current work so you can undo:  `git add -A && git commit -m "wip before migration"`  (run-demo is ignored/untracked, leave it)
2. Unzip this folder into the checkout root so you have `./migrate/`.
3. Dry run (changes nothing):   `python3 migrate/migrate.py --check`
4. Apply:                        `python3 migrate/migrate.py`
   - It detects each fix by its tests. "ALREADY PRESENT" = nothing to do. Edited files are backed up to `.migrate-backup-<time>/`.
   - If any line says `ANCHOR NOT FOUND`, send me that file's name; the other groups still applied.
   - Expected final line: `ALL PASS`. If only tests/test_example_run.py fails, that's your old example (step 6 fixes it).
5. Full Docker demo + checks:    `bash migrate/run_on_my_machine.sh`    (about 10 minutes; prints a PASS/FAIL summary; paste it to me)
6. If all PASS:                  `python3 migrate/refresh_example.py run-final-<timestamp>`
7. Review and commit:            `git status` (confirm no run-*/ files, no *.key/credential/jwt) then `git add -A && git commit -m "Level 3 re-derivation, decay demo"`
Undo any file:  cp .migrate-backup-<time>/<path> <path>
