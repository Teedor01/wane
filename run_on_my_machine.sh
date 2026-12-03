#!/usr/bin/env bash
# Run from the root of your wane checkout (after applying wane-changes.patch), inside WSL with Docker running.
# Produces run-final-<time>/ with every output and prints a strict summary. It never edits evidence or marks anything as passed by hand.
set -u
[ -f docker-compose.yml ] || { echo "run this from the wane checkout root"; exit 1; }
PY=.venv/bin/python; export PYTHONPATH=src
TS=$(date +%Y%m%d-%H%M%S); RUN="run-final-$TS"; PROJECT="wanefinal"; OUT="summary-$TS.txt"; : > "$OUT"
res() { printf '%-58s %s\n' "$1" "$2" | tee -a "$OUT"; }
step() { local name="$1"; shift; if "$@" > "$RUN-$name.log" 2>&1; then res "$name" PASS; else res "$name (see $RUN-$name.log)" FAIL; fi; }

step verify-example   make verify-example
step tests-non-docker $PY -m pytest -m "not docker" -q -p no:cacheprovider
step tests-docker     $PY -m pytest -m docker -q -p no:cacheprovider
step mutation-harness $PY scripts/mutation_check.py

# fresh decay-phase run with the specified offsets
$PY scripts/provision.py --out "$RUN" --run-id "final-$TS" --l1-offset 45 --l2-offset 90 > "$RUN-provision.log" 2>&1 && res provision PASS || { res provision FAIL; exit 1; }
export WANE_RUN="$PWD/$RUN" AGENT_DECAY_PHASE=1
DC="docker compose -p $PROJECT"
$DC up -d --build > "$RUN-compose-up.log" 2>&1 && res compose-up PASS || { res "compose-up (see $RUN-compose-up.log)" FAIL; exit 1; }
for i in $(seq 1 240); do [ -f "$RUN/agent/out/agent_log.json" ] && grep -q "after L2" "$RUN/agent/out/agent_log.json" && break; sleep 1; done
grep -q "after L2" "$RUN/agent/out/agent_log.json" 2>/dev/null && res agent-decay-phase-finished PASS || res agent-decay-phase-finished FAIL
sleep 8   # let the observer complete a round after the last request

# isolation probe through the real mechanism (inside the agent container); output is kept as-is
cn() { echo "$PROJECT-$1-1"; }
ipof() { docker inspect -f "{{(index .NetworkSettings.Networks \"${PROJECT}_$2\").IPAddress}}" "$(cn $1)"; }
docker exec "$(cn agent)" python3 -m wane.tether.services probe \
  "provider=$(ipof provider provider-net):8002" "witness=$(ipof witness core-net):8001" \
  "ep-core-interface=$(ipof ep core-net):8000" "ep-provider-interface=$(ipof ep provider-net):8000" > "$RUN-isolation-probe.json" 2> "$RUN-isolation-probe.err"
$PY -c "import json,sys; r=json.load(open('$RUN-isolation-probe.json')); sys.exit(0 if r['all_ok'] else 1)" 2>/dev/null && res "isolation-probe all_ok (operator-run, not independent)" PASS || res "isolation-probe (see $RUN-isolation-probe.json)" FAIL

$DC logs --no-log-prefix > "$RUN-compose-logs.txt" 2>&1; $DC ps > "$RUN-compose-ps.txt" 2>&1
grep -i -E "traceback|error" "$RUN-compose-logs.txt" | head -5 > "$RUN-log-errors.txt"; [ -s "$RUN-log-errors.txt" ] && res "docker logs contain errors (see $RUN-log-errors.txt)" REVIEW || res docker-logs-clean PASS

step collect-bundle   $PY scripts/collect_bundle.py --run "$RUN" --bundle "$RUN/bundle"
step verifier         $PY -m wane.verifier --trust-root "$RUN/config/trust_root.json" --bundle "$RUN/bundle" --out "$RUN/report.json"
step render-report    $PY scripts/render_report.py "$RUN/report.json" "$RUN/report.html"
$PY - <<PY | tee -a "$OUT"
import json
r=json.load(open("$RUN/report.json")); print("report summary:", json.dumps(r["summary"])); print("integrity findings:", [(f["code"], f["reason"][:100]) for f in r["integrity"]["findings"]])
lv=sorted({x["detail"].split(",")[0] for c in r["claims"] for x in c["level1"]["rules"] if x["rule"]=="policy-level-tag-matches-schedule"}); print("levels recorded:", lv)
PY
$DC down -v --remove-orphans > /dev/null 2>&1
echo; echo "Send me: $OUT, $RUN/report.json, $RUN-isolation-probe.json and any *.log named FAIL above."
