#!/usr/bin/env bash
# End-to-end demo: quarterly sales ETL data-migration and release pipeline.
# Runs with the Python reference CLI by default; set SEALED_OPS_BIN=/path/to/sealed-ops to run with the Go binary.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
export PYTHONPATH="$REPO/src${PYTHONPATH:+:$PYTHONPATH}"

if [[ -n "${SEALED_OPS_BIN:-}" ]]; then
  SO=("$SEALED_OPS_BIN")
else
  SO=(python3 -m sealed_ops)
fi

WORK="${DEMO_WORKDIR:-$(mktemp -d)}"
mkdir -p "$WORK"
cleanup() {
  if [[ -z "${DEMO_WORKDIR:-}" && "${KEEP_DEMO:-0}" != "1" ]]; then
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

PACKET="$WORK/packet-etl-q3-v1"
INPUT="$WORK/quarterly_sales.csv"
LEDGER="$WORK/LANE-LEDGER.md"
cp "$HERE/input/quarterly_sales.csv" "$INPUT"

echo "== 1. Scaffold packet with init, pin input SHA-256, and commit PREREG to ledger =="
"${SO[@]}" init "$PACKET" --job-id ETL-Q3-V1 --writer etl-worker --reviewer independent-auditor
INPUT_SHA256="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$INPUT")"
printf '{"files": {"%s": "%s"}}\n' "$INPUT" "$INPUT_SHA256" > "$WORK/pinned-inputs.json"
{
  echo "# PREREG: quarterly sales ETL migration"
  echo
  echo "Written before the run. Gates are copied from gates.json and are not changed afterward."
  echo
  echo "- Pinned input: quarterly_sales.csv sha256 $INPUT_SHA256"
  echo "- Writer: etl-worker"
  echo "- Reviewer: independent-auditor (must differ from writer)"
  echo "- Promotion: human approval only"
  echo
  echo '```json-gates'
  cat "$HERE/gates.json"
  echo '```'
} > "$PACKET/PREREG.md"
printf 'REVIEW_ONLY / DERIVED_NOT_ACCEPTED\n\n# CLAIM\n\nThe quarterly sales CSV migrates with zero row loss, zero rejected rows, and reconciled totals.\n' > "$PACKET/CLAIM"
"${SO[@]}" prereg "$PACKET/PREREG.md" --ledger "$LEDGER" --job-id ETL-Q3-PREREG --owner release-planner --gates "$HERE/gates.json"
cat "$WORK/pinned-inputs.json"

echo
echo "== 2. Log dispatch, then run the worker =="
"${SO[@]}" ledger-append "$LEDGER" --job-id ETL-Q3-DISPATCH --owner release-planner --status IN_PROGRESS --notes "quarterly sales migration dispatched"
"${SO[@]}" ledger-append "$LEDGER" --job-id RULING-001 --owner founder --status RULING --notes "Releases require independent audit plus explicit human approval"
python3 "$HERE/worker.py" "$INPUT" "$PACKET"

echo
echo "== 3. Independent review gate (raw unrounded metrics, hash-bound REVIEW.md) =="
"${SO[@]}" review-gate --metrics "$PACKET/METRICS.json" --gates "$PACKET/PREREG.md" \
  --writer etl-worker --reviewer independent-auditor \
  --writer-verdict PASS --reviewer-verdict PASS \
  --result "$PACKET/RESULT.md" --out "$PACKET/REVIEW.md"

echo
echo "-- self-review must be rejected --"
if "${SO[@]}" review-gate --metrics "$PACKET/METRICS.json" --gates "$HERE/gates.json" \
  --writer etl-worker --reviewer etl-worker >/dev/null 2>&1; then
  echo "ERROR: self-review was accepted"; exit 1
else
  echo "self-review rejected as expected"
fi

echo
echo "== 4. Seal (SHA256SUMS), attest (in-toto v1), and verify (verdict + hashes + pinned input) =="
"${SO[@]}" seal "$PACKET"
"${SO[@]}" attest "$PACKET"
"${SO[@]}" verify "$PACKET" --require-review-only --require-verdict PASS --pinned-inputs "$WORK/pinned-inputs.json" --max-ext .bin=0

echo
echo "== 5. Hash-chained ledger: audit row, close-out gate, ledger-verify --expected-head, rulings index =="
"${SO[@]}" ledger-append "$LEDGER" --job-id ETL-Q3-AUDIT --owner independent-auditor --status PASS --notes "sealed packet verified; gates 5/5 on raw values"

echo "-- close-out must be refused while its required audit row is missing --"
if "${SO[@]}" ledger-append "$LEDGER" --job-id ETL-Q3-PRECHECK-CLOSEOUT --owner release-planner --status CLOSED \
  --requires-logged ETL-Q3-NOT-YET-AUDITED >/dev/null 2>&1; then
  echo "ERROR: close-out gate did not hold"; exit 1
else
  echo "close-out refused as expected: required audit row not logged"
fi

HEAD_JSON="$("${SO[@]}" ledger-append "$LEDGER" --job-id ETL-Q3-DISPATCH-CLOSEOUT --owner release-planner --status REVIEWED \
  --notes "technical gates cleared; release still awaits human approval" \
  --requires-logged ETL-Q3-AUDIT --json)"
HEAD_SHA="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["row_sha256"])' "$HEAD_JSON")"
"${SO[@]}" ledger-verify "$LEDGER" --expected-head "$HEAD_SHA"

echo "-- duplicate job id must be refused --"
if "${SO[@]}" ledger-append "$LEDGER" --job-id ETL-Q3-AUDIT --owner independent-auditor --status PASS >/dev/null 2>&1; then
  echo "ERROR: duplicate job id accepted"; exit 1
else
  echo "duplicate job id refused as expected"
fi

cat > "$WORK/queue.json" <<'EOF'
{"items": [
  {"job_id": "ETL-Q3-DISPATCH", "status": "IN_PROGRESS", "updated": "2026-10-01T00:00:00Z"},
  {"job_id": "ETL-Q4-DISPATCH", "status": "QUEUED", "updated": "2026-10-01T00:00:00Z"},
  {"job_id": "ETL-Q4-DISPATCH", "status": "QUEUED", "updated": "2026-10-01T00:00:00Z"}
]}
EOF
"${SO[@]}" rulings-index "$LEDGER" --out "$WORK/RULINGS-INDEX.md" --queue "$WORK/queue.json"

echo
echo "== 6. Optional add-on cli-lock: mutex logging and cooldown state =="
LOCKDIR="$WORK/locks"
"${SO[@]}" cli-lock --provider hosted-planner --lock-dir "$LOCKDIR" --cooldown-min 60 \
  --usage-pct 42 --max-usage-pct 80 --strip-api-keys -- python3 -c "print('model slot ran once')"
echo "-- second call inside the cooldown window must be refused --"
set +e
"${SO[@]}" cli-lock --provider hosted-planner --lock-dir "$LOCKDIR" --cooldown-min 60 \
  --usage-pct 42 --strip-api-keys -- python3 -c "print('should not run')"
rc=$?
set -e
if [[ $rc -ne 76 ]]; then echo "ERROR: expected cooldown refusal exit 76, got $rc"; exit 1; fi
echo "cooldown refusal exit code: $rc"
echo "-- usage cap must refuse --"
set +e
"${SO[@]}" cli-lock --provider hosted-auditor --lock-dir "$LOCKDIR" --usage-pct 85 -- python3 -c "print('should not run')"
rc=$?
set -e
if [[ $rc -ne 75 ]]; then echo "ERROR: expected usage-cap refusal exit 75, got $rc"; exit 1; fi
echo "usage-cap refusal exit code: $rc"

echo
echo "DEMO: PASS"
