# Shared helpers for the smoke scripts (sourced). Every recorded row is checked
# against its expected outcome; `finish` exits 1 if any row did not match.
#   ok          the transaction landed and succeeded
#   custom:N    it landed and failed with InstructionError Custom(N) (exact code)
#   error:TEXT  no successful transaction, and the CLI's error output contains
#               TEXT (refused before signing, rejected by the RPC, or never
#               confirmed); a dead validator or an unrelated CLI error does not
#               match
SMOKE_BAD=0
SMOKE_ROWS=0

# record LABEL EXPECT URL CLI_OUTPUT  -> appends one JSON row to $OUT/results.jsonl
record() {
  local label=$1 expect=$2 url=$3 out=$4 line row verdict
  line=$(printf '%s\n' "$out" | grep '^{' | tail -1 || true)
  [ -n "$line" ] || line=$(python3 -c 'import json,sys; t=sys.argv[1].strip().splitlines(); print(json.dumps({"error": t[-1] if t else ""}))' "$out")
  row=$(python3 - "$label" "$line" "$expect" "$url" <<'PY'
import json, sys
label, line, expect, url = sys.argv[1:]
d = json.loads(line)
d.update(case=label, expect=expect, url=url)
ok = d.get("ok") is True
if expect == "ok":
    d["pass"] = ok
elif expect.startswith("custom:"):
    want = int(expect.split(":", 1)[1])
    err = d.get("err") or {}
    ie = err.get("InstructionError") if isinstance(err, dict) else None
    d["pass"] = (not ok and "signature" in d and isinstance(ie, list) and len(ie) == 2
                 and isinstance(ie[1], dict) and ie[1].get("Custom") == want)
elif expect.startswith("error:"):
    d["pass"] = not ok and expect.split(":", 1)[1] in d.get("error", "")
else:
    d["pass"] = False
print(json.dumps(d))
PY
)
  printf '%s\n' "$row" | tee -a "$OUT/results.jsonl"
  SMOKE_ROWS=$((SMOKE_ROWS + 1))
  verdict=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["pass"])' "$row")
  if [ "$verdict" != True ]; then
    SMOKE_BAD=$((SMOKE_BAD + 1))
    echo "UNEXPECTED: $label (expected $expect)" >&2
  fi
}

finish() {
  echo "smoke: $((SMOKE_ROWS - SMOKE_BAD))/$SMOKE_ROWS rows as expected"
  [ "$SMOKE_BAD" -eq 0 ] && [ "$SMOKE_ROWS" -gt 0 ]
}
