# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# ---------------------------------------------------------------- output
# jstr escapes backslash, quote, tab and newline only; ev, run_item and the main section remove the other
# control characters from the values they pass
jstr() { # JSON string from argument
  printf '%s' "$1" | tr -d '\r' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e "s/$(printf '\t')/\\\\t/g" | awk 'BEGIN{ORS=""} { if (NR>1) print "\\n"; print }' | sed 's/^/"/; s/$/"/'
  [ -n "$1" ] || printf '""'
}
# jbool VALUE - true for 1, false otherwise
jbool() { [ "$1" = 1 ] && printf true || printf false; }
# ev_json FILE - evidence lines as JSON strings: the first EV_MAX lines and the omission marker (lines appended
# from pipeline subshells are not counted by ev, so the limit is applied here)
ev_json() {
  local line efirst=1 n
  n="$(wc -l < "$1" 2>/dev/null)"; n="${n:-0}"
  { head -n "$EV_MAX" "$1"; [ "$n" -gt "$EV_MAX" ] && printf '%s\n' "... (more lines omitted)"; } 2>/dev/null |
    while IFS= read -r line; do [ "$efirst" = 1 ] || printf ', '; efirst=0; jstr "$line"; done
}
sel_str() { local s="${1#,}"; printf '%s' "${s%,}"; }  # ",H,M," -> "H,M"
# build_json - tool.build from BUILD_OFFICIAL and PACKS: {"official": BOOL, "packs": [{"id", "version", "kind", "sha256"}]}
# (the generator writes only values that need no JSON escaping)
build_json() {
  printf '{"official": %s, "packs": [' "$(jbool "$BUILD_OFFICIAL")"
  printf '%s\n' "$PACKS" | awk -F'|' 'NF { printf "%s{\"id\": \"%s\", \"version\": \"%s\", \"kind\": \"%s\", \"sha256\": \"%s\"}", (n++ ? ", " : ""), $1, $2, $3, $6 }'
  printf ']}'
}
# refs_json ID - ', "refs": {"FRAMEWORK": ["REF", ...], ...}' from MAPPINGS for an item with references, nothing otherwise
refs_json() {
  printf '%s\n' "$MAPPINGS" | awk -F'|' -v i="$1" '$1 == i { m = split($3, a, ","); s = ""
      for (k = 1; k <= m; k++) s = s (k > 1 ? ", " : "") "\"" a[k] "\""
      out = out (out == "" ? "" : ", ") "\"" $2 "\": [" s "]" }
    END { if (out != "") printf ", \"refs\": {%s}", out }'
}
# profiles_json - the --profile ids as JSON strings, comma separated (nothing without --profile)
profiles_json() { [ -z "$PROFILE_LIST" ] || printf '"%s"' "$PROFILE_LIST" | sed 's/,/", "/g'; }
csvq() { printf '%s' "${1//\"/\"\"}"; }               # CSV field content: quotes doubled
set -C   # the result files are new files: an existing file or symbolic link is never written through
# notice at the end of summary.txt
NOTICE='Automated checks written with reference to the KISA guide (KISA 상세가이드를 참고한 자동 점검 스크립트).
Not issued or endorsed by KISA. A result is the outcome of an automated check, not a determination under any law, regulation or evaluation scheme.'

# results.json (opsbom-posture/1): items in catalog order, only those that ran; tool.build, the pack and refs of each
# item and the top-level profiles are added after the fields of the first release, which keep their place
{
  printf '{\n  "schema": "%s",\n' "$SCHEMA_ID"
  printf '  "tool": {"name": "opsbom-posture", "version": "%s", "build": %s},\n' "$POSTURE_CHECK_VERSION" "$(build_json)"
  printf '  "baseline": {"id": "%s", "extension": "%s"},\n' "$BASELINE_ID" "$EXTENSION_ID"
  printf '  "host": {"key": %s, "keyIsAssetId": %s, "osId": %s, "osVersion": %s, "osName": %s, "osFamily": "%s", "kernel": %s, "arch": %s, "platform": "%s", "root": %s},\n' \
    "$(jstr "$HOST_KEY")" "$(jbool "$([ -n "$ASSET_ID" ] && echo 1)")" "$(jstr "$OS_ID")" "$(jstr "$OS_VERSION")" "$(jstr "$OS_NAME")" "$OS_FAMILY" \
    "$(jstr "$(uname -r)")" "$(jstr "$(uname -m)")" "$PLATFORM" "$(jbool "$IS_ROOT")"
  printf '  "run": {"started": "%s", "finished": "%s", "mode": "%s", "severity": "%s", "risk": "%s", "only": %s, "skip": %s, "keepAddresses": %s, "maskHostname": %s, "timeoutSeconds": %s},\n' \
    "$STARTED" "$FINISHED" "$([ "$FULL" = 1 ] && echo full || echo quick)" "$(sel_str "$SEV_SEL")" "$(sel_str "$RISK_SEL")" "$(jstr "$ONLY")" "$(jstr "$SKIP")" "$(jbool "$KEEP_ADDR")" "$(jbool "$MASK_HOST")" "$TIMEOUT"
  printf '  "summary": {'
  first=1
  for st in PASS FAIL MANUAL NA ERROR; do
    c=$(cat "$WORK_DIR"/*.status 2>/dev/null | grep -cx "$st")
    [ "$first" = 1 ] || printf ', '; first=0; printf '"%s": %s' "$st" "$c"
  done
  printf '},\n  "results": [\n'
  first=1
  printf '%s\n' "$CATALOG" | while IFS='|' read -r id sev cat pol ctl risk pack _flags title; do
    [ -f "$WORK_DIR/$id.status" ] || continue
    [ "$first" = 1 ] || printf ',\n'; first=0
    printf '    {"id": "%s", "severity": "%s", "category": "%s", "policy": %s, "control": "%s", "risk": "%s", "title": %s, "status": "%s", "summary": %s, "durationMs": %s, "evidence": [' \
      "$id" "$sev" "$cat" "$(jbool "$pol")" "$ctl" "$risk" "$(jstr "$title")" "$(cat "$WORK_DIR/$id.status")" "$(jstr "$(cat "$WORK_DIR/$id.summary")")" "$(cat "$WORK_DIR/$id.ms" 2>/dev/null || echo 0)"
    ev_json "$WORK_DIR/$id.evidence"
    printf '], "pack": "%s"%s}' "$pack" "$(refs_json "$id")"
  done
  printf '\n  ],\n  "profiles": [%s]\n}\n' "$(profiles_json)"
} > results.json || die "cannot write results.json" 3

# results.csv: one row per item, every field quoted
{
  printf 'host,id,severity,category,status,title,summary,risk,control\n'
  printf '%s\n' "$CATALOG" | while IFS='|' read -r id sev cat pol ctl risk _pack _flags title; do
    [ -f "$WORK_DIR/$id.status" ] || continue
    printf '"%s","%s","%s","%s","%s","%s","%s","%s","%s"\n' "$(csvq "$HOST_KEY")" "$id" "$sev" "$cat" "$(cat "$WORK_DIR/$id.status")" "$(csvq "$title")" "$(sed 's/"/""/g' "$WORK_DIR/$id.summary")" "$risk" "$ctl"
  done
} > results.csv || die "cannot write results.csv" 3

# summary.txt: counts per status, FAIL items by severity, the notice
{
  printf 'opsbom-posture %s  baseline %s + %s\n' "$POSTURE_CHECK_VERSION" "$BASELINE_ID" "$EXTENSION_ID"
  printf 'host %s  %s  platform %s  root %s  mode %s\n' "$HOST_KEY" "$OS_NAME" "$PLATFORM" "$IS_ROOT" "$([ "$FULL" = 1 ] && echo full || echo quick)"
  printf 'started %s  finished %s\n' "$STARTED" "$FINISHED"
  [ -n "$SEV_SEL$RISK_SEL$ONLY$SKIP$PROFILE_LIST" ] && printf 'selection severity=%s risk=%s only=%s skip=%s%s\n' "$(sel_str "$SEV_SEL")" "$(sel_str "$RISK_SEL")" "$ONLY" "$SKIP" "${PROFILE_LIST:+ profile=$PROFILE_LIST}"
  printf '\n' 
  for st in FAIL MANUAL ERROR PASS NA; do printf '%-6s %s\n' "$st" "$(cat "$WORK_DIR"/*.status 2>/dev/null | grep -cx "$st")"; done
  printf '\nFAIL items (severity H first; risk = operational impact of the fix)\n'
  for sv in H M L; do
    printf '%s\n' "$CATALOG" | while IFS='|' read -r id sev cat pol ctl risk _pack _flags title; do
      [ "$sev" = "$sv" ] && [ "$(cat "$WORK_DIR/$id.status" 2>/dev/null)" = FAIL ] && printf '  %s [%s risk %s] %s - %s\n' "$id" "$sev" "$risk" "$title" "$(cat "$WORK_DIR/$id.summary")"
    done
  done
  printf '\n%s\n' "$NOTICE"
} > summary.txt || die "cannot write summary.txt" 3

# stderr.log: what the items wrote to stderr, control characters removed and addresses masked
if [ -s "$WORK_DIR/stderr.log" ]; then tr -d '\000-\010\013-\037\177' < "$WORK_DIR/stderr.log" | mask | u8 > stderr.log; fi
cat summary.txt >&2
log "results: $OUT_DIR"
exit 0
