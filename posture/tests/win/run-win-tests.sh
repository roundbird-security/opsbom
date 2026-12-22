#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Windows VM test suite for posture_check.ps1. Every scenario group runs in a fresh copy-on-write VM
# (tests/win/vm.sh) started from a read-only base image, so groups never see each other's changes.
#   unit             tests/win/unit.sh (PowerShell container): parse, encoding, options, masking, write guard
#   readonly-admin   elevated run, quick and -Full: the state digest (tests/win/state-digest.ps1) is identical
#                    before and after, and the NTFS change journal (tests/win/usn-diff.ps1) shows no file
#                    written outside the output directory beyond the listed operating system noise
#   readonly-user    the same as a standard user; no ERROR, items that need elevation are MANUAL
#   selection        -Severity H -Risk low runs exactly the matching items and records the selection
#   parent, notice   a missing parent of the output directory is exit 3; summary.txt carries the notice lines
#   timeout          an item held past -Timeout (a temporary copy of the checker with a sleep in that item) is
#                    MANUAL; the next item runs
#   weak             fixtures/weak.ps1 then expect/win-weak.expect or pc-weak.expect; planted secrets absent,
#                    planted address masked
#   keep-addresses   weak host with -KeepAddresses: the planted address appears (masking is the only filter)
#   harden           fixtures/harden.ps1 then expect/win-harden.expect or pc-harden.expect
# Then the report over every collected run, and with POSTURE_NODE_MODULES the result and CycloneDX schemas
# (without it those two checks are reported as SKIPPED).
#
# Usage: bash tests/win/run-win-tests.sh [base ...]     (default: every base from vm_bases)
#   POSTURE_WIN_PARALLEL   bases tested at the same time (default 3)
#   KEEP_FAILED=1          keep the VM of a failed group while the other groups run (the exit trap still
#                          destroys every VM the suite started)
#   SKIP_UNIT=1            skip the container unit tests
#   POSTURE_WIN_GROUPS     groups to run, comma separated: ro,weak,harden (default all)
#   POSTURE_VM_ROOT        required, see tests/win/vm.sh
#   POSTURE_WIN_ONLINE=1   keep the guest's default route during the read-only group (default: removed inside
#                          the guest, so that updaters do not write during the measurement)
#   POSTURE_CHECK_PS1      checker file to test (default posture_check.ps1; used to show that a test fails on an
#                          older copy)
#   POSTURE_WIN_LOGS=DIR   copy of the logs and fetched output directories of every base
#   REPORT_COPY=DIR        copy of the generated report
# Needs what tests/win/vm.sh needs, docker (unit) and python3. VMs are named posture-run-B-<base>-<group>-<n> and
# destroyed after each group and on exit.
# Output: one line per scenario, then "passed N, failed N, skipped N". Exit: 0 when nothing failed, 1 otherwise.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
# shellcheck source=vm.sh
. "$HERE/vm.sh"
WORK="$(mktemp -d -t posture-win.XXXXXX)"
mkdir -p "$WORK/collected" "$WORK/names"
cleanup() {
  local f n
  for f in "$WORK"/names/*; do [ -f "$f" ] || continue; while read -r n; do [ -n "$n" ] && vm_down "$n"; done < "$f"; done
  rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
BASES=("$@"); [ ${#BASES[@]} -gt 0 ] || mapfile -t BASES < <(vm_bases)
[ ${#BASES[@]} -gt 0 ] || { echo "no base images (tests/win/build-base.sh)"; exit 1; }
PAR="${POSTURE_WIN_PARALLEL:-3}"
FORBID=(--forbid 'S3cretCommunity99!' --forbid 'PLANTEDAUTOLOGONPW' --forbid 'PLANTEDTASKARG' --forbid 'PLANTEDRUNTOKEN')
PY=(python3 -I)
CHECK_PS1="${POSTURE_CHECK_PS1:-$ROOT/posture_check.ps1}"
GROUPS_SEL=",${POSTURE_WIN_GROUPS:-ro,weak,harden},"
want_group() { case "$GROUPS_SEL" in *",$1,"*) return 0 ;; *) return 1 ;; esac; }

# catalog id lists per baseline, as -List prints them (first column is what the validator needs)
for b in windows pc; do
  awk -F'\t' '!/^#/ && $1 != "id" && NF > 6 {print $1"\t"$2"\t"$3"\t"$4"\t"$5"\t"$6"\t"$7}' "$ROOT/catalog/kisa-$b-2026.tsv" > "$WORK/cat-$b.tsv"
done

PASSED=0; FAILED=0; SKIPPED=0; FAILURES=""
# slow_copy ITEM - temporary copy of the checker whose ITEM sleeps far past any time limit; prints its path
slow_copy() {
  local fn="c_${1//-/_}" out="$WORK/slow-$1.ps1"
  sed "s/^function $fn {/function $fn { Start-Sleep -Seconds 600;/" "$CHECK_PS1" > "$out"
  grep -q "^function $fn { Start-Sleep -Seconds 600;" "$out" || return 1
  echo "$out"
}
record() { # name rc details  (inside a base runner: appended to that base's result file)
  if [ -n "${RESFILE:-}" ]; then
    if [ "$2" = 0 ]; then printf 'ok\t%s\t\n' "$1" >> "$RESFILE"; else printf 'FAIL\t%s\t%s\n' "$1" "$(printf '%s' "$3" | tr '\n' ' ' | cut -c1-1500)" >> "$RESFILE"; fi
    return
  fi
  if [ "$2" = 0 ]; then PASSED=$((PASSED+1)); printf '  ok    %s\n' "$1"
  else FAILED=$((FAILED+1)); printf '  FAIL  %s\n%s\n' "$1" "$3" | sed '2,$s/^/        /'; FAILURES="$FAILURES $1"; fi
}

if [ "${SKIP_UNIT:-0}" != 1 ]; then
  echo "== unit (PowerShell container)"
  v="$(bash "$HERE/unit.sh" 2>&1)"; rc=$?
  record "unit: $(printf '%s\n' "$v" | tail -n1)" "$rc" "$(printf '%s\n' "$v" | grep -E 'FAIL' | head -20)"
fi

tags_of() { # base -> expect family tags
  case "$1" in
    ws2019) echo ws2019,server,en ;; ws2022) echo ws2022,server,ko ;; ws2025) echo ws2025,server,en ;;
    win10) echo win10,pc,en ;; win11) echo win11,pc,ko ;; *) echo "$1" ;;
  esac
}
# kind_of BASE - server or pc, which selects the catalog and the expect files
kind_of() { case "$1" in win*) echo pc ;; *) echo server ;; esac; }

# ---------------------------------------------------------------- helpers inside a base runner
G_FAILED=0
up() { # base group -> VM name (tracked for cleanup); copies the checker and the helpers to C:\posture
  local n
  n="$(vm_up "$1" "posture-run-B-$1-$2-$RANDOM")" || return 1
  echo "$n" >> "$NAMEFILE"
  vm_ssh "$n" admin 'if not exist C:\posture mkdir C:\posture' >/dev/null || return 1
  vm_ssh "$n" user 'whoami' >/dev/null || return 1   # first logon creates the tester profile before any measurement
  vm_put "$n" admin "$CHECK_PS1" 'C:/posture/posture_check.ps1' || return 1
  vm_put "$n" admin "$HERE/state-digest.ps1" 'C:/posture/state-digest.ps1' || return 1
  vm_put "$n" admin "$HERE/usn-diff.ps1" 'C:/posture/usn-diff.ps1' || return 1
  vm_put "$n" admin "$HERE/fixtures/weak.ps1" 'C:/posture/weak.ps1' || return 1
  vm_put "$n" admin "$HERE/fixtures/harden.ps1" 'C:/posture/harden.ps1' || return 1
  echo "$n"
}
down() { # name
  if [ "$G_FAILED" != 0 ] && [ "${KEEP_FAILED:-0}" = 1 ]; then echo "  kept VM $1" >&2; G_FAILED=0; return; fi
  vm_down "$1"; G_FAILED=0
}
# rec NAME RC DETAILS - record, and remember a failure for down
rec() { [ "$2" = 0 ] || G_FAILED=1; record "$@"; }
psx() { # name role args... : run a PowerShell file under C:\posture (or a full path) with arguments
  local n="$1" r="$2"; shift 2
  vm_ssh "$n" "$r" "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $*"
}
check() { # name role outdir [args...] : run the checker, fetch the output to $WORK/<label>
  local n="$1" r="$2" out="$3"; shift 3
  psx "$n" "$r" "C:\\posture\\posture_check.ps1 -o $out $*" > "$LOGDIR/$(basename "$out").log" 2>&1
}
fetch() { # name role remote local
  rm -rf "$4"; vm_get "$1" "$2" "$3" "$4" >/dev/null 2>&1 && [ -f "$4/results.json" ]
}
validate() { # dir kind [validator args...]
  local d="$1" k="$2"; shift 2
  local cat="$WORK/cat-windows.tsv"; [ "$k" = pc ] && cat="$WORK/cat-pc.tsv"
  "${PY[@]}" "$ROOT/tests/validate_results.py" "$d" --catalog "$cat" "$@"
}
# keep NAME DIR - collect a results.json for the report; mark NAME - current NTFS change journal position
keep() { mkdir -p "$WORK/collected/$1"; cp "$2/results.json" "$WORK/collected/$1/" 2>/dev/null; }
mark() { psx "$1" admin 'C:\posture\usn-diff.ps1 mark' 2>/dev/null | tr -d '\r' | tail -n1; }
# digest NAME FILE - security state digest of the guest into $LOGDIR/FILE; status_of DIR ID - status of one item
digest() { psx "$1" admin "C:\\posture\\state-digest.ps1 -Out C:\\posture\\$2" >/dev/null 2>&1 && vm_get "$1" admin "C:/posture/$2" "$LOGDIR/$2" >/dev/null 2>&1; }
status_of() { "${PY[@]}" -c "import json,sys; print({x['id']:x['status'] for x in json.load(open(sys.argv[1]))['results']}.get(sys.argv[2],''))" "$1/results.json" "$2"; }

# settle NAME - a freshly booted Windows changes its own state for a while (service start types, scheduled
# tasks, Defender and Store updates); wait until two digests taken 45 seconds apart are equal (at most 5 tries)
settle() {
  local i
  for i in 1 2 3 4 5; do
    digest "$1" settle-a.txt || return 0
    sleep 45
    digest "$1" settle-b.txt || return 0
    diff -q "$LOGDIR/settle-a.txt" "$LOGDIR/settle-b.txt" >/dev/null && return 0
  done
  echo "  note: $1 did not become quiet before the read-only measurement" >&2
  return 0
}

# readonly check: digest before/after identical and journal clean; args: name base label outdirs(comma) command...
readonly_run() {
  local n="$1" b="$2" label="$3" outs="$4"; shift 4
  local det="" rc=0 m1 m2 o
  digest "$n" "$label-before.txt" || { rec "$b $label: state digest" 1 "digest before failed"; return 1; }
  m1="$(mark "$n")"
  "$@"
  m2="$(mark "$n")"
  digest "$n" "$label-after.txt" || { rec "$b $label: state digest" 1 "digest after failed"; return 1; }
  if ! diff -q "$LOGDIR/$label-before.txt" "$LOGDIR/$label-after.txt" >/dev/null; then rc=1; det="state changed: $(diff "$LOGDIR/$label-before.txt" "$LOGDIR/$label-after.txt" | head -20 | tr '\n' ' ')"; fi
  rec "$b $label: security state unchanged ($(wc -l < "$LOGDIR/$label-before.txt") digest lines)" "$rc" "$det"
  rc=0; det=""
  case "$m1$m2" in *[!0-9]*|'') rec "$b $label: no file written outside the output" 1 "journal marks unreadable: [$m1] [$m2]"; return 1 ;; esac
  o="$(psx "$n" admin "C:\\posture\\usn-diff.ps1 diff -Start $m1 -End $m2 -Exclude $outs" 2>&1)"; rc=$?
  printf '%s\n' "$o" > "$LOGDIR/$label-usn.txt"
  [ "$rc" = 0 ] || det="$(printf '%s\n' "$o" | grep '^WRITE' | head -20 | tr '\n' ' ')"
  rec "$b $label: no file written outside the output ($(printf '%s\n' "$o" | tail -n1 | tr -d '\r'))" "$rc" "$det"
}

run_base() { # base
  local b="$1" k t n d v rc det
  k="$(kind_of "$b")"; t="$(tags_of "$b")"
  export RESFILE="$WORK/res-$b.txt" NAMEFILE="$WORK/names/$b" LOGDIR="$WORK/log-$b"
  : > "$RESFILE"; mkdir -p "$LOGDIR"

  # -- read-only as administrator (quick and -Full), standard user, selection
  if ! want_group ro; then :
  elif n="$(up "$b" ro)"; then
    # inside the guest only: drop its default route so that Windows Update, Edge, Store and Defender updaters
    # cannot download and install during the measurement (the host stays reachable on the NAT subnet);
    # POSTURE_WIN_ONLINE=1 keeps the route. The VM is thrown away after the group.
    [ "${POSTURE_WIN_ONLINE:-0}" = 1 ] || vm_ssh "$n" admin 'route delete 0.0.0.0' >/dev/null 2>&1
    settle "$n"
    readonly_run "$n" "$b" readonly-admin 'C:\posture\out-quick,C:\posture\out-full' \
      eval 'check "$n" admin "C:\\posture\\out-quick" -AssetId "$b-ro"; check "$n" admin "C:\\posture\\out-full" -Full -AssetId "$b-full"'
    for m in quick full; do
      d="$WORK/$b-$m"
      if fetch "$n" admin "C:/posture/out-$m" "$d"; then
        v="$(validate "$d" "$k")"; rc=$?
        [ "$("${PY[@]}" -c "import json,sys; print(json.load(open(sys.argv[1]))['run']['mode'])" "$d/results.json")" = "$m" ] || { rc=1; v="$v run.mode not $m"; }
        [ "$("${PY[@]}" -c "import json,sys; print(json.load(open(sys.argv[1]))['host']['root'])" "$d/results.json")" = True ] || { rc=1; v="$v not elevated over SSH"; }
        rec "$b readonly-admin $m: results valid, no ERROR" "$rc" "$v"; keep "$b-ro-$m" "$d"
      else rec "$b readonly-admin $m: results" 1 "no results.json ($(tail -n3 "$LOGDIR/out-$m.log" | tr '\n' ' '))"; fi
    done
    readonly_run "$n" "$b" readonly-user 'C:\Users\tester\out-user' \
      eval 'check "$n" user "C:\\Users\\tester\\out-user" -AssetId "$b-user"'
    d="$WORK/$b-user"
    if fetch "$n" user "C:/Users/tester/out-user" "$d"; then
      v="$(validate "$d" "$k")"; rc=$?
      [ "$("${PY[@]}" -c "import json,sys; print(json.load(open(sys.argv[1]))['host']['root'])" "$d/results.json")" = False ] || { rc=1; v="$v host.root not false"; }
      if [ "$k" = server ]; then ids="W-05 W-11 W-12 W-40 W-49"; else ids="PC-08"; fi
      for i in $ids; do s="$(status_of "$d" "$i")"; [ "$s" = MANUAL ] || { rc=1; v="$v $i is $s (want MANUAL without elevation)"; }; done
      rec "$b readonly-user: no ERROR, elevated items MANUAL" "$rc" "$v"
    else rec "$b readonly-user: results" 1 "no results.json ($(tail -n3 "$LOGDIR/out-user.log" | tr '\n' ' '))"; fi
    check "$n" admin 'C:\posture\out-sel' -Severity H -Risk low
    d="$WORK/$b-sel"
    if fetch "$n" admin "C:/posture/out-sel" "$d"; then
      local want; want="$(awk -F'\t' '$2=="H" && $6=="L" {printf "%s%s", s, $1; s=","}' "$WORK/cat-$( [ "$k" = pc ] && echo pc || echo windows).tsv")"
      v="$(validate "$d" "$k" --only "$want")"; rc=$?
      sel="$("${PY[@]}" -c "import json,sys; r=json.load(open(sys.argv[1]))['run']; print(r['severity'], r['risk'])" "$d/results.json")"
      [ "$sel" = "H L" ] || { rc=1; v="$v selection recorded as [$sel]"; }
      rec "$b selection: -Severity H -Risk low ($(printf '%s' "$want" | tr ',' '\n' | wc -l) items)" "$rc" "$v"
    else rec "$b selection: results" 1 "no results.json"; fi
    # per-item time limit: the hooked item stops as MANUAL and the next item still runs in a fresh runspace
    local tid1=W-02 tid2=W-13; [ "$k" = pc ] && { tid1=PC-03; tid2=PC-12; }
    local sc; sc="$(slow_copy "$tid1")" && vm_put "$n" admin "$sc" 'C:/posture/posture_check_slow.ps1'
    psx "$n" admin "C:\\posture\\posture_check_slow.ps1 -o C:\\posture\\out-tmo -Only $tid1,$tid2 -Timeout 5" > "$LOGDIR/out-tmo.log" 2>&1
    d="$WORK/$b-tmo"
    if fetch "$n" admin "C:/posture/out-tmo" "$d"; then
      s1="$(status_of "$d" "$tid1")"; s2="$(status_of "$d" "$tid2")"; rc=0; v=""
      [ "$s1" = MANUAL ] && grep -q 'time limit' "$d/results.json" || { rc=1; v="$tid1 is $s1 (want MANUAL, time limit)"; }
      case "$s2" in PASS|FAIL) ;; *) rc=1; v="$v $tid2 is $s2 after the timeout" ;; esac
      rec "$b timeout: slow item MANUAL, next item still judged" "$rc" "$v"
    else rec "$b timeout: results" 1 "no results.json ($(tail -n3 "$LOGDIR/out-tmo.log" | tr '\n' ' '))"; fi
    # output directory whose parent is missing: exit 3 and nothing created
    psx "$n" admin "C:\\posture\\posture_check.ps1 -o C:\\posture\\no-such-parent\\out -Only $tid2" > "$LOGDIR/out-parent.log" 2>&1; rc=$?
    v=""; [ "$rc" = 3 ] || v="exit $rc (want 3): $(tail -n2 "$LOGDIR/out-parent.log" | tr '\r\n' '  ')"
    vm_ssh "$n" admin 'if exist C:\posture\no-such-parent (exit 1) else (exit 0)' >/dev/null 2>&1 || v="$v the missing parent directory was created"
    rec "$b parent directory missing: exit 3, nothing created" "$([ -z "$v" ] && echo 0 || echo 1)" "$v"
    # notice lines in summary.txt: English and Korean, valid UTF-8 without BOM
    v="$("${PY[@]}" -c "
import sys
b = open(sys.argv[1], 'rb').read()
if b[:3] == b'\\xef\\xbb\\xbf': print('BOM present')
t = b.decode('utf-8')
for s in ('Automated checks written with reference to the KISA guide', 'Not issued or endorsed by KISA', sys.argv[2]):
    if s not in t: print('missing: ' + s)
" "$WORK/$b-quick/summary.txt" 'KISA 상세가이드를 참고한 자동 점검 스크립트' 2>&1)"
    rec "$b summary.txt notice (English and Korean, UTF-8)" "$([ -z "$v" ] && echo 0 || echo 1)" "$v"
    down "$n"
  else rec "$b readonly: VM start" 1 "vm_up failed"; fi

  # -- weak fixture, keep-addresses
  if ! want_group weak; then :
  elif n="$(up "$b" weak)"; then
    v="$(psx "$n" admin 'C:\posture\weak.ps1' 2>&1)"; rc=$?
    printf '%s\n' "$v" > "$LOGDIR/weak-fixture.log"
    rec "$b weak fixture applied" "$rc" "$(printf '%s\n' "$v" | grep 'fixture FAIL')"
    check "$n" admin 'C:\posture\out-weak' -AssetId "$b-weak"
    d="$WORK/$b-weak"
    if fetch "$n" admin "C:/posture/out-weak" "$d"; then
      exp="$ROOT/tests/expect/win-weak.expect"; [ "$k" = pc ] && exp="$ROOT/tests/expect/pc-weak.expect"
      v="$(validate "$d" "$k" --expect "$exp" --family "$t" "${FORBID[@]}" --forbid '10.20.30.40' --require '<ipv4>')"; rc=$?
      rec "$b weak: expected FAILs, secrets absent, address masked" "$rc" "$v"; keep "$b-weak" "$d"
      if [ "$k" = pc ]; then
        # PC-17 names each signed-in user by account like PC-09 and PC-16, not by the SID
        v="$(python3 -I -c 'import json, re, sys
ev = [l for x in json.load(open(sys.argv[1], encoding="utf-8"))["results"] if x["id"] == "PC-17" for l in x["evidence"] if "DisableAutoplay" in l]
bad = [l for l in ev if not re.match(r"^[^ \\]+\\[^ ]+ DisableAutoplay: ", l)]
print("; ".join(bad) if ev else "no DisableAutoplay evidence"); sys.exit(1 if bad or not ev else 0)' "$d/results.json")"; rc=$?
        rec "$b weak: PC-17 names the signed-in users by account" "$rc" "$v"
      fi
    else rec "$b weak: results" 1 "no results.json ($(tail -n3 "$LOGDIR/out-weak.log" | tr '\n' ' '))"; fi
    local kid=W-41; [ "$k" = pc ] && kid=PC-06
    check "$n" admin 'C:\posture\out-keep' -KeepAddresses -Only "$kid"
    d="$WORK/$b-keep"
    if fetch "$n" admin "C:/posture/out-keep" "$d"; then
      v="$(validate "$d" "$k" --only "$kid" --require '10.20.30.40')"; rc=$?
      rec "$b keep-addresses: planted address kept ($kid)" "$rc" "$v"
    else rec "$b keep-addresses: results" 1 "no results.json"; fi
    down "$n"
  else rec "$b weak: VM start" 1 "vm_up failed"; fi

  # -- harden fixture
  if ! want_group harden; then :
  elif n="$(up "$b" hard)"; then
    v="$(psx "$n" admin 'C:\posture\harden.ps1' 2>&1)"; rc=$?
    printf '%s\n' "$v" > "$LOGDIR/harden-fixture.log"
    rec "$b harden fixture applied" "$rc" "$(printf '%s\n' "$v" | grep 'fixture FAIL')"
    check "$n" admin 'C:\posture\out-hard' -AssetId "$b-harden"
    d="$WORK/$b-hard"
    if fetch "$n" admin "C:/posture/out-hard" "$d"; then
      exp="$ROOT/tests/expect/win-harden.expect"; [ "$k" = pc ] && exp="$ROOT/tests/expect/pc-harden.expect"
      v="$(validate "$d" "$k" --expect "$exp" --family "$t")"; rc=$?
      rec "$b harden: expected PASSes" "$rc" "$v"; keep "$b-harden" "$d"
    else rec "$b harden: results" 1 "no results.json ($(tail -n3 "$LOGDIR/out-hard.log" | tr '\n' ' '))"; fi
    down "$n"
  else rec "$b harden: VM start" 1 "vm_up failed"; fi

  [ -n "${POSTURE_WIN_LOGS:-}" ] && { mkdir -p "$POSTURE_WIN_LOGS"; cp -r "$LOGDIR" "$POSTURE_WIN_LOGS/" 2>/dev/null; cp -r "$WORK/$b-"* "$POSTURE_WIN_LOGS/" 2>/dev/null; }
  return 0
}

echo "== bases: ${BASES[*]} (up to $PAR at a time)"
running=0
for b in "${BASES[@]}"; do
  ( run_base "$b" ) > "$WORK/run-$b.out" 2>&1 &
  running=$((running+1))
  if [ "$running" -ge "$PAR" ]; then wait -n; running=$((running-1)); fi
done
wait
for b in "${BASES[@]}"; do
  echo "== $b"
  while IFS=$'\t' read -r st name det; do
    if [ "$st" = ok ]; then record "$name" 0 ""; else record "$name" 1 "$det"; fi
  done < "$WORK/res-$b.txt" 2>/dev/null
  [ -s "$WORK/res-$b.txt" ] || record "$b: no scenario ran" 1 "$(tail -n5 "$WORK/run-$b.out" 2>/dev/null)"
done

# report over every collected run: HTML and CSV written, CycloneDX valid against the 1.7 schema
if [ -n "$(ls "$WORK/collected" 2>/dev/null)" ]; then
  echo "== report"
  rep="$WORK/report"; rc=0; det=""
  "${PY[@]}" "$ROOT/posture_report.py" "$WORK/collected" -o "$rep" --cdx >/dev/null 2>"$WORK/rlog" || { rc=1; det="$(cat "$WORK/rlog")"; }
  for f in report.html matrix.csv findings.csv posture.cdx.json; do [ -s "$rep/$f" ] || { rc=1; det="$det missing $f"; }; done
  for s in "${FORBID[@]}"; do [ "$s" = --forbid ] && continue; grep -rqF -- "$s" "$rep" && { rc=1; det="$det secret in report: $s"; }; done
  record "report html/csv/cdx over $(ls "$WORK/collected" | wc -l) runs" "$rc" "$det"
  v="$("${PY[@]}" "$ROOT/tests/summary_ko_check.py" "$WORK/collected")"; record "every verdict summary has a Korean text" $? "$v"
  if [ -n "${POSTURE_NODE_MODULES:-}" ] && command -v node >/dev/null 2>&1; then
    v="$(node "$ROOT/tests/validate-cdx.cjs" "$rep/posture.cdx.json" "$POSTURE_NODE_MODULES")"; record "report cyclonedx 1.7 schema" $? "$v"
    v="$(node "$ROOT/tests/validate-result-schema.cjs" "$POSTURE_NODE_MODULES" "$WORK"/collected/*/results.json)"; record "results.json schema" $? "$v"
  else
    SKIPPED=$((SKIPPED+2))
    echo "  SKIPPED report cyclonedx 1.7 schema, results.json schema: NOT VERIFIED IN THIS RUN"
    echo "          (set POSTURE_NODE_MODULES to a node_modules directory with ajv, ajv-formats and @cyclonedx/cyclonedx-library; node is needed)"
  fi
  [ -n "${REPORT_COPY:-}" ] && cp -r "$rep" "$REPORT_COPY"
fi

echo
echo "passed $PASSED, failed $FAILED, skipped $SKIPPED${FAILURES:+ :$FAILURES}"
[ "$FAILED" = 0 ]
