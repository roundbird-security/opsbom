# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# ---------------------------------------------------------------- main
# host name without a name lookup (no hostname -f); control characters removed before the value reaches JSON
HOSTNAME_RAW="$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || uname -n)"
HOSTNAME_RAW="$(printf '%s' "$HOSTNAME_RAW" | tr -d '\000-\037\177' | u8)"
HOST_KEY="${ASSET_ID:-$HOSTNAME_RAW}"
OS_NAME="$(printf '%s' "$OS_NAME" | tr -d '\000-\037\177' | u8)"
OS_ID="$(printf '%s' "$OS_ID" | tr -d '\000-\037\177' | u8)"; OS_VERSION="$(printf '%s' "$OS_VERSION" | tr -d '\000-\037\177' | u8)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
[ -n "$OUT_DIR" ] || OUT_DIR="./posture-$(printf '%s' "$HOST_KEY" | tr -c 'A-Za-z0-9._-' '_')-$STAMP"
# a relative name gets a ./ prefix, so that a name beginning with - is never read as an option
case "$OUT_DIR" in /*|./*|../*) ;; *) OUT_DIR="./$OUT_DIR" ;; esac
[ -e "$OUT_DIR" ] && die "output directory already exists: $OUT_DIR" 3
PARENT_DIR="$(dirname "$OUT_DIR")"
[ -d "$PARENT_DIR" ] || die "the parent directory of the output directory does not exist: $PARENT_DIR" 3
# as root: refuse a parent directory that a user other than root can write to, unless it is root's and sticky (/tmp);
# such a user could replace the output directory with a link between its creation and the writes
if [ "$IS_ROOT" = 1 ]; then
  _pm="$(stat -Lc '%u %a' "$PARENT_DIR" 2>/dev/null)" || die "cannot read the parent directory: $PARENT_DIR" 3
  if [ "${_pm% *}" != 0 ] || { [ $(( 8#${_pm#* } & 8#022 )) -ne 0 ] && [ $(( 8#${_pm#* } & 8#1000 )) -eq 0 ]; }; then
    die "the parent directory $(cd -P -- "$PARENT_DIR" 2>/dev/null && pwd) can be written to by a user other than root; use a directory that only root can write to" 3
  fi
fi
SELF="$(readlink -f "$0" 2>/dev/null || echo "$0")"
mkdir -m 700 "$OUT_DIR" 2>/dev/null || die "cannot create $OUT_DIR" 3
# everything below is written relative to the output directory, which stays the working directory: a path
# renamed or replaced after this point does not redirect the writes
cd -P -- "$OUT_DIR" 2>/dev/null || die "cannot enter $OUT_DIR" 3
# the directory entered is the one created above: owned by this user and empty
{ [ -O . ] && [ -z "$(ls -A . 2>/dev/null)" ]; } || die "the output directory $OUT_DIR was replaced while it was created" 3
OUT_DIR="$(pwd)"
WORK_DIR=.work; mkdir -m 700 "$WORK_DIR" || die "cannot create the work directory" 3
# the work directory (process and port snapshots) is removed on exit and on INT, TERM and HUP; only SIGKILL leaves it
trap 'rm -rf "$WORK_DIR"' EXIT
trap 'exit 130' INT TERM HUP

# Lowest priority for this process and its children
renice -n 19 -p $$ >/dev/null 2>&1 || true
command -v ionice >/dev/null 2>&1 && ionice -c 3 -p $$ >/dev/null 2>&1 || true

# items run in a child under timeout only when this script is a file and timeout exists
CAN_FORK=0; [ -f "$SELF" ] && command -v timeout >/dev/null 2>&1 && CAN_FORK=1
PLATFORM="$(detect_platform)"
STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
log "opsbom-posture $POSTURE_CHECK_VERSION on $OS_NAME (platform $PLATFORM, root=$IS_ROOT, mode $([ "$FULL" = 1 ] && echo full || echo quick))"
[ "$IS_ROOT" = 1 ] || log "not running as root: items that need root are reported as MANUAL"
# items flagged fs-scan in the catalog walk the filesystem: they get 5x the time limit, and are not run without one
FS_SCAN_TEXT="$(flagged_text fs-scan)"; _verb=are; case "$FS_SCAN_TEXT" in *" "*) ;; *) _verb=is ;; esac
[ "$CAN_FORK" = 1 ] || log "no time limit can be enforced (timeout missing or not started from a file)${FS_SCAN_TEXT:+: $FS_SCAN_TEXT $_verb reported as MANUAL}"
export PC_FULL="$FULL" PC_KEEP_ADDR="$KEEP_ADDR" PC_MASK_HOST_RE="$MASK_HOST_RE"
# one snapshot for every item; listen_ports reads ports.txt once it exists, so it is written under another name
build_proc_snapshot > "$WORK_DIR/procs.tsv"
listen_ports > "$WORK_DIR/ports.tmp" && mv "$WORK_DIR/ports.tmp" "$WORK_DIR/ports.txt"
build_socket_owners > "$WORK_DIR/sockowners.txt"

# each selected item in catalog order: timeout sends TERM at the limit and KILL 5 seconds later (exit 124 or
# 137, recorded as MANUAL); a child that leaves no status file is ERROR; durations in milliseconds
for id in $(selected_catalog | cut -d'|' -f1); do
  fs_scan=0; has_flag "$id" fs-scan && fs_scan=1
  t="$TIMEOUT"; [ "$fs_scan" = 1 ] && t=$((TIMEOUT * 5))
  s0="$(date +%s%N)"
  if [ "$CAN_FORK" = 1 ]; then
    child=(--run-one "$id" --work "$WORK_DIR"); [ "$FULL" = 1 ] && child+=(--full); [ "$KEEP_ADDR" = 1 ] && child+=(--keep-addresses); [ "$MASK_HOST" = 1 ] && child+=(--mask-hostname)
    timeout -k 5 "$t" "$BASH" "$SELF" "${child[@]}" </dev/null 2>>"$WORK_DIR/stderr.log"
    rc=$?
    if [ "$rc" = 124 ] || [ "$rc" = 137 ]; then echo MANUAL > "$WORK_DIR/$id.status"; echo "time limit of ${t}s reached; check manually or rerun with a larger --timeout" > "$WORK_DIR/$id.summary"; fi
  else
    if [ "$fs_scan" = 1 ]; then
      : > "$WORK_DIR/$id.evidence"; echo MANUAL > "$WORK_DIR/$id.status"
      echo "filesystem scan not run: no time limit can be enforced (timeout command missing or the script was not started from a file)" > "$WORK_DIR/$id.summary"
    else
      ( run_item "$id" ) </dev/null 2>>"$WORK_DIR/stderr.log"
    fi
  fi
  s1="$(date +%s%N)"
  echo $(( (s1 - s0) / 1000000 )) > "$WORK_DIR/$id.ms"
  [ -f "$WORK_DIR/$id.status" ] || { echo ERROR > "$WORK_DIR/$id.status"; echo "item process failed" > "$WORK_DIR/$id.summary"; }
  printf '[*] %-5s %-6s %s\n' "$id" "$(cat "$WORK_DIR/$id.status")" "$(cat "$WORK_DIR/$id.summary")" >&2
done
FINISHED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

