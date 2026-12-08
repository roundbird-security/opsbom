# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-23: filesystem walk for SUID and SGID files; owning package of the first 150 (dpkg-query or rpm)
c_U-23() {
  ev "$(scan_scope)"
  scan_unusable && return
  local all n unknown unchecked odd
  all="$(fs_find -type f -perm /6000)"
  n="$(printf '%s\n' "$all" | sed '/^$/d' | wc -l)"
  ev "SUID/SGID files found: $n"
  printf '%s\n' "$all" | sed '/^$/d' | head -n 150 | while IFS= read -r p; do
    p="${p//$'\037'/$'\n'}"; printf '%s package=%s\n' "$(meta "$p")" "$(pkg_owner "$p")"
  done > "$WORK_DIR/u23.tmp"
  ev_lines < "$WORK_DIR/u23.tmp"
  unknown="$(grep -c 'package=NONE' "$WORK_DIR/u23.tmp" 2>/dev/null)"; unchecked="$(grep -c 'package=UNKNOWN' "$WORK_DIR/u23.tmp" 2>/dev/null)"; rm -f "$WORK_DIR/u23.tmp"
  odd="$(printf '%s\n' "$all" | grep -E '^(/tmp|/var/tmp|/dev/shm|/home|/root)/' | head -n 20)"
  [ -n "$odd" ] && ev "in user-writable or home locations: $(echo $odd)"
  [ "$n" -gt 150 ] && ev "package ownership checked for the first 150 files only"
  if [ -n "$odd" ]; then res MANUAL "SUID/SGID files in user-writable or home locations; confirm their origin"; return; fi
  if [ "${unknown:-0}" -gt 0 ]; then res MANUAL "$unknown SUID/SGID files are not owned by any package; confirm their origin"; return; fi
  if [ "${unchecked:-0}" -gt 0 ]; then res MANUAL "Package ownership of $unchecked SUID/SGID files could not be checked"; return; fi
  [ "$n" -gt 150 ] && { res MANUAL "More than 150 SUID/SGID files; review the list"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "Files found in the directories readable without root belong to packages; run as root to walk every directory"; return; }
  [ "$n" = 0 ] && scan_failed_empty "" && return
  res PASS "All $n SUID/SGID files belong to installed packages; review the list for files not needed"
}

