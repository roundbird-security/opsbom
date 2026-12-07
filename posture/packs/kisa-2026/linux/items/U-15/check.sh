# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-15: filesystem walk for files without an owner or group (find -nouser -nogroup)
c_U-15() {
  ev "$(scan_scope)"
  scan_unusable && return
  local list; list="$(fs_find \( -nouser -o -nogroup \))"
  if [ -n "$list" ]; then
    ev "files without an owner or group: $(printf '%s\n' "$list" | wc -l)"
    printf '%s\n' "$list" | head -n 100 | while IFS= read -r p; do p="${p//$'\037'/$'\n'}"; s="$(stat -c 'uid=%u gid=%g' "$p" 2>/dev/null)" && echo "$(esc_name "$p") $s"; done | ev_lines
    res FAIL "Files without an owner or group exist"; return
  fi
  [ "$IS_ROOT" = 1 ] || { res MANUAL "None found in the directories readable without root; run as root to walk every directory"; return; }
  scan_failed_empty "$list" && return
  res PASS "No files without an owner or group"
}

