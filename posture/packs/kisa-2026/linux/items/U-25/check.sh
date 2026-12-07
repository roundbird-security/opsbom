# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-25: filesystem walk for world-writable regular files
c_U-25() {
  ev "$(scan_scope)"
  scan_unusable && return
  local list; list="$(fs_find -type f -perm -0002)"
  if [ -n "$list" ]; then
    ev "world-writable files: $(printf '%s\n' "$list" | wc -l)"
    printf '%s\n' "$list" | head -n 150 | while IFS= read -r p; do p="${p//$'\037'/$'\n'}"; meta "$p"; done | ev_lines
    res MANUAL "World-writable files exist; confirm each one is intended"; return
  fi
  [ "$IS_ROOT" = 1 ] || { res MANUAL "None found in the directories readable without root; run as root to walk every directory"; return; }
  scan_failed_empty "$list" && return
  res PASS "No world-writable regular files"
}

