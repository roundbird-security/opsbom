# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-26: walk of /dev for regular files (shm, mqueue, hugepages and pts are not walked)
c_U-26() {
  scan_unusable && return
  local list rc; list="$(find /dev \( -path /dev/shm -o -path /dev/mqueue -o -path /dev/hugepages -o -path /dev/pts \) -prune -o -type f -print0 2>/dev/null | nl_safe; exit "${PIPESTATUS[0]}")"; rc=$?
  if [ -n "$list" ]; then printf '%s\n' "$list" | head -n 50 | while IFS= read -r p; do p="${p//$'\037'/$'\n'}"; meta "$p"; done | ev_lines; res MANUAL "Regular files exist in /dev; confirm they are expected"; return; fi
  [ "$rc" = 0 ] || { res MANUAL "The walk of /dev ended with an error and found nothing; check manually"; return; }
  res PASS "No regular files in /dev"
}

