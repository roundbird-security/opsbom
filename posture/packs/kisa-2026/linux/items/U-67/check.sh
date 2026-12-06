# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-67: owner and mode of the files in /var/log, two levels deep. /var/log/wtmp, btmp and lastlog, and the rotated
# copies of wtmp and btmp there (.N or -YYYYMMDD, optionally .gz, .xz, .bz2 or .zst), may also be writable by the
# group when that group is utmp (login programs write them through that group); 664 at most
c_U-67() {
  local bad n=0 total rc u rot='^/var/log/(wtmp|btmp)(\.[0-9]+|-[0-9]{8})(\.(gz|xz|bz2|zst))?$'
  scan_unusable && return
  find /var/log -maxdepth 2 -type f -print0 2>/dev/null | nl_safe > "$WORK_DIR/u67.list"; rc="${PIPESTATUS[0]}"
  total="$(wc -l < "$WORK_DIR/u67.list")"
  bad="$(while IFS= read -r f; do f="${f//$'\037'/$'\n'}"
      o="$(owner_of "$f")"; [ "$o" = root ] && mode_within "$f" 644 && continue
      case "$f" in /var/log/wtmp|/var/log/btmp|/var/log/lastlog) u=1 ;; *) u=""; [[ "$f" =~ $rot ]] && u=1 ;; esac
      [ -n "$u" ] && [ "$o" = root ] && [ "$(group_of "$f")" = utmp ] && mode_within "$f" 664 && continue
      meta "$f"; done < "$WORK_DIR/u67.list")"
  rm -f "$WORK_DIR/u67.list"
  n="$(printf '%s\n' "$bad" | sed '/^$/d' | wc -l)"
  ev "log files checked: $total, not root-owned or above 644: $n (wtmp, btmp, their rotated copies and lastlog: 664 at most with group utmp)"
  printf '%s\n' "$bad" | sed '/^$/d' | head -n 80 | ev_lines
  [ "$n" -gt 0 ] && { res FAIL "Log files not root-owned or above 644 (keep the logging daemon able to write)"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "No problem in the log files readable without root; run as root to check every log directory"; return; }
  { [ "$rc" = 0 ] || [ "$total" -gt 0 ]; } || { res MANUAL "The walk of /var/log ended with an error and found nothing; check manually"; return; }
  res PASS "Log files are root-owned, 644 or less (wtmp, btmp, their rotated copies and lastlog 664 or less with group utmp)"
}

