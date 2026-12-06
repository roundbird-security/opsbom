# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-67: owner and mode of the files in /var/log, two levels deep. /var/log/wtmp, btmp and lastlog, and the rotated
# copies of wtmp and btmp there (.N or -YYYYMMDD, optionally .gz, .xz, .bz2 or .zst), may also be writable by the
# group when that group is utmp (login programs write them through that group); 664 at most. The group counts only
# when the gid of the file is the gid of the name utmp (getent), no other group entry has that gid, and the group has
# no members and is no account's primary group: else nobody but those programs could write through it
c_U-67() {
  local bad n=0 total rc u m ug="" uw="" gl gm pa rot='^/var/log/(wtmp|btmp)(\.[0-9]+|-[0-9]{8})(\.(gz|xz|bz2|zst))?$'
  scan_unusable && return
  gl="$(getent group utmp 2>/dev/null | head -n1)"; ug="$(printf '%s' "$gl" | cut -d: -f3)"
  case "$ug" in
    ''|*[!0-9]*) ug=""; uw="the group utmp was not found" ;;
    *) gm="$(getent group 2>/dev/null | awk -F: -v g="$ug" '$3 == g { n++; if ($4 != "") m = m (m == "" ? "" : ",") $4 } END { print n + 0 ":" m }')"
       pa="$(getent passwd 2>/dev/null | awk -F: -v g="$ug" '$4 == g { print $1 }' | head -n 5 | paste -sd, -)"
       if [ "${gm%%:*}" != 1 ]; then uw="gid $ug of utmp has ${gm%%:*} group entries"
       elif [ -n "${gm#*:}" ]; then uw="the group utmp has members (${gm#*:})"
       elif [ -n "$pa" ]; then uw="the group utmp is the primary group of $pa"; fi
       [ -z "$uw" ] || ug="" ;;
  esac
  find /var/log -maxdepth 2 -type f -print0 2>/dev/null | nl_safe > "$WORK_DIR/u67.list"; rc="${PIPESTATUS[0]}"
  total="$(wc -l < "$WORK_DIR/u67.list")"
  bad="$(while IFS= read -r f; do f="${f//$'\037'/$'\n'}"
      o="$(owner_of "$f")"; [ "$o" = root ] && mode_within "$f" 644 && continue
      case "$f" in /var/log/wtmp|/var/log/btmp|/var/log/lastlog) u=1 ;; *) u=""; [[ "$f" =~ $rot ]] && u=1 ;; esac
      [ -n "$u" ] && [ -n "$ug" ] && [ "$o" = root ] && [ "$(stat -Lc %g "$f" 2>/dev/null)" = "$ug" ] && [ "$(group_of "$f")" = utmp ] && mode_within "$f" 664 && continue
      if [ -n "$u" ]; then m="$(meta "$f")" && printf '%s gid=%s\n' "$m" "$(stat -Lc %g "$f" 2>/dev/null)"; else meta "$f"; fi; done < "$WORK_DIR/u67.list")"
  rm -f "$WORK_DIR/u67.list"
  n="$(printf '%s\n' "$bad" | sed '/^$/d' | wc -l)"
  ev "log files checked: $total, not root-owned or above 644: $n (wtmp, btmp, their rotated copies and lastlog: 664 at most with group utmp)"
  printf '%s\n' "$bad" | sed '/^$/d' | head -n 80 | ev_lines
  if [ -n "$uw" ]; then ev "write by the group utmp not accepted for wtmp, btmp and lastlog: $uw"; else ev "group utmp: gid $ug, no members, no account's primary group"; fi
  [ "$n" -gt 0 ] && { res FAIL "Log files are not root-owned or exceed 644; the logging daemon must keep write access"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "No problem in the log files readable without root; run as root to check every log directory"; return; }
  { [ "$rc" = 0 ] || [ "$total" -gt 0 ]; } || { res MANUAL "The walk of /var/log ended with an error and found nothing; check manually"; return; }
  res PASS "Log files are root-owned, 644 or less (wtmp, btmp, their rotated copies and lastlog 664 or less with group utmp)"
}

