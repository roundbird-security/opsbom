# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-67: owner and mode of the files in /var/log, two levels deep. /var/log/wtmp, btmp and lastlog, and the rotated
# copies of wtmp and btmp there (.N or -YYYYMMDD, optionally .gz, .xz, .bz2 or .zst), may also be writable by the
# group when that group is utmp (login programs write them through that group); 664 at most and without an access ACL
# (acl_state: an ACL entry can give write access to anyone, and an ACL that is not read is not accepted). The group
# counts only when the gid of the file is the gid of the name utmp (getent), no other group entry has that gid, and
# the group has no members (listed, or carried by the lookup by name) and is no account's primary group: else nobody
# but those programs could write through it. When nsswitch.conf names a source whose accounts and groups getent may
# not list (nss_unlisted), the exemption is not decided: MANUAL when it is what keeps the result from FAIL
c_U-67() {
  local bad n=0 nu total rc u m a ug="" uw="" un="" gl gm gb pa rot='^/var/log/(wtmp|btmp)(\.[0-9]+|-[0-9]{8})(\.(gz|xz|bz2|zst))?$'
  scan_unusable && return
  gl="$(getent group utmp 2>/dev/null | head -n1)"; ug="$(printf '%s' "$gl" | cut -d: -f3)"
  case "$ug" in
    ''|*[!0-9]*) ug=""; uw="the group utmp was not found" ;;
    *) gm="$(getent group 2>/dev/null | awk -F: -v g="$ug" '$3 == g { n++; if ($4 != "") m = m (m == "" ? "" : ",") $4 } END { print n + 0 ":" m }')"
       # members of the lookup by name too: glibc merges the members of later sources there ([SUCCESS=merge]), and
       # the enumeration of getent group does not
       gb="$(printf '%s,%s' "${gm#*:}" "$(printf '%s' "$gl" | cut -d: -f4)" | tr ',' '\n' | sed '/^$/d' | sort -u | paste -sd, -)"
       pa="$(getent passwd 2>/dev/null | awk -F: -v g="$ug" '$4 == g { print $1 }' | head -n 5 | paste -sd, -)"
       if [ "${gm%%:*}" != 1 ]; then uw="gid $ug of utmp has ${gm%%:*} group entries"
       elif [ -n "$gb" ]; then uw="the group utmp has members ($gb)"
       elif [ -n "$pa" ]; then uw="the group utmp is the primary group of $pa"; fi
       [ -z "$uw" ] || ug=""
       [ -z "$ug" ] || un="$(nss_unlisted)" ;;
  esac
  find /var/log -maxdepth 2 -type f -print0 2>/dev/null | nl_safe > "$WORK_DIR/u67.list"; rc="${PIPESTATUS[0]}"
  total="$(wc -l < "$WORK_DIR/u67.list")"
  # B<TAB>EVIDENCE: counted; U<TAB>EVIDENCE: accepted only if the group utmp is as listed (un)
  bad="$(while IFS= read -r f; do f="${f//$'\037'/$'\n'}"
      o="$(owner_of "$f")"; [ "$o" = root ] && mode_within "$f" 644 && continue
      case "$f" in /var/log/wtmp|/var/log/btmp|/var/log/lastlog) u=1 ;; *) u=""; [[ "$f" =~ $rot ]] && u=1 ;; esac
      a=""; [ -n "$u" ] && a="$(acl_state "$f")"
      if [ -n "$u" ] && [ -n "$ug" ] && [ "$o" = root ] && [ "$(stat -Lc %g "$f" 2>/dev/null)" = "$ug" ] && [ "$(group_of "$f")" = utmp ] && mode_within "$f" 664 && [ "$a" = none ]; then
        [ -n "$un" ] || continue
        m="$(meta "$f")" && printf 'U\t%s gid=%s acl=%s\n' "$m" "$ug" "$a"; continue
      fi
      if [ -n "$u" ]; then m="$(meta "$f")" && printf 'B\t%s gid=%s acl=%s\n' "$m" "$(stat -Lc %g "$f" 2>/dev/null)" "$a"; else m="$(meta "$f")" && printf 'B\t%s\n' "$m"; fi; done < "$WORK_DIR/u67.list")"
  rm -f "$WORK_DIR/u67.list"
  n="$(printf '%s\n' "$bad" | grep -c '^B')"; nu="$(printf '%s\n' "$bad" | grep -c '^U')"
  ev "log files checked: $total, not root-owned or above 644: $n (wtmp, btmp, their rotated copies and lastlog: 664 at most with group utmp and no ACL)"
  printf '%s\n' "$bad" | sed -n 's/^B\t//p' | head -n 80 | ev_lines
  if [ -n "$uw" ]; then ev "write by the group utmp not accepted for wtmp, btmp and lastlog: $uw"
  elif [ -n "$un" ]; then ev "group utmp: gid $ug, no members and no account's primary group as getent lists them; a source that getent may not list is in nsswitch.conf ($un)"
  else ev "group utmp: gid $ug, no members, no account's primary group"; fi
  [ "$n" -gt 0 ] && { res FAIL "Log files are not root-owned or exceed 644; the logging daemon must keep write access"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "No problem in the log files readable without root; run as root to check every log directory"; return; }
  { [ "$rc" = 0 ] || [ "$total" -gt 0 ]; } || { res MANUAL "The walk of /var/log ended with an error and found nothing; check manually"; return; }
  if [ "$nu" -gt 0 ]; then
    printf '%s\n' "$bad" | sed -n 's/^U\t//p' | head -n 20 | ev_lines
    res MANUAL "$nu log files are writable by the group utmp; whether only login programs write through it is not decided (nsswitch.conf, $un)"; return
  fi
  res PASS "Log files are root-owned, 644 or less (wtmp, btmp, their rotated copies and lastlog 664 or less with group utmp)"
}

