# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-11: shell field of system accounts in /etc/passwd
c_U-11() {
  need_file /etc/passwd || return
  local bad="" other=""
  while IFS=: read -r n uid g h s; do
    [ "$n" = root ] && continue
    is_login_shell "$s" || continue
    case "$n" in
      daemon|deamon|bin|sys|adm|listen|nobody|nobody4|noaccess|diag|operator|games|gopher) bad="$bad $n($s)" ;;
      *) { [ "$uid" -lt "$UID_MIN" ] || [ "$uid" = 65534 ]; } && other="$other $n($s)" ;;
    esac
  done < <(passwd_rows)
  [ -n "$bad" ] && ev "guide-listed system accounts with a login shell:$bad"
  [ -n "$other" ] && ev "other system accounts with a login shell:$other"
  if [ -n "$bad" ]; then res FAIL "Guide-listed system accounts have a login shell"
  elif [ -n "$other" ]; then res MANUAL "System accounts have a login shell; confirm the service needs it"
  else res PASS "System accounts use a non-login shell"; fi
}

