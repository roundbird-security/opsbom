# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-07: login accounts in /etc/passwd; lastlog output
c_U-07() {
  local legacy="" n uid g h s
  while IFS=: read -r n uid g h s; do
    case "$n" in lp|uucp|nuucp|games|gopher|news|listen|smtp) is_login_shell "$s" && legacy="$legacy $n" ;; esac
  done < <(passwd_rows)
  ev "login accounts (review against current staff and services):"
  passwd_rows | while IFS=: read -r n uid g h s; do is_login_shell "$s" && echo "  $n uid=$uid shell=$s"; done | ev_lines
  if command -v lastlog >/dev/null 2>&1; then lastlog 2>/dev/null | awk 'NR>1 && !/Never logged in/ {print "  last login: "$0}' | head -n 50 | ev_lines; fi
  if [ -n "$legacy" ]; then res FAIL "Legacy accounts have a login shell:$legacy"; return; fi
  res MANUAL "Review the login account list for accounts no longer needed"
}

