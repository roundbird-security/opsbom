# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-51: allow-update in the BIND configuration (named_conf)
c_U-51() {
  dns_on || { res NA "No DNS service"; return; }
  local u nc f; nc="$(named_conf)"; u="$(printf '%s\n' "$nc" | tr '\n' ' ' | grep -oE 'allow-update[[:space:]]*\{[^}]*\}')"
  ev "${u:-allow-update not set (default none)}"
  printf '%s' "$u" | grep -Eq '(^|[^A-Za-z0-9_-])any([^A-Za-z0-9_-]|$)' && { res FAIL "Dynamic update allowed from any host"; return; }
  for f in /etc/named.conf /etc/bind/named.conf; do [ -e "$f" ] && [ ! -r "$f" ] && { ev "$f: not readable"; nc=""; }; done
  [ -n "$nc" ] || { res MANUAL "DNS service runs but its configuration is not readable"; return; }
  res PASS "Dynamic update disabled or restricted"
}

