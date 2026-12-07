# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# X-05: sockets listening on all interfaces and their owning processes (port snapshot)
c_X-05() {
  local inv=""
  inv="$(listen_ports | awk '$3=="any" {print $1" "$2" "$4}' | while read -r pr port inode; do
      who="$(port_owner "$pr" "$port")"
      echo "$pr/$port ${who:-?}"; done | sort -u)"
  [ -z "$inv" ] && { res PASS "No service listens on all interfaces"; return; }
  printf '%s\n' "$inv" | ev_lines
  [ "$IS_ROOT" = 1 ] || ev "process names need root (shown as ?)"
  res MANUAL "$(printf '%s\n' "$inv" | wc -l) ports listen on all interfaces; confirm each needs to be reachable"
}

