# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-10: UID field of /etc/passwd
c_U-10() {
  need_file /etc/passwd || return
  local d; d="$(awk -F: '{c[$3]++; n[$3]=n[$3]" "$1} END{for(u in c) if(c[u]>1) print "uid "u":"n[u]}' /etc/passwd)"
  if [ -n "$d" ]; then printf '%s\n' "$d" | ev_lines; res FAIL "Duplicate UIDs exist"; else res PASS "UIDs are unique"; fi
}

