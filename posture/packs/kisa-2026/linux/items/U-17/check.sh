# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-17: owner and mode of the targets of /etc/init.d, /etc/rc.d/init.d, rc.local and /etc/systemd/system entries
c_U-17() {
  local bad="" f t
  for f in /etc/init.d/* /etc/rc.d/init.d/* /etc/rc.local /etc/rc.d/rc.local /etc/systemd/system/* /etc/systemd/system/*/*; do
    [ -e "$f" ] || continue
    t="$(readlink -f "$f" 2>/dev/null)" || continue
    [ -f "$t" ] || continue
    if [ "$(owner_of "$t")" != root ] || other_writable "$t" || { group_writable "$t" && [ "$(group_of "$t")" != root ]; }; then
      bad="$bad
$(meta "$t")"
    fi
  done
  if [ -n "$bad" ]; then printf '%s\n' "$bad" | sed '/^$/d' | sort -u | ev_lines; res FAIL "Start-up scripts writable by non-root users"; return; fi
  res PASS "Start-up scripts are root-owned and not writable by others"
}

