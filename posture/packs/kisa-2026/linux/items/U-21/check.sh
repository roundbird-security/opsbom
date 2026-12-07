# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-21: owner and mode of the rsyslog, syslog and syslog-ng configuration files
c_U-21() {
  local bad=0 seen=0 f
  for f in /etc/rsyslog.conf /etc/syslog.conf /etc/rsyslog.d/*.conf /etc/syslog-ng/syslog-ng.conf; do
    [ -e "$f" ] || continue
    seen=1; check_file "$f" 640 'root|bin|sys' || bad=1
  done
  [ "$seen" = 0 ] && { res NA "No syslog configuration file (journald only)"; return; }
  [ "$bad" = 1 ] && { res FAIL "syslog configuration exceeds root/640"; return; }
  res PASS "syslog configuration is root-owned, 640 or less"
}

