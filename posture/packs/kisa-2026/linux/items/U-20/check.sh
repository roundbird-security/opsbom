# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-20: owner and mode of /etc/inetd.conf, /etc/xinetd.conf, /etc/xinetd.d/* and /etc/systemd/system.conf
c_U-20() {
  local bad=0 seen=0 f
  for f in /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d/* /etc/systemd/system.conf; do
    [ -e "$f" ] || continue
    seen=1
    check_file "$f" 600 root || bad=1
  done
  [ "$seen" = 0 ] && { res NA "No inetd, xinetd or systemd configuration file"; return; }
  [ "$bad" = 1 ] && { res FAIL "Service manager configuration exceeds root/600; change the files, not their directories"; return; }
  res PASS "Service manager configuration is root-owned, 600 or less"
}

