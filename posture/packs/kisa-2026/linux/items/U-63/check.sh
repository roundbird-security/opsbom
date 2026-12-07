# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-63: owner and mode of /etc/sudoers and /etc/sudoers.d entries; count of NOPASSWD lines (root)
c_U-63() {
  [ -e /etc/sudoers ] || { res NA "sudo is not installed"; return; }
  local rc; check_file /etc/sudoers 640 root; rc=$?
  for f in /etc/sudoers.d/*; do [ -f "$f" ] && ev "$(meta "$f")"; done
  if [ "$IS_ROOT" = 1 ]; then ev "NOPASSWD entries: $(cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null | sed 's/#.*//' | grep -c NOPASSWD)"; fi
  [ "$rc" = 0 ] && { res PASS "/etc/sudoers root-owned, 640 or less"; return; }
  res FAIL "/etc/sudoers owner or mode exceeds root/640"
}

