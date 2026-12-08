# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-05: UID field of /etc/passwd
c_U-05() {
  need_file /etc/passwd || return
  local u; u="$(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd)"
  if [ -n "$u" ]; then ev "UID 0 accounts: $(echo $u)"; res FAIL "Accounts other than root have UID 0"; else res PASS "Only root has UID 0"; fi
}

