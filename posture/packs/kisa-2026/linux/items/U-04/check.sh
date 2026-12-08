# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-04: password field of /etc/passwd; presence of /etc/shadow
c_U-04() {
  [ -r /etc/passwd ] || { res MANUAL "/etc/passwd not readable"; return; }
  local bad empty
  bad="$(awk -F: '$2!="x" && $2!="*" && $2!="!" && $2!="" {print $1}' /etc/passwd)"
  empty="$(awk -F: '$2=="" {print $1}' /etc/passwd)"
  ev "$(meta /etc/passwd)"; [ -e /etc/shadow ] && ev "$(meta /etc/shadow)"
  if [ ! -e /etc/shadow ]; then res FAIL "/etc/shadow does not exist"; return; fi
  if [ -n "$bad" ]; then ev "accounts with a password field in /etc/passwd: $(echo $bad)"; res FAIL "Password data stored in /etc/passwd"; return; fi
  if [ -n "$empty" ]; then ev "accounts with an empty password field in /etc/passwd (no password): $(echo $empty)"; res FAIL "Accounts with an empty password field in /etc/passwd"; return; fi
  res PASS "Shadow passwords are used"
}

