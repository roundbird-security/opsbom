# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-55: shell of the ftp, ftpuser and anonymous accounts in /etc/passwd
c_U-55() {
  ftp_on || { none_na "No FTP service"; return; }
  need_file /etc/passwd || return
  local bad=""
  while IFS=: read -r n uid g h s; do case "$n" in ftp|ftpuser|anonymous) is_login_shell "$s" && bad="$bad $n($s)" ;; esac; done < <(passwd_rows)
  [ -n "$bad" ] && { ev "FTP accounts with a login shell:$bad"; res FAIL "FTP accounts have a login shell"; return; }
  res PASS "FTP accounts use a non-login shell"
}

