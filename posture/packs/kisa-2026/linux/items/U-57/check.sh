# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-57: root in the ftpusers and vsftpd user_list files; proftpd RootLogin
c_U-57() {
  if vsftpd_on; then
    local f ok=""
    for f in /etc/ftpusers /etc/vsftpd/ftpusers /etc/vsftpd.ftpusers; do [ -r "$f" ] && { ev "$(meta "$f")"; conf "$f" | grep -qx root && ok="$f"; }; done
    if [ "$(vs_opt userlist_enable)" = YES ] && [ "$(vs_opt userlist_deny)" != NO ]; then for f in /etc/vsftpd.user_list /etc/vsftpd/user_list; do [ -r "$f" ] && conf "$f" | grep -qx root && ok="$f"; done; fi
    if [ -n "$ok" ]; then res PASS "root is denied in $ok"; else res FAIL "root is not listed as denied for FTP"; fi; return
  fi
  if proftpd_on; then if pro_conf | grep -Eiq '^[[:space:]]*RootLogin[[:space:]]+on'; then res FAIL "proftpd RootLogin on"; else res PASS "proftpd denies root (RootLogin off by default)"; fi; return; fi
  if ftp_on; then res MANUAL "Review root login on the running FTP service"; return; fi
  none_na "No FTP service"
}

