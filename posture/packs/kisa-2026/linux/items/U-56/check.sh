# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-56: owner and mode of the ftpusers and user_list files; vsftpd tcp_wrappers and userlist options with
# hosts.allow; proftpd Allow and Deny rules
c_U-56() {
  local f perm=""
  for f in /etc/ftpusers /etc/vsftpd/ftpusers /etc/vsftpd.ftpusers /etc/vsftpd.user_list /etc/vsftpd/user_list; do
    [ -e "$f" ] || continue
    check_file "$f" 640 root || perm="$perm $f"
  done
  if vsftpd_on; then
    local tw ul ud; tw="$(vs_opt tcp_wrappers)"; ul="$(vs_opt userlist_enable)"; ud="$(vs_opt userlist_deny)"
    ev "vsftpd tcp_wrappers=${tw:-NO} userlist_enable=${ul:-NO} userlist_deny=${ud:-YES}"
    [ -n "$perm" ] && { res FAIL "FTP user list files exceed root/640:$perm"; return; }
    if [ "$tw" = YES ] && conf /etc/hosts.allow 2>/dev/null | grep -qi vsftpd; then res PASS "vsftpd access limited by TCP Wrapper"; return; fi
    if [ "$ul" = YES ] && [ "$ud" = NO ]; then res PASS "vsftpd allows only listed users"; return; fi
    if [ "$ul" = YES ]; then res PASS "vsftpd denies the users in its user list"; return; fi
    res FAIL "vsftpd has no address or user access control"; return
  fi
  if proftpd_on; then
    [ -n "$perm" ] && { res FAIL "FTP user list files exceed root/640:$perm"; return; }
    if pro_conf | grep -Eiq '^[[:space:]]*(Allow|Deny)[[:space:]]+from'; then res PASS "proftpd uses Allow/Deny rules"; else res FAIL "proftpd has no Allow/Deny rules"; fi; return; fi
  if ftp_on; then res MANUAL "Review access control of the running FTP service"; return; fi
  none_na "No FTP service"
}

