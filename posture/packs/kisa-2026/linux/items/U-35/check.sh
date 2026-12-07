# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-35: vsftpd anonymous_enable, proftpd <Anonymous>, anonymous and ftp accounts in /etc/passwd, Samba guest
# settings in smb.conf, anonuid and anongid in /etc/exports
c_U-35() {
  local used=0 bad="" pwu=""
  if vsftpd_on; then used=1; v="$(vs_opt anonymous_enable)"; ev "vsftpd anonymous_enable=${v:-unset (default YES)}"; [ "$v" = NO ] || bad="$bad vsftpd-anonymous"; fi
  if ftp_on; then
    used=1
    # an "anonymous" account always opens anonymous FTP; the default (inetd) FTP server also uses "ftp"
    [ -r /etc/passwd ] || pwu=1
    awk -F: '$1=="anonymous" {f=1} END{exit !f}' /etc/passwd && bad="$bad account-anonymous"
    inetd_on ftp && awk -F: '$1=="ftp" {f=1} END{exit !f}' /etc/passwd && bad="$bad account-ftp(default FTP)"
  fi
  if proftpd_on; then used=1; pro_conf | grep -qi '^[[:space:]]*<Anonymous' && bad="$bad proftpd-<Anonymous>"; fi
  if [ -x /usr/sbin/smbd ] && svc_on "smbd.service smb.service" "smbd" ""; then
    used=1
    if conf /etc/samba/smb.conf 2>/dev/null | grep -Eiq '^[[:space:]]*(guest ok|public)[[:space:]]*=[[:space:]]*yes'; then bad="$bad samba-guest"; fi
    conf /etc/samba/smb.conf 2>/dev/null | grep -Ei '^[[:space:]]*(\[|guest ok|public|map to guest)' | ev_lines
  fi
  if nfs_server_on; then used=1; conf /etc/exports 2>/dev/null | grep -Eq 'anon(uid|gid)' && bad="$bad nfs-anonuid"; fi
  [ "$used" = 0 ] && { none_na "No FTP, Samba or NFS sharing service"; return; }
  [ -n "$bad" ] && { res FAIL "Anonymous access allowed:$bad"; return; }
  [ -n "$pwu" ] && { res MANUAL "FTP runs but /etc/passwd is not readable (anonymous accounts not checked)"; return; }
  res PASS "Sharing services do not allow anonymous access"
}

