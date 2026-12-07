# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# ftp_conf_vsftpd / ftp_conf_proftpd - path of the first readable configuration file
ftp_conf_vsftpd() { for f in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do [ -r "$f" ] && { echo "$f"; return; }; done; }
ftp_conf_proftpd() { for f in /etc/proftpd/proftpd.conf /etc/proftpd.conf; do [ -r "$f" ] && { echo "$f"; return; }; done; }
# vsftpd_on / proftpd_on - the server binary is installed and its unit or process is found
vsftpd_on() { [ -x /usr/sbin/vsftpd ] && svc_on "vsftpd.service" "vsftpd" ""; }
proftpd_on() { { [ -x /usr/sbin/proftpd ] || [ -x /usr/sbin/in.proftpd ]; } && svc_on "proftpd.service" "proftpd" ""; }
# ftp_on - any FTP server: vsftpd, proftpd, pure-ftpd (also tcp/21) or an inetd ftp entry
ftp_on() { vsftpd_on || proftpd_on || svc_on "pure-ftpd.service" "pure-ftpd" "tcp/21" || inetd_on ftp; }
# vs_opt KEY - vsftpd value of KEY in upper case (comments stripped)
vs_opt() { local f; f="$(ftp_conf_vsftpd)"; [ -n "$f" ] && conf "$f" | awk -F= -v k="$1" '$1==k {v=$2} END{print v}' | tr 'a-z' 'A-Z'; }
vs_conf_raw() { local f; f="$(ftp_conf_vsftpd)"; [ -n "$f" ] && grep -E "^$1=" "$f" | tail -n1 | cut -d= -f2-; }  # value as written (no comment stripping: banners may hold #)
# pro_conf - proftpd configuration and its conf.d files, comments stripped
pro_conf() { local f; f="$(ftp_conf_proftpd)"; [ -n "$f" ] || return; conf "$f"; for g in /etc/proftpd/conf.d/*.conf; do [ -r "$g" ] && conf "$g"; done; }

