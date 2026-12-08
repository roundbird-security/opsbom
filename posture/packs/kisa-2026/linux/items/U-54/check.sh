# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-54: vsftpd ssl_enable; proftpd TLSEngine and TLSRequired
c_U-54() {
  if vsftpd_on; then local s; s="$(vs_opt ssl_enable)"; ev "vsftpd ssl_enable=${s:-NO}"
    if [ "$s" = YES ]; then res PASS "vsftpd requires TLS (FTPS)"; else res FAIL "vsftpd runs without TLS"; fi; return; fi
  if proftpd_on; then
    if pro_conf | grep -Eiq '^[[:space:]]*TLSEngine[[:space:]]+on' && pro_conf | grep -Eiq '^[[:space:]]*TLSRequired[[:space:]]+on'; then res PASS "proftpd requires TLS"; else res FAIL "proftpd runs without required TLS"; fi; return; fi
  if ftp_on; then res FAIL "Unencrypted FTP service is enabled"; return; fi
  none_found "No FTP service"
}

