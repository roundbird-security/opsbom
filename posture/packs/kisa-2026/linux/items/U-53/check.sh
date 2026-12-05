# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-53: vsftpd ftpd_banner and banner_file; proftpd ServerIdent
c_U-53() {
  if vsftpd_on; then
    local b bf txt; b="$(vs_conf_raw ftpd_banner)"; bf="$(vs_conf_raw banner_file)"
    ev "vsftpd ftpd_banner: ${b:-unset}"; ev "vsftpd banner_file: ${bf:-unset}"
    txt="$b"; [ -n "$bf" ] && [ -r "$bf" ] && txt="$txt $(head -c 2000 "$bf")"
    if [ -z "$b$bf" ]; then res FAIL "vsftpd shows its default banner"
    elif printf '%s' "$txt" | grep -Eiq 'vsftpd|ftpd|version|[0-9]+\.[0-9]+'; then res FAIL "vsftpd banner shows a service name or version"
    else res PASS "vsftpd banner does not show the service name or version"; fi; return; fi
  if proftpd_on; then local s; s="$(pro_conf | grep -i '^[[:space:]]*ServerIdent' | tail -n1)"; ev "${s:-ServerIdent unset}"
    if printf '%s' "$s" | grep -Eiq 'ServerIdent[[:space:]]+(off|on[[:space:]]+".+")'; then res PASS "proftpd banner does not show the version"; else res FAIL "proftpd shows its default banner"; fi; return; fi
  if ftp_on; then res MANUAL "Review the banner of the running FTP service"; return; fi
  none_na "No FTP service"
}

