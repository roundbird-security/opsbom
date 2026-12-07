# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-53: vsftpd banner: the file of banner_file when it is set (it replaces ftpd_banner), else ftpd_banner; proftpd
# ServerIdent
c_U-53() {
  if vsftpd_on; then
    local b bf txt; b="$(vs_conf_raw ftpd_banner)"; bf="$(vs_conf_raw banner_file)"
    ev "vsftpd ftpd_banner: ${b:-unset}"; ev "vsftpd banner_file: ${bf:-unset}"
    if [ -n "$bf" ]; then
      [ -n "$b" ] && ev "banner_file is set: vsftpd shows that file, not ftpd_banner"
      # vsftpd refuses every connection (500 OOPS) when it cannot read banner_file: the same MANUAL as U-62
      if [ -f "$bf" ] && [ -r "$bf" ] && ! sys_path "$bf"; then txt="$(head -c 2000 "$bf")"
      else res MANUAL "vsftpd banner_file $bf is not readable here; vsftpd refuses every connection while it cannot read that file; review the configuration"; return; fi
    elif [ -n "$b" ]; then txt="$b"
    else res FAIL "vsftpd shows its default banner"; return; fi
    if printf '%s' "$txt" | grep -Eiq 'vsftpd|ftpd|version|[0-9]+\.[0-9]+'; then res FAIL "vsftpd banner shows a service name or version${bf:+ (banner_file $bf)}"
    else res PASS "vsftpd banner does not show the service name or version${bf:+ (banner_file $bf)}"; fi; return; fi
  if proftpd_on; then local s; s="$(pro_conf | grep -i '^[[:space:]]*ServerIdent' | tail -n1)"; ev "${s:-ServerIdent unset}"
    if printf '%s' "$s" | grep -Eiq 'ServerIdent[[:space:]]+(off|on[[:space:]]+".+")'; then res PASS "proftpd banner does not show the version"; else res FAIL "proftpd shows its default banner"; fi; return; fi
  if ftp_on; then res MANUAL "Review the banner of the running FTP service"; return; fi
  none_na "No FTP service"
}

