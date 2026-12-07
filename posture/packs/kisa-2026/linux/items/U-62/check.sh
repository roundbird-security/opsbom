# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-62: /etc/issue, /etc/issue.net and /etc/motd; sshd Banner, also in Match blocks (sshd_match_lines); vsftpd banner
# (banner_file replaces ftpd_banner); postfix smtpd_banner of every smtpd service (pf_smtpd); SMTP and DNS banner
# settings
c_U-62() {
  local miss="" f ok="" unsure="" rc
  for f in /etc/issue /etc/issue.net /etc/motd; do [ -s "$f" ] && { ev "$(meta "$f")"; warning_text "$f" && ok=1; }; done
  [ -n "$ok" ] || miss="$miss server(issue/motd)"
  if ssh_in_use; then local b; b="$(sshd_opt Banner)"; ev "sshd Banner=${b:-none}"
    case "$b" in ''|none) miss="$miss ssh" ;;
      *) warning_text "$b"; rc=$?
         case "$rc" in 0) ;; 2) unsure="${unsure:-sshd Banner $b is not read}" ;; *) miss="$miss ssh(banner text)" ;; esac ;;
    esac
    # a Match block that sets Banner replaces it for the connections it applies to
    local file ln crit txt mb
    while IFS=$'\t' read -r file ln crit txt; do
      # an Include that was not read: a Match block in it could set Banner
      [ "$crit" = "!" ] && { ev "$file:$ln: $txt"; unsure="${unsure:-sshd Include at $file:$ln is not read ($txt)}"; continue; }
      case "${txt%%[[:space:]=]*}" in [Bb][Aa][Nn][Nn][Ee][Rr]) ;; *) continue ;; esac
      mb="$(printf '%s' "${txt#*[[:space:]=]}" | sed 's/^[[:space:]=]*//; s/[[:space:]]*$//')"; ev "$file:$ln: Match $crit: Banner $mb"
      case "$mb" in ''|[Nn][Oo][Nn][Ee]) miss="$miss ssh(Match $file:$ln)" ;;
        *) warning_text "$mb"; rc=$?
           case "$rc" in 0) ;; 2) unsure="${unsure:-sshd Banner $mb at $file:$ln is not read}" ;; *) miss="$miss ssh(Match $file:$ln banner text)" ;; esac ;;
      esac
    done < <(sshd_match_lines /etc/ssh/sshd_config)
  fi
  if svc_on "telnet.socket" "in.telnetd telnetd" "tcp/23" || inetd_on telnet; then
    { [ -s /etc/issue.net ] && warning_text /etc/issue.net; } || miss="$miss telnet(issue.net)"
  fi
  if vsftpd_on; then
    local vb vf; vb="$(vs_conf_raw ftpd_banner)"; vf="$(vs_conf_raw banner_file)"
    # vsftpd refuses every connection (500 OOPS) when it cannot read banner_file: the same MANUAL as U-53
    if [ -n "$vf" ]; then ev "vsftpd banner_file=$vf (replaces ftpd_banner)"
      if [ -f "$vf" ] && [ -r "$vf" ] && ! sys_path "$vf"; then [ -s "$vf" ] || miss="$miss ftp(banner_file)"
      else unsure="${unsure:-vsftpd banner_file $vf is not readable here; vsftpd refuses every connection while it cannot read that file}"; fi
    else [ -n "$vb" ] || miss="$miss ftp"; fi
  fi
  if proftpd_on; then pro_conf | grep -Eiq '^[[:space:]]*(DisplayLogin|DisplayConnect|ServerIdent[[:space:]]+on[[:space:]]+")' || miss="$miss ftp(proftpd)"; fi
  case "$(mta)" in
    postfix) local ps sb; while IFS=$'\t' read -r ps sb; do ev "postfix $ps: smtpd_banner=$sb"; printf '%s' "$sb" | grep -q 'mail_name' && miss="$miss smtp($ps)"; done < <(pf_smtpd smtpd_banner) ;;
    sendmail) grep -Eq '^O SmtpGreetingMessage=' /etc/mail/sendmail.cf 2>/dev/null && ! grep -E '^O SmtpGreetingMessage=' /etc/mail/sendmail.cf | grep -q '\$v' || miss="$miss smtp(sendmail)" ;;
    exim) grep -rEq '^[[:space:]]*smtp_banner[[:space:]]*=' /etc/exim4 /etc/exim 2>/dev/null || miss="$miss smtp(exim)" ;;
  esac
  if dns_on; then named_conf | grep -q 'version[[:space:]]*"' || miss="$miss dns(version string)"; fi
  [ -n "$miss" ] && { res FAIL "Login warning missing:$miss"; return; }
  [ -n "$unsure" ] && { res MANUAL "$unsure; review the configuration"; return; }
  svc_unsure && return
  res PASS "Login warnings are set for the server and running services"
}

