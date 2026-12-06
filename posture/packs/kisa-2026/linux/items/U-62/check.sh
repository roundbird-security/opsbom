# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-62: /etc/issue, /etc/issue.net and /etc/motd; sshd Banner; FTP banner settings; postfix smtpd_banner of every
# smtpd service (pf_smtpd); sendmail, exim and DNS banner settings
c_U-62() {
  local miss="" f ok=""
  for f in /etc/issue /etc/issue.net /etc/motd; do [ -s "$f" ] && { ev "$(meta "$f")"; warning_text "$f" && ok=1; }; done
  [ -n "$ok" ] || miss="$miss server(issue/motd)"
  if ssh_in_use; then local b; b="$(sshd_opt Banner)"; ev "sshd Banner=${b:-none}"
    case "$b" in ''|none) miss="$miss ssh" ;; *) warning_text "$b" || miss="$miss ssh(banner text)" ;; esac; fi
  if svc_on "telnet.socket" "in.telnetd telnetd" "tcp/23" || inetd_on telnet; then
    { [ -s /etc/issue.net ] && warning_text /etc/issue.net; } || miss="$miss telnet(issue.net)"
  fi
  if vsftpd_on; then [ -n "$(vs_opt ftpd_banner)$(vs_opt banner_file)" ] || miss="$miss ftp"; fi
  if proftpd_on; then pro_conf | grep -Eiq '^[[:space:]]*(DisplayLogin|DisplayConnect|ServerIdent[[:space:]]+on[[:space:]]+")' || miss="$miss ftp(proftpd)"; fi
  case "$(mta)" in
    postfix) local ps sb; while IFS=$'\t' read -r ps sb; do ev "postfix $ps: smtpd_banner=$sb"; printf '%s' "$sb" | grep -q 'mail_name' && miss="$miss smtp($ps)"; done < <(pf_smtpd smtpd_banner) ;;
    sendmail) grep -Eq '^O SmtpGreetingMessage=' /etc/mail/sendmail.cf 2>/dev/null && ! grep -E '^O SmtpGreetingMessage=' /etc/mail/sendmail.cf | grep -q '\$v' || miss="$miss smtp(sendmail)" ;;
    exim) grep -rEq '^[[:space:]]*smtp_banner[[:space:]]*=' /etc/exim4 /etc/exim 2>/dev/null || miss="$miss smtp(exim)" ;;
  esac
  if dns_on; then named_conf | grep -q 'version[[:space:]]*"' || miss="$miss dns(version string)"; fi
  [ -n "$miss" ] && { res FAIL "Login warning missing:$miss"; return; }
  svc_unsure && return
  res PASS "Login warnings are set for the server and running services"
}

