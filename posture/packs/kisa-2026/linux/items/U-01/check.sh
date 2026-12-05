# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-01: sshd PermitRootLogin (sshd_opt); Telnet state, /etc/securetty and pam_securetty in /etc/pam.d/login
c_U-01() {
  local remote=0
  if ssh_in_use; then
    remote=1
    local v; v="$(sshd_opt PermitRootLogin)"; v="${v:-prohibit-password (default)}"
    ev "sshd PermitRootLogin: $v"
    case "$(printf '%s' "$v" | tr 'A-Z' 'a-z')" in
      no) ;;
      *) res FAIL "SSH allows root login (PermitRootLogin $v)"; return ;;
    esac
  fi
  if svc_on "telnet.socket" "in.telnetd telnetd" "tcp/23" || inetd_on telnet; then
    remote=1
    if [ -r /etc/securetty ] && conf /etc/securetty | grep -q '^pts/'; then
      res FAIL "Telnet is enabled and /etc/securetty allows root on pts"; return
    fi
    if ! conf /etc/pam.d/login 2>/dev/null | grep -q pam_securetty; then
      res FAIL "Telnet is enabled without pam_securetty in /etc/pam.d/login"; return
    fi
  fi
  [ "$remote" = 0 ] && { svc_unsure || res PASS "No remote terminal service is enabled"; return; }
  res PASS "Remote terminal services block direct root login"
}

