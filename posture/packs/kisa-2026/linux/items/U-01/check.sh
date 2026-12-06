# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-01: sshd PermitRootLogin (sshd_opt) and in Match blocks that can apply to root (sshd_match_lines,
# sshd_match_root); Telnet state, /etc/securetty and pam_securetty in /etc/pam.d/login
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
    # Match blocks: for a connection, the first matching block that sets the keyword wins over the global value
    local file ln crit txt pv m seen="" unsure=""
    while IFS=$'\t' read -r file ln crit txt; do
      # an Include that was not read: a Match block in it could apply to root
      [ "$crit" = "!" ] && { ev "$file:$ln: $txt"; unsure="${unsure:-$file:$ln ($txt)}"; continue; }
      case "${txt%%[[:space:]=]*}" in [Pp][Ee][Rr][Mm][Ii][Tt][Rr][Oo][Oo][Tt][Ll][Oo][Gg][Ii][Nn]) ;; *) continue ;; esac
      case " $seen " in *" $file:$crit "*) continue ;; esac; seen="$seen $file:$crit"
      # the value as sshd reads it: quotes removed, letter case ignored
      pv="$(printf '%s' "${txt#*[[:space:]=]}" | tr -d ' ="'"'"'\t' | tr 'A-Z' 'a-z')"
      m="$(sshd_match_root "$crit")"
      ev "$file:$ln: Match $crit: PermitRootLogin $pv (applies to root: $m)"
      case "$m" in
        no) continue ;;
        unknown) [ "$pv" = no ] || unsure="${unsure:-$file:$ln (Match $crit)}"; continue ;;
      esac
      [ "$pv" = no ] || { res FAIL "SSH allows root login in a Match block ($file:$ln, Match $crit: PermitRootLogin $pv)"; return; }
      [ "$m" = yes ] && break
    done < <(sshd_match_lines /etc/ssh/sshd_config)
    [ -n "$unsure" ] && { res MANUAL "PermitRootLogin may be set for root in a Match block that is not decided here: $unsure"; return; }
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

