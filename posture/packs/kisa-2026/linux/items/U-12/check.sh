# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-12: TMOUT in system-wide shell start-up files (root's own files as evidence); csh autologout in
# /etc/csh.cshrc and /etc/csh.login, used when csh or tcsh is installed
c_U-12() {
  local f v best="" csh="" al=""
  # system-wide files decide; a personal root file is evidence only (it does not cover other accounts)
  for f in /etc/profile /etc/bash.bashrc /etc/bashrc /etc/profile.d/*.sh /etc/environment; do
    [ -r "$f" ] || continue
    v="$(tmout_of "$f")"; [ -n "$v" ] && { ev "$f: TMOUT=$v"; best="$v"; }
  done
  for f in /root/.bashrc /root/.profile /root/.bash_profile; do
    [ -r "$f" ] || continue
    v="$(tmout_of "$f")"; [ -n "$v" ] && ev "$f: TMOUT=$v (personal file, not counted)"
  done
  { command -v csh >/dev/null 2>&1 || command -v tcsh >/dev/null 2>&1; } && csh=1
  for f in /etc/csh.cshrc /etc/csh.login; do
    [ -r "$f" ] || continue
    v="$(conf "$f" | sed -nE 's/^set[[:space:]]+autologout[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' | tail -n1)"
    [ -n "$v" ] && { ev "$f: autologout=$v (minutes)"; al="$v"; }
  done
  if [ -z "$best" ]; then res FAIL "TMOUT is not set in a system-wide file"; return; fi
  if [ "$best" -lt 1 ] || [ "$best" -gt 600 ]; then res FAIL "TMOUT $best is 0 or above 600 seconds"; return; fi
  if [ -n "$csh" ]; then
    ev "csh is installed"
    case "$al" in ''|*[!0-9]*) res FAIL "csh is installed but autologout is not set"; return ;; esac
    { [ "$al" -ge 1 ] && [ "$al" -le 10 ]; } || { res FAIL "csh autologout $al is 0 or above 10 minutes"; return; }
  fi
  res PASS "Session timeout ${best}s${csh:+, csh autologout ${al} min}"
}

