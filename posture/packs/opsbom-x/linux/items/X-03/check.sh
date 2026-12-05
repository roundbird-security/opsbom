# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# X-03: sshd PasswordAuthentication, PermitEmptyPasswords, KbdInteractiveAuthentication (or
# ChallengeResponseAuthentication) and UsePAM (sshd_opt)
c_X-03() {
  ssh_in_use || { none_na "SSH is not in use"; return; }
  local pa pe; pa="$(sshd_opt PasswordAuthentication)"; pe="$(sshd_opt PermitEmptyPasswords)"
  ev "PasswordAuthentication=${pa:-yes (default)} PermitEmptyPasswords=${pe:-no (default)}"
  [ "$(printf '%s' "$pe" | tr A-Z a-z)" = yes ] && { res FAIL "SSH permits empty passwords"; return; }
  case "$(printf '%s' "${pa:-yes}" | tr A-Z a-z)" in yes) res FAIL "SSH accepts password authentication (key-based login recommended)"; return ;; esac
  local kb up; kb="$(sshd_opt KbdInteractiveAuthentication)"; [ -n "$kb" ] || kb="$(sshd_opt ChallengeResponseAuthentication)"; up="$(sshd_opt UsePAM)"
  ev "KbdInteractiveAuthentication=${kb:-yes (default)} UsePAM=${up:-no (default)}"
  if [ "$(printf '%s' "${kb:-yes}" | tr A-Z a-z)" = yes ] && [ "$(printf '%s' "$up" | tr A-Z a-z)" = yes ]; then
    res MANUAL "SSH keyboard-interactive login through PAM is enabled; it accepts passwords unless the PAM stack asks for something else"; return
  fi
  res PASS "SSH requires key-based authentication"
}

