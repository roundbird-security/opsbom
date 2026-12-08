# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# X-03: sshd PasswordAuthentication, PermitEmptyPasswords, KbdInteractiveAuthentication (or
# ChallengeResponseAuthentication) and UsePAM (sshd_opt), and the Match blocks that set the first three for some
# connection (sshd_match_lines, sshd_match_any): sshd -T without a connection reads no Match block, and fails on a
# Match LocalPort block, where the global values are read from the files. A LocalPort applies when a Port or
# ListenAddress line names it or a listening socket of sshd may be on it (sshd_lports: sshd -p, ssh.socket)
c_X-03() {
  ssh_in_use || { none_na "SSH is not in use"; return; }
  local pa pe; pa="$(sshd_opt PasswordAuthentication)"; pe="$(sshd_opt PermitEmptyPasswords)"
  ev "PasswordAuthentication=${pa:-yes (default)} PermitEmptyPasswords=${pe:-no (default)}"
  [ "$(printf '%s' "$pe" | tr A-Z a-z)" = yes ] && { res FAIL "SSH permits empty passwords"; return; }
  case "$(printf '%s' "${pa:-yes}" | tr A-Z a-z)" in yes) res FAIL "SSH accepts password authentication (key-based login recommended)"; return ;; esac
  # Match blocks: the first value a block sets for a keyword; a block that turns password login on for some
  # connection is FAIL, one whose criteria are not read here is MANUAL
  local file ln crit txt key val m seen="" unsure="" kbm="" ports
  ports="$({ sshd_ports /etc/ssh/sshd_config; sshd_lports; } | sort -u | tr '\n' ' ')"
  while IFS=$'\t' read -r file ln crit txt; do
    [ "$crit" = "!" ] && { ev "$file:$ln: $txt"; unsure="${unsure:-$file:$ln ($txt)}"; continue; }
    key="$(printf '%s' "${txt%%[[:space:]=]*}" | tr 'A-Z' 'a-z')"
    case "$key" in passwordauthentication|permitemptypasswords|kbdinteractiveauthentication|challengeresponseauthentication) ;; *) continue ;; esac
    case " $seen " in *" $file:$crit:$key "*) continue ;; esac; seen="$seen $file:$crit:$key"
    val="$(printf '%s' "${txt#*[[:space:]=]}" | tr -d ' ="'"'"'\t' | tr 'A-Z' 'a-z')"
    [ "$val" = yes ] || continue
    m="$(sshd_match_any "$crit" "$ports")"
    ev "$file:$ln: Match $crit: $key $val (applies to some connection: $m$(case "${crit,,}" in *localport*) printf '; ports sshd may listen on: %s' "${ports% }" ;; esac))"
    case "$m" in no) continue ;; unknown) unsure="${unsure:-$file:$ln (Match $crit)}"; continue ;; esac
    case "$key" in
      passwordauthentication) res FAIL "SSH accepts password authentication in a Match block ($file:$ln, Match $crit)"; return ;;
      permitemptypasswords) res FAIL "SSH permits empty passwords in a Match block ($file:$ln, Match $crit)"; return ;;
      *) kbm="${kbm:-$file:$ln (Match $crit)}" ;;
    esac
  done < <(sshd_match_lines /etc/ssh/sshd_config)
  local kb up; kb="$(sshd_opt KbdInteractiveAuthentication)"; [ -n "$kb" ] || kb="$(sshd_opt ChallengeResponseAuthentication)"; up="$(sshd_opt UsePAM)"
  ev "KbdInteractiveAuthentication=${kb:-yes (default)} UsePAM=${up:-no (default)}"
  if [ "$(printf '%s' "${kb:-yes}" | tr A-Z a-z)" = yes ] && [ "$(printf '%s' "$up" | tr A-Z a-z)" = yes ]; then
    res MANUAL "SSH keyboard-interactive login through PAM is enabled and accepts passwords unless the PAM stack asks for another method"; return
  fi
  if [ -n "$kbm" ] && [ "$(printf '%s' "$up" | tr A-Z a-z)" = yes ]; then
    res MANUAL "SSH keyboard-interactive login through PAM is enabled in a Match block ($kbm) and accepts passwords unless the PAM stack asks for another method"; return
  fi
  [ -n "$unsure" ] && { res MANUAL "Password login may be enabled in a Match block that is not decided here: $unsure"; return; }
  res PASS "SSH requires key-based authentication"
}

