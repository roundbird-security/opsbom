# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-24: owner and mode of environment files (.profile, .bashrc, .netrc and others) in each home directory of
# /etc/passwd
c_U-24() {
  need_file /etc/passwd || return
  local bad="" n uid g h s f
  while IFS=: read -r n uid g h s; do
    [ -d "$h" ] && [ "$h" != / ] || continue
    for f in .profile .bashrc .bash_profile .bash_login .bash_logout .kshrc .cshrc .login .exrc .netrc .zshrc .zprofile; do
      [ -f "$h/$f" ] || continue
      o="$(owner_of "$h/$f")"
      if { [ "$o" != root ] && [ "$o" != "$n" ]; } || other_writable "$h/$f" || group_writable "$h/$f"; then bad="$bad
$(meta "$h/$f")"; fi
    done
  done < <(passwd_rows)
  if [ -n "$bad" ]; then printf '%s\n' "$bad" | sed '/^$/d' | ev_lines; res FAIL "Environment files writable by others or owned by another account"; return; fi
  [ "$IS_ROOT" = 1 ] || { res MANUAL "No problem in the readable home directories; other accounts' files need root to check"; return; }
  res PASS "Environment files are owned by root or the account and not writable by others"
}

