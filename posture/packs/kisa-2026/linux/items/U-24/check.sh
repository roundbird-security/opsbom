# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-24: owner and mode of environment files (.profile, .bashrc, .netrc and others) in each home directory of
# /etc/passwd. A symbolic link is not followed and not judged: root would report a file that the account cannot read. A
# home directory that cannot be entered (home_closed) is not read
c_U-24() {
  need_file /etc/passwd || return
  local bad="" links="" closed="" n uid g h s f o m
  while IFS=: read -r n uid g h s; do
    [ -d "$h" ] && [ "$h" != / ] || continue
    home_closed "$h" && { closed="$closed
$(esc_name "$h"): home directory not entered, its files not read"; continue; }
    for f in .profile .bashrc .bash_profile .bash_login .bash_logout .kshrc .cshrc .login .exrc .netrc .zshrc .zprofile; do
      [ -L "$h/$f" ] && { links="$links
$(esc_name "$h/$f"): symbolic link, not followed"; continue; }
      [ -f "$h/$f" ] || continue
      o="$(lowner_of "$h/$f")"; m="$(lmode_of "$h/$f")"
      if { [ "$o" != root ] && [ "$o" != "$n" ]; } || { [ -n "$m" ] && [ $(( 8#$m & 8#022 )) -ne 0 ]; }; then bad="$bad
$(lmeta "$h/$f")"; fi
    done
  done < <(passwd_rows)
  printf '%s\n%s\n%s\n' "$bad" "$links" "$closed" | sed '/^$/d' | ev_lines
  [ -n "$bad" ] && { res FAIL "Environment files writable by others or owned by another account"; return; }
  [ -n "$links" ] && { res MANUAL "Some environment files are symbolic links, which are not followed"; return; }
  [ -n "$closed" ] && { res MANUAL "Some home directories cannot be entered; their environment files were not checked"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "No problem in the readable home directories; other accounts' files need root to check"; return; }
  res PASS "Environment files are owned by root or the account and not writable by others"
}

