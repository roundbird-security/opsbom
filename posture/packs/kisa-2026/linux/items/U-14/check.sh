# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-14: PATH, setenv PATH and set path in system-wide start-up files and in the start-up files of root and
# regular login accounts (read with read_own: a file of root or the account only, no link followed). A home directory
# that cannot be entered (home_closed) is not read
c_U-14() {
  need_file /etc/passwd || return
  local f bad="" home own src rc
  local files="/etc/profile /etc/bash.bashrc /etc/bashrc /etc/environment /etc/profile.d/*.sh /etc/csh.cshrc /etc/csh.login"
  local hfiles="/root/.profile:0 /root/.bashrc:0 /root/.bash_profile:0 /root/.cshrc:0 /root/.login:0 /root/.kshrc:0"
  : > "$WORK_DIR/u14.unread"
  home_closed /root && echo "/root: home directory not entered, not read" >> "$WORK_DIR/u14.unread"
  while IFS=: read -r n uid g home s; do
    [ "$uid" -ge "$UID_MIN" ] && is_login_shell "$s" || continue
    home_closed "$home" && { echo "$home: home directory not entered, not read" >> "$WORK_DIR/u14.unread"; continue; }
    hfiles="$hfiles $home/.profile:$uid $home/.bashrc:$uid $home/.bash_profile:$uid $home/.cshrc:$uid $home/.login:$uid $home/.kshrc:$uid"
  done < <(passwd_rows)
  for f in $files $hfiles; do
    # files under home directories (PATH:UID): regular files only, a symbolic link is not followed
    own=""; case "$f" in *:*) case "${f##*:}" in ''|*[!0-9]*) ;; *) own="${f##*:}"; f="${f%:*}" ;; esac ;; esac
    if [ -n "$own" ] && { [ -L "$f" ] || { [ -e "$f" ] && [ ! -f "$f" ]; }; }; then echo "$f: not a regular file, not read" >> "$WORK_DIR/u14.unread"; continue; fi
    [ -e "$f" ] || continue
    [ -r "$f" ] || { echo "$f: not readable" >> "$WORK_DIR/u14.unread"; continue; }
    src="$f"
    if [ -n "$own" ]; then
      read_own "$f" 1048576 "0 $own" "$WORK_DIR/u14r.tmp"; rc=$?
      [ "$rc" = 2 ] && { echo "$f: not read (changed, or not a file of root or the account)" >> "$WORK_DIR/u14.unread"; continue; }
      src="$WORK_DIR/u14r.tmp"
    fi
    conf "$src" | grep -E '(^|[[:space:];])PATH=' | while IFS= read -r l; do
      v="${l#*PATH=}"; v="${v%%[;[:space:]]*}"; v="$(printf '%s' "$v" | tr -d '"'"'")"
      printf '%s' "$v" | awk -F: '{ for (i=1;i<NF;i++) if ($i=="." || $i=="") bad=1 } END{exit !bad}' && echo "$f: PATH=$v"
    done
    # csh: setenv PATH a:b and set path = ( a b ) - "." anywhere but the last entry
    conf "$src" | grep -E '^[[:space:]]*setenv[[:space:]]+PATH[[:space:]]' | while IFS= read -r l; do
      v="$(printf '%s' "$l" | awk '{print $3}' | tr -d '"'"'")"
      printf '%s' "$v" | awk -F: '{ for (i=1;i<NF;i++) if ($i=="." || $i=="") bad=1 } END{exit !bad}' && echo "$f: setenv PATH $v"
    done
    conf "$src" | grep -E '^[[:space:]]*set[[:space:]]+path[[:space:]]*=' | while IFS= read -r l; do
      v="$(printf '%s' "$l" | sed -E 's/.*\((.*)\).*/\1/')"
      printf '%s\n' "$v" | awk '{ for (i=1;i<NF;i++) if ($i==".") bad=1 } END{exit !bad}' && echo "$f: set path=($v)"
    done
  done > "$WORK_DIR/u14.tmp"
  [ -r /root ] && ev "$(meta /root)"
  head -n 50 "$WORK_DIR/u14.unread" | ev_lines
  if [ -s "$WORK_DIR/u14.tmp" ]; then ev_lines < "$WORK_DIR/u14.tmp"; rm -f "$WORK_DIR/u14.tmp" "$WORK_DIR/u14.unread"; res FAIL "PATH puts the current directory before the end"; return; fi
  rm -f "$WORK_DIR/u14.tmp" "$WORK_DIR/u14r.tmp"
  case ":$PATH:" in *:.:*|*::*) ev "current PATH=$PATH" ;; esac
  [ -s "$WORK_DIR/u14.unread" ] && { rm -f "$WORK_DIR/u14.unread"; res MANUAL "No PATH problem in the files read; some environment files or home directories are not readable"; return; }
  rm -f "$WORK_DIR/u14.unread"
  [ "$IS_ROOT" = 1 ] || { res MANUAL "No PATH problem in the files read; other accounts' files need root to read"; return; }
  res PASS "No PATH setting has '.' or an empty entry before the end"
}

