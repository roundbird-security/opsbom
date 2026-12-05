# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-14: PATH, setenv PATH and set path in system-wide start-up files and in the start-up files of root and
# regular login accounts
c_U-14() {
  need_file /etc/passwd || return
  local f bad="" home
  local files="/etc/profile /etc/bash.bashrc /etc/bashrc /etc/environment /etc/profile.d/*.sh /etc/csh.cshrc /etc/csh.login"
  local hfiles="/root/.profile /root/.bashrc /root/.bash_profile /root/.cshrc /root/.login /root/.kshrc"
  while IFS=: read -r n uid g home s; do
    [ "$uid" -ge "$UID_MIN" ] && is_login_shell "$s" && hfiles="$hfiles $home/.profile $home/.bashrc $home/.bash_profile $home/.cshrc $home/.login $home/.kshrc"
  done < <(passwd_rows)
  : > "$WORK_DIR/u14.unread"
  for f in $files $hfiles; do
    # files under home directories: regular files only, a symbolic link is not followed
    case " $hfiles " in *" $f "*) if [ -L "$f" ] || { [ -e "$f" ] && [ ! -f "$f" ]; }; then echo "$f: not a regular file, not read" >> "$WORK_DIR/u14.unread"; continue; fi ;; esac
    [ -e "$f" ] || continue
    [ -r "$f" ] || { echo "$f: not readable" >> "$WORK_DIR/u14.unread"; continue; }
    conf "$f" | grep -E '(^|[[:space:];])PATH=' | while IFS= read -r l; do
      v="${l#*PATH=}"; v="${v%%[;[:space:]]*}"; v="$(printf '%s' "$v" | tr -d '"'"'")"
      printf '%s' "$v" | awk -F: '{ for (i=1;i<NF;i++) if ($i=="." || $i=="") bad=1 } END{exit !bad}' && echo "$f: PATH=$v"
    done
    # csh: setenv PATH a:b and set path = ( a b ) - "." anywhere but the last entry
    conf "$f" | grep -E '^[[:space:]]*setenv[[:space:]]+PATH[[:space:]]' | while IFS= read -r l; do
      v="$(printf '%s' "$l" | awk '{print $3}' | tr -d '"'"'")"
      printf '%s' "$v" | awk -F: '{ for (i=1;i<NF;i++) if ($i=="." || $i=="") bad=1 } END{exit !bad}' && echo "$f: setenv PATH $v"
    done
    conf "$f" | grep -E '^[[:space:]]*set[[:space:]]+path[[:space:]]*=' | while IFS= read -r l; do
      v="$(printf '%s' "$l" | sed -E 's/.*\((.*)\).*/\1/')"
      printf '%s\n' "$v" | awk '{ for (i=1;i<NF;i++) if ($i==".") bad=1 } END{exit !bad}' && echo "$f: set path=($v)"
    done
  done > "$WORK_DIR/u14.tmp"
  [ -r /root ] && ev "$(meta /root)"
  head -n 50 "$WORK_DIR/u14.unread" | ev_lines
  if [ -s "$WORK_DIR/u14.tmp" ]; then ev_lines < "$WORK_DIR/u14.tmp"; rm -f "$WORK_DIR/u14.tmp" "$WORK_DIR/u14.unread"; res FAIL "PATH puts the current directory before the end"; return; fi
  rm -f "$WORK_DIR/u14.tmp"
  case ":$PATH:" in *:.:*|*::*) ev "current PATH=$PATH" ;; esac
  [ -s "$WORK_DIR/u14.unread" ] && { rm -f "$WORK_DIR/u14.unread"; res MANUAL "No PATH problem in the files read; some environment files could not be read"; return; }
  rm -f "$WORK_DIR/u14.unread"
  [ "$IS_ROOT" = 1 ] || { res MANUAL "No PATH problem in the files read; other accounts' files need root to read"; return; }
  res PASS "No PATH setting has '.' or an empty entry before the end"
}

