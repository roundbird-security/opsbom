# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# ---------------------------------------------------------------- result helpers (child)
# result of the item that runs in this process; evidence lines go to EV_FILE, EV_MAX of them at most
R_STATUS=""; R_SUMMARY=""; EV_FILE=/dev/null; EV_COUNT=0; EV_MAX=200

# res STATUS SUMMARY - the first call wins
res() { [ -n "$R_STATUS" ] && return 0; R_STATUS="$1"; R_SUMMARY="$2"; }

# mask - stdin: IPv4 and IPv6 addresses replaced by <ipv4> and <ipv6> unless --keep-addresses, and with
# --mask-hostname this host's names replaced by <host> in any letter case (sed -E and the s///I flag)
mask() {
  # the host name stands alone: not joined to letters, digits, underscores or hyphens
  local h=""
  if [ -n "${MASK_HOST_RE:-}" ]; then h="s/(^|[^A-Za-z0-9_<-])(${MASK_HOST_RE})([^A-Za-z0-9_-]|\$)/\\1<host>\\3/gI"; fi
  if [ "$KEEP_ADDR" = 1 ]; then if [ -n "$h" ]; then sed -E -e "$h" -e "$h"; else cat; fi; return; fi
  # an address is not joined to letters, digits or dots, and has a hyphen or underscore on one side at most
  # (keeps versions like pkg-4.1.5.1-24; a trailing dot ends it); each rule runs twice because a match consumes a delimiter
  local v4='s/(^|[^A-Za-z0-9.])([0-9]{1,3}\.){3}[0-9]{1,3}(\/[0-9]{1,2})?(\.?)([^A-Za-z0-9._-]|$)/\1<ipv4>\4\5/g'
  local v4b='s/(^|[^A-Za-z0-9._-])([0-9]{1,3}\.){3}[0-9]{1,3}(\/[0-9]{1,2})?([_-])/\1<ipv4>\4/g'
  sed -E ${h:+-e "$h" -e "$h"} -e "$v4" -e "$v4" -e "$v4b" -e "$v4b" -e "$v4" \
         -e 's/([0-9A-Fa-f]{1,4}:){6}<ipv4>/<ipv6>/g' \
         -e 's/([0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}/<ipv6>/g' \
         -e 's/[0-9A-Fa-f:]*[0-9A-Fa-f]::[0-9A-Fa-f:]*|::[0-9A-Fa-f]{1,4}(:[0-9A-Fa-f]{1,4})*/<ipv6>/g'
}

# u8 - stdin to valid UTF-8: LC_ALL=C cuts bytes, so a cut may split a character and file names may
# hold other encodings; such bytes are dropped (without iconv every non-ASCII byte is dropped)
if command -v iconv >/dev/null 2>&1 && [ "$(printf 'ok' | iconv -c -f UTF-8 -t UTF-8 2>/dev/null)" = ok ]; then
  u8() { iconv -c -f UTF-8 -t UTF-8 2>/dev/null; return 0; }
else
  u8() { tr -d '\200-\377'; }
fi
# redact - stdin: logging rules with database and credential parameters, URL user info and bearer tokens replaced
redact() {
  sed -E -e 's/(:om[a-z0-9_]+:).*/\1<parameters not recorded>/' \
         -e 's/(action|module|input|destination|source)[[:space:]]*\(.*/\1(<parameters not recorded>)/I' \
         -e 's#([a-z][a-z0-9+.-]*://)[^/@[:space:]"]+@#\1<not recorded>@#Ig' \
         -e 's/(bearer|basic)[[:space:]]+[^[:space:]"]+/\1 <not recorded>/Ig' \
         -e 's/(password|passwd|pwd|secret|token|apikey|api_key|uid|user(name)?|httpheadervalue|authorization)[[:space:]]*[=(:][[:space:]]*("[^"]*"?|[^[:space:]);]*)/\1=<not recorded>/Ig'
}
# join_stmts [-n] - stdin: lines of one statement joined until its parentheses balance (quoted text ignored), 100 lines
# at most; with -n each statement is printed as LINE<TAB>STATEMENT (LINE its first line) and blank lines between
# statements are left out
join_stmts() {
  awk -v nr="${1:-}" '
       nr != "" && buf == "" && $0 ~ /^[ \t]*$/ { next }
       { if (buf == "") start = NR
         buf = (buf == "") ? $0 : buf " " $0; n++
         if (q || $0 ~ /[()"]/) for (i = 1; i <= length($0); i++) { c = substr($0, i, 1)
           if (c == "\\" && q) { i++; continue }
           if (c == "\"") q = !q; else if (!q && c == "(") d++; else if (!q && c == ")") d-- }
         if (d <= 0 || n >= 100) { print (nr != "" ? start "\t" : "") buf; buf = ""; d = 0; q = 0; n = 0 } }
       END { if (buf != "") print (nr != "" ? start "\t" : "") buf }'
}

# ev LINE... - add evidence lines (addresses masked, control characters removed, 300 bytes max, valid UTF-8);
# a call inside a pipeline runs in a subshell and does not advance EV_COUNT, so ev_json applies the limit again
ev() {
  local line
  for line in "$@"; do
    [ "$EV_COUNT" -ge "$EV_MAX" ] && { [ "$EV_COUNT" -eq "$EV_MAX" ] && printf '%s\n' "... (more lines omitted)" >> "$EV_FILE"; EV_COUNT=$((EV_COUNT+1)); return 0; }
    printf '%s\n' "$line" | tr -d '\000-\010\013-\037\177' | mask | cut -c1-300 | u8 >> "$EV_FILE"
    EV_COUNT=$((EV_COUNT+1))
  done
}
# mask_prefix - stdin: address prefixes such as 192.168.1. (hosts.allow, exports) replaced unless --keep-addresses
mask_prefix() {
  local p='s/(^|[^A-Za-z0-9._-])([0-9]{1,3}\.){1,3}([^A-Za-z0-9._-]|$)/\1<ipv4>\3/g'
  if [ "$KEEP_ADDR" = 1 ]; then cat; else sed -E -e "$p" -e "$p"; fi
}
# ev_lines - evidence from stdin
ev_lines() { local l; while IFS= read -r l; do ev "$l"; done; }

# esc_name PATH - the path with control characters shown as ?, so that one name stays on one evidence line
esc_name() { printf '%s' "$1" | tr '\001-\037\177' '?'; }
# meta PATH - "PATH mode=... owner=... group=..." of PATH (a symbolic link is followed); fails when stat fails
meta() { local s; s="$(stat -Lc 'mode=%a owner=%U group=%G' "$1" 2>/dev/null)" && [ -n "$s" ] || return 1; printf '%s %s\n' "$(esc_name "$1")" "$s"; }
# nl_safe - NUL-separated paths to one path per line, a newline inside a name carried as \037 (restore with ${p//$'\037'/$'\n'})
nl_safe() { tr '\037\n\000' '?\037\n'; }
# need_file FILE - MANUAL when an account database cannot be read (an empty read is never a PASS)
need_file() { [ -r "$1" ] && return 0; res MANUAL "$1 is not readable"; return 1; }
# mode_of / owner_of / group_of PATH - octal mode, owner name and group name (a symbolic link is followed)
mode_of() { stat -Lc '%a' "$1" 2>/dev/null; }
owner_of() { stat -Lc '%U' "$1" 2>/dev/null; }
group_of() { stat -Lc '%G' "$1" 2>/dev/null; }
# lmode_of / lowner_of / lmeta PATH - as mode_of, owner_of and meta for the path itself (a symbolic link is not
# followed). For paths that another account controls: following its link would report a file that it cannot read
lmode_of() { stat -c '%a' -- "$1" 2>/dev/null; }
lowner_of() { stat -c '%U' -- "$1" 2>/dev/null; }
lmeta() { local s; s="$(stat -c 'mode=%a owner=%U group=%G' -- "$1" 2>/dev/null)" && [ -n "$s" ] || return 1; printf '%s %s\n' "$(esc_name "$1")" "$s"; }
# pin_dir PATH - enter the directory PATH without following PATH itself when it is a symbolic link: lstat of PATH gives
# a directory, cd -P enters it, and the working directory must then have the device and inode of that lstat. Lookups
# relative to the working directory do not resolve PATH again, so an account that swaps PATH for a link afterwards
# cannot redirect them. Status 0 entered; 1 missing or not a directory; 3 a symbolic link (not entered); 4 a directory
# that cannot be entered (no search permission); 5 a path that exists but whose lstat fails; 2 changed between the
# lstat and the cd (the working directory is then unspecified: callers run it in a subshell). A relative PATH is given
# as ./NAME, so that CDPATH is not searched
pin_dir() {
  local s c
  if ! s="$(stat -c '%d:%i:%F' -- "$1" 2>/dev/null)"; then { [ -e "$1" ] || [ -L "$1" ]; } && return 5; return 1; fi
  case "$s" in *:directory) ;; *:"symbolic link") return 3 ;; *) return 1 ;; esac
  if ! cd -P -- "$1" 2>/dev/null; then [ "$(stat -c '%d:%i:%F' -- "$1" 2>/dev/null)" = "$s" ] && return 4; return 2; fi
  c="$(stat -c '%d:%i:%F' . 2>/dev/null)"
  [ "$c" = "$s" ] || return 2
}
# enter_home DIR - make DIR (a home directory of /etc/passwd, resolved once by cd -P, CDPATH not searched) the working
# directory, for a caller that runs in a subshell and reads the files of the home relative to it (pin_dir). The work
# directory is a path relative to the output directory, so it is first opened on a descriptor and WORK_DIR becomes
# /proc/PID/fd/N of this shell. Status 1 when DIR is not entered
enter_home() {
  local w
  exec {w}<"$WORK_DIR" 2>/dev/null || return 1
  WORK_DIR="/proc/$BASHPID/fd/$w"
  CDPATH="" cd -P -- "$1" 2>/dev/null || return 1
}
# home_closed DIR - DIR is a directory that this process cannot enter (no search permission, as for the home of another
# account on a network file system that maps root to an unprivileged user). Its files cannot be checked, so items
# record it as not read. The test is a cd in a subshell: test -x would report a directory as searchable to root
home_closed() { [ -d "$1" ] && ! ( CDPATH="" cd -P -- "$1" ) 2>/dev/null; }
# mode_within FILE MAX: no permission bit outside octal MAX (special bits count)
mode_within() { local m; m="$(mode_of "$1")" || return 2; [ -n "$m" ] || return 2; [ $(( 8#$m & ~8#$2 & 8#7777 )) -eq 0 ]; }
# other_writable / group_writable PATH - the write bit for others / for the group is set (false when unreadable)
other_writable() { local m; m="$(mode_of "$1")" || return 1; [ $(( 8#$m & 8#002 )) -ne 0 ]; }
group_writable() { local m; m="$(mode_of "$1")" || return 1; [ $(( 8#$m & 8#020 )) -ne 0 ]; }

# check_file FILE MAXMODE OWNERS(regex) -> 0 ok, 1 bad, 2 missing; adds evidence
check_file() {
  local f="$1" max="$2" owners="${3:-root}" o
  [ -e "$f" ] || return 2
  ev "$(meta "$f")"
  o="$(owner_of "$f")"
  printf '%s' "$o" | grep -Eqx "$owners" || return 1
  mode_within "$f" "$max" || return 1
  return 0
}

# conf FILE - FILE without comments and blank lines; regular readable files only, first 1 MiB (a FIFO or
# device must not block or grow); prints nothing and fails otherwise
conf() { [ -f "$1" ] && [ -r "$1" ] && head -c 1048576 "$1" 2>/dev/null | sed -e 's/[[:space:]]*#.*$//' -e '/^[[:space:]]*$/d'; }
# home_file PATH - a regular file that is not a symbolic link (files under home directories)
home_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
# proc_start PID - "PPID START" of process PID (fields 4 and 22 of /proc/PID/stat: parent and start time in clock
# ticks after boot; the name before them may hold blanks and parentheses); nothing when it is not read
proc_start() {
  local s; local -a f
  { IFS= read -r s < "/proc/$1/stat"; } 2>/dev/null || return 0
  read -r -a f <<< "${s##*) }"
  [ "${#f[@]}" -ge 20 ] && printf '%s %s\n' "${f[1]}" "${f[19]}"
}
# read_own FILE MAX OWNERS OUT - copy FILE into OUT (at most MAX + 1 bytes) when FILE is a regular file owned by one
# of the uids OWNERS (separated by spaces). The file is opened once, by dd with iflag=nofollow,nonblock: a symbolic
# link is not followed and a FIFO does not block. dd opens its input, then blocks opening its output FIFO, and reads
# only after this function opens that FIFO; before that, the opened object (/proc/PID/fd/0 of dd) must have the device,
# inode, type and owner that the path had when it was checked. Otherwise dd is killed before it reads anything. A
# FIFO swapped in between the check and the open is still opened (for reading, without blocking, so a writer waiting
# on it is released) but not read: bash and coreutils have no open that refuses a FIFO before it opens it. The kill
# goes only to the dd started here: its parent and start time (proc_start) are recorded when it starts and compared
# again right before the kill, so a pid that the system gave to another process after dd ended is not signalled
# (where /proc/self/stat is not readable, dd is killed without that comparison, so that it does not stay blocked).
# Status 0 read, 1 larger than MAX, 2 not read (another type or owner, a link, replaced between the check and the
# open, no dd or /proc). Used for files in directories that another account controls: that account can swap a
# checked path for a link or a FIFO
read_own() {
  local p="$1" max="$2" owners=" $3 " out="$4" pre post fifo pid st i rc
  : > "$out" || return 2
  pre="$(stat -c '%d:%i:%F:%u' -- "$p" 2>/dev/null)" || return 2
  case "$pre" in *":regular file:"*|*":regular empty file:"*) ;; *) return 2 ;; esac
  case "$owners" in *" ${pre##*:} "*) ;; *) return 2 ;; esac
  fifo="$WORK_DIR/rd.$BASHPID.$RANDOM"
  mkfifo -m 600 "$fifo" 2>/dev/null || return 2
  # dd opens its input on fd 0 (closed here), then blocks opening the FIFO until it is read below
  dd if="$p" of="$fifo" iflag=nofollow,nonblock,fullblock bs="$((max + 1))" count=1 0<&- 1>&- 2>/dev/null &
  pid=$!
  # the dd of this shell: the recorded parent is this shell; empty when dd already ended (nothing is killed then)
  st="$(proc_start "$pid")"; case "$st" in "$BASHPID "*) ;; *) st="" ;; esac
  for i in $(seq 1 250); do [ -e "/proc/$pid/fd/0" ] && break; kill -0 "$pid" 2>/dev/null || break; sleep 0.02; done
  post="$(stat -L -c '%d:%i:%F:%u' "/proc/$pid/fd/0" 2>/dev/null)"
  if [ -z "$post" ] || [ "$post" != "$pre" ]; then
    if [ -n "$st" ]; then [ "$(proc_start "$pid")" = "$st" ] && kill "$pid" 2>/dev/null
    elif ! [ -r /proc/self/stat ]; then kill "$pid" 2>/dev/null; fi
    wait "$pid" 2>/dev/null; rm -f "$fifo"; return 2
  fi
  cat "$fifo" > "$out" 2>/dev/null; wait "$pid"; rc=$?; rm -f "$fifo"
  [ "$rc" = 0 ] || return 2
  [ "$(wc -c < "$out")" -le "$max" ] || return 1
}
# conf_kv FILE KEY - value of "KEY value" or "KEY=value" (last one wins), case-insensitive key
conf_kv() {
  [ -r "$1" ] || return 1
  awk -v k="$2" 'BEGIN{k=tolower(k)} { sub(/#.*/,""); line=$0; gsub(/=/," = ",line); n=split(line,a," ");
    if (n>=2 && tolower(a[1])==k) { v=(a[2]=="=")?a[3]:a[2]; for(i=(a[2]=="=")?4:3;i<=n;i++) v=v" "a[i]; val=v; found=1 } }
    END{ if(found){print val} else exit 1 }' "$1"
}

# is_login_shell SHELL - false for nologin, false, true, sync, shutdown and halt (any directory); an empty
# shell field counts as a login shell, because login then starts /bin/sh
is_login_shell() { case "${1##*/}" in nologin|false|true|sync|shutdown|halt|"") [ -z "$1" ] && return 0; return 1 ;; *) return 0 ;; esac; }

# passwd rows as "user:uid:gid:home:shell" (read with IFS=: so that an empty home keeps its place)
passwd_rows() { awk -F: '{print $1":"$3":"$4":"$6":"$7}' /etc/passwd 2>/dev/null; }

