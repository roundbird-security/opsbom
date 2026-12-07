# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-27: owner, mode and '+' entries of /etc/hosts.equiv and each account's .rhosts (read with read_own: a file of root
# or the account only, no link followed; owner and mode of a .rhosts are read from the path itself, so that a link
# swapped in after the check reports the link, not its target); r-service state. A home directory that cannot be entered
# (home_closed) is not read
c_U-27() {
  need_file /etc/passwd || return
  local files="" bad="" unread="" f n uid g h s p who o m
  [ -e /etc/hosts.equiv ] && files="/etc/hosts.equiv:0:root"
  while IFS=: read -r n uid g h s; do
    if home_closed "$h"; then ev "$h: home directory not entered, .rhosts not read"; unread="$unread $h(home not entered)"; continue; fi
    { [ -e "$h/.rhosts" ] || [ -L "$h/.rhosts" ]; } && files="$files $h/.rhosts:$uid:$n"
  done < <(passwd_rows)
  for f in $files; do
    who="${f##*:}"; p="${f%:*}"; uid="${p##*:}"; p="${p%:*}"
    # .rhosts in a home: a regular file only, a symbolic link is not followed
    if [ "$p" != /etc/hosts.equiv ] && ! home_file "$p"; then ev "$p: not a regular file, not read"; unread="$unread $p"; continue; fi
    if [ "$p" = /etc/hosts.equiv ]; then ev "$(meta "$p")"; o="$(owner_of "$p")"; m="$(mode_of "$p")"
    else ev "$(lmeta "$p")"; o="$(lowner_of "$p")"; m="$(lmode_of "$p")"; fi
    { [ "$o" = root ] || [ "$o" = "$who" ]; } || bad="$bad $p(owner)"
    { [ -n "$m" ] && [ $(( 8#$m & ~8#600 & 8#7777 )) -eq 0 ]; } || bad="$bad $p(mode)"
    [ -r "$p" ] || { unread="$unread $p"; continue; }
    if [ "$p" = /etc/hosts.equiv ]; then conf "$p" > "$WORK_DIR/u27.tmp"
    else read_own "$p" 1048576 "0 $uid" "$WORK_DIR/u27.tmp" || { ev "$p: not read (changed, or not a file of root or the account)"; unread="$unread $p"; continue; }; fi
    conf "$WORK_DIR/u27.tmp" | awk '{ for (i=1;i<=NF;i++) if ($i=="+") f=1 } END{exit !f}' && bad="$bad $p(+ entry)"
  done
  rm -f "$WORK_DIR/u27.tmp"
  if ! rservices_on; then svc_unsure || res PASS "r-services are not enabled"; [ -n "$bad" ] && ev "unsafe trust files remain:$bad"; return; fi
  if [ -n "$bad" ]; then res FAIL "r-services enabled with unsafe trust files:$bad"; return; fi
  [ -n "$unread" ] && { res MANUAL "r-services enabled; trust files not readable:$unread"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "r-services enabled; .rhosts files of other accounts need root to check"; return; }
  res PASS "Trust files are restricted"
}

