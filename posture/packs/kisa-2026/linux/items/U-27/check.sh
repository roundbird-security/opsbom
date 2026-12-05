# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-27: owner, mode and '+' entries of /etc/hosts.equiv and each account's .rhosts; r-service state
c_U-27() {
  need_file /etc/passwd || return
  local files="" bad="" unread="" f n uid g h s
  [ -e /etc/hosts.equiv ] && files="/etc/hosts.equiv:root"
  while IFS=: read -r n uid g h s; do { [ -e "$h/.rhosts" ] || [ -L "$h/.rhosts" ]; } && files="$files $h/.rhosts:$n"; done < <(passwd_rows)
  for f in $files; do
    p="${f%:*}"; who="${f##*:}"
    # .rhosts in a home: a regular file only, a symbolic link is not followed
    if [ "$p" != /etc/hosts.equiv ] && ! home_file "$p"; then ev "$p: not a regular file, not read"; unread="$unread $p"; continue; fi
    ev "$(meta "$p")"
    o="$(owner_of "$p")"
    { [ "$o" = root ] || [ "$o" = "$who" ]; } || bad="$bad $p(owner)"
    mode_within "$p" 600 || bad="$bad $p(mode)"
    [ -r "$p" ] || { unread="$unread $p"; continue; }
    conf "$p" | awk '{ for (i=1;i<=NF;i++) if ($i=="+") f=1 } END{exit !f}' && bad="$bad $p(+ entry)"
  done
  if ! rservices_on; then svc_unsure || res PASS "r-services are not enabled"; [ -n "$bad" ] && ev "unsafe trust files remain:$bad"; return; fi
  if [ -n "$bad" ]; then res FAIL "r-services enabled with unsafe trust files:$bad"; return; fi
  [ -n "$unread" ] && { res MANUAL "r-services enabled; trust files could not be read:$unread"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "r-services enabled; .rhosts files of other accounts need root to check"; return; }
  res PASS "Trust files are restricted"
}

