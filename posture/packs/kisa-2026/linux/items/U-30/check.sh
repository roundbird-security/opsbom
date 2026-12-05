# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-30: umask in system-wide shell start-up files; UMASK and USERGROUPS_ENAB in login.defs
c_U-30() {
  local f v weak="" any=""
  for f in /etc/profile /etc/bash.bashrc /etc/bashrc /etc/profile.d/*.sh /etc/csh.cshrc /etc/csh.login; do
    [ -r "$f" ] || continue
    for v in $(conf "$f" | sed -nE 's/^[[:space:]]*umask[[:space:]]+([0-7]{3,4}).*/\1/p'); do
      any=1; ev "$f: umask $v"; [ $(( 8#$v & 8#022 )) -eq $(( 8#022 )) ] || weak="$weak $f($v)"
    done
  done
  v="$(login_defs UMASK || true)"
  if [ -n "$v" ]; then any=1; ev "login.defs UMASK=$v"; [ $(( 8#$v & 8#022 )) -eq $(( 8#022 )) ] || weak="$weak login.defs($v)"; fi
  local ug; ug="$(login_defs USERGROUPS_ENAB || true)"; [ -n "$ug" ] && ev "login.defs USERGROUPS_ENAB=$ug (yes lowers the group mask for user private groups)"
  [ -z "$any" ] && { res FAIL "No UMASK setting found"; return; }
  if [ -n "$weak" ]; then
    grep -Eq 'id -gn.*id -un|id -un.*id -gn' /etc/profile /etc/bashrc 2>/dev/null && ev "note: the weaker umask is applied only to user-private groups (RHEL convention); the baseline still requires 022"
    res FAIL "UMASK weaker than 022:$weak"; return
  fi
  res PASS "UMASK settings are 022 or stricter"
}

