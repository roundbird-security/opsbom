# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-40: owner, mode and export lines of /etc/exports
c_U-40() {
  if ! nfs_server_on && [ -z "$(conf /etc/exports 2>/dev/null)" ]; then none_na "NFS server is not in use"; return; fi
  local bad=""
  check_file /etc/exports 644 root || bad="$bad /etc/exports(owner or mode)"
  conf /etc/exports 2>/dev/null | mask_prefix | ev_lines
  if conf /etc/exports 2>/dev/null | awk '{ for (i=2;i<=NF;i++) if ($i ~ /^\*/ || $i ~ /^\(/) f=1; if (NF==1) f=1 } END{exit !f}'; then bad="$bad export open to every host"; fi
  conf /etc/exports 2>/dev/null | grep -q no_root_squash && bad="$bad no_root_squash"
  [ -n "$bad" ] && { res FAIL "NFS access control weak:$bad"; return; }
  res PASS "NFS exports are limited to named hosts"
}

