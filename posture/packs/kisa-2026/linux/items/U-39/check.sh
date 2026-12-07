# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-39: NFS server state; /etc/exports lines as evidence
c_U-39() {
  if nfs_server_on; then conf /etc/exports 2>/dev/null | head -n 30 | mask_prefix | ev_lines; res MANUAL "NFS server is running; confirm it is needed"; return; fi
  none_found "NFS server is not running"
}

