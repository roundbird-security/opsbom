# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# ---------------------------------------------------------------- filesystem scans
# scan_roots - directories to walk: system directories (default) or every local filesystem (--full)
scan_roots() {
  if [ "$FULL" = 1 ]; then
    awk '$3 ~ /^(ext[234]|xfs|btrfs|zfs|f2fs|jfs|reiserfs)$/ {print $2}' /proc/mounts | sort -u
  else
    local d; for d in /bin /sbin /usr /lib /lib32 /lib64 /libx32 /opt /etc /var /root /boot /tmp /var/tmp /dev/shm; do
      [ -d "$d" ] && [ ! -L "$d" ] && echo "$d"; done
  fi
}
# PRUNE_EXPR - paths that are never walked: pseudo filesystems, container, snap and VM image storage
# (expanded unquoted into the find arguments)
PRUNE_EXPR='( -path /proc -o -path /sys -o -path /run -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /var/lib/containers -o -path /var/lib/kubelet -o -path /var/lib/lxd -o -path /var/lib/snapd -o -path /snap -o -path /var/snap -o -path /var/lib/libvirt/images )'
# find_usable - find exists and supports every predicate the scans use (busybox find has no -nouser)
find_usable() { find / -maxdepth 0 -xdev \( -path /proc -o -nouser -o -nogroup -o -perm /6000 -o -perm -0002 \) -prune -o -type f -print0 >/dev/null 2>&1; }
# fs_find FIND-TESTS... - matching paths under scan_roots, one per line (see nl_safe); a failed walk is noted for fs_find_failed
fs_find() {
  local r
  rm -f "$WORK_DIR/fs_find.fail"
  # shellcheck disable=SC2086
  scan_roots | while IFS= read -r r; do find "$r" -xdev $PRUNE_EXPR -prune -o "$@" -print0 2>/dev/null || echo "$r" >> "$WORK_DIR/fs_find.fail"; done | nl_safe | sort -u
}
# fs_find_failed - the last fs_find had a walk that ended with an error
fs_find_failed() { [ -s "$WORK_DIR/fs_find.fail" ]; }
# scan_unusable / scan_failed_empty LIST - MANUAL when find cannot run the scan, or a walk failed and LIST is empty
scan_unusable() { find_usable || { res MANUAL "find is missing or does not support the tests this scan needs; check manually"; return 0; }; return 1; }
scan_failed_empty() { [ -z "$1" ] && fs_find_failed && { res MANUAL "The filesystem walk ended with an error and found nothing; check manually"; return 0; }; return 1; }
# scan_scope - evidence line that names the walked scope
scan_scope() { if [ "$FULL" = 1 ]; then echo "scope: all local filesystems"; else echo "scope: system directories (use --full for all local filesystems)"; fi; }

