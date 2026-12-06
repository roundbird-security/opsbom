# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# pem_certs_only FILE - status 0 when FILE holds PEM blocks and every block is a CERTIFICATE or TRUSTED CERTIFICATE
# (public data); 1 when it holds another block (a private key), no block, a NUL byte or a "-----BEGIN" that is not
# a complete block header; 2 when FILE is not read: not a readable regular file, a path under /proc, /sys or /dev
# (sys_path), or larger than 1 MiB, where a read can block, never end or leave blocks unread
pem_certs_only() {
  [ -f "$1" ] && [ -r "$1" ] && ! sys_path "$1" || return 2
  [ "$(head -c 1048577 "$1" 2>/dev/null | wc -c)" -le 1048576 ] || return 2
  [ "$(head -c 1048576 "$1" 2>/dev/null | tr -dc '\000' | head -c 1 | wc -c)" -eq 0 ] || return 1
  head -c 1048576 "$1" 2>/dev/null | awk '{ s = $0
      while ((i = index(s, "-----BEGIN")) > 0) {
        s = substr(s, i + 10)
        if (match(s, /^ [A-Z0-9][A-Z0-9 ]*-----/)) { l = substr(s, 2, RLENGTH - 6); n++; if (l != "CERTIFICATE" && l != "TRUSTED CERTIFICATE") bad = 1 }
        else bad = 1
      } }
    END { exit !(n > 0 && !bad) }'
}
