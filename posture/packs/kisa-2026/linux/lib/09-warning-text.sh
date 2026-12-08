# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# warning_text FILE - status 0 when FILE holds a warning word (English or Korean), 1 when it does not, 2 when FILE is
# not read: not a readable regular file, or a path under /proc, /sys or /dev (sys_path), where a read can block
warning_text() {
  [ -f "$1" ] && [ -r "$1" ] && ! sys_path "$1" || return 2
  head -c 1048576 "$1" 2>/dev/null | grep -Eiq '(authori[sz]ed|unauthori[sz]ed|warning|prohibited|monitor|legal|허가|경고|금지)'
}
