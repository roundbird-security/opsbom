# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-29: owner and mode of /etc/hosts.lpd
c_U-29() { check_file /etc/hosts.lpd 600 root; case $? in 0) res PASS "/etc/hosts.lpd root-owned, 600 or less" ;; 2) res PASS "/etc/hosts.lpd does not exist" ;; *) res FAIL "/etc/hosts.lpd exceeds root/600" ;; esac; }

