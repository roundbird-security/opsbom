# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-19: owner and mode of /etc/hosts
c_U-19() { check_file /etc/hosts 644 root; case $? in 0) res PASS "/etc/hosts root-owned, 644 or less" ;; 2) res NA "/etc/hosts missing" ;; *) res FAIL "/etc/hosts owner or mode exceeds root/644" ;; esac; }

