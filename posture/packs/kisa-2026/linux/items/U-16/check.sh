# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-16: owner and mode of /etc/passwd
c_U-16() { check_file /etc/passwd 644 root; case $? in 0) res PASS "/etc/passwd root-owned, 644 or less" ;; 2) res MANUAL "/etc/passwd missing" ;; *) res FAIL "/etc/passwd owner or mode exceeds root/644" ;; esac; }

