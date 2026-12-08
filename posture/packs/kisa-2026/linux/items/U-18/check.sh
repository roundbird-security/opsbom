# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-18: owner and mode of /etc/shadow
c_U-18() { check_file /etc/shadow 400 root; case $? in 0) res PASS "/etc/shadow root-owned, 400 or less" ;; 2) res FAIL "/etc/shadow missing" ;; *) res FAIL "/etc/shadow owner or mode exceeds root/400" ;; esac; }
