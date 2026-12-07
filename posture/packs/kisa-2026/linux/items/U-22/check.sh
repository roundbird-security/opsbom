# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-22: owner and mode of /etc/services
c_U-22() { check_file /etc/services 644 'root|bin|sys'; case $? in 0) res PASS "/etc/services root-owned, 644 or less" ;; 2) res NA "/etc/services missing" ;; *) res FAIL "/etc/services owner or mode exceeds root/644" ;; esac; }

