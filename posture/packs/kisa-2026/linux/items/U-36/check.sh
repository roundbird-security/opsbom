# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-36: r-service state (rservices_on)
c_U-36() { if rservices_on; then res FAIL "r-services (rlogin, rsh, rexec) are enabled"; else none_found "r-services are not enabled"; fi; }

