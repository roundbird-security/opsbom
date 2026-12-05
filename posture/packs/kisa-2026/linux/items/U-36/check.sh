# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-36: r-service state (rservices_on)
c_U-36() { if rservices_on; then res FAIL "r-services (rlogin, rsh, rexec) are enabled"; else none_found "r-services are not enabled"; fi; }

