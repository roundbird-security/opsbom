# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-41: autofs unit and automount process
c_U-41() { if svc_on "autofs.service" "automount" ""; then res FAIL "automount (autofs) is enabled"; else res PASS "automount is not enabled"; fi; }

