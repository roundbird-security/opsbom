# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-34: finger units, processes, tcp/79 and inetd entries
c_U-34() { if svc_on "finger.socket cfingerd.service efingerd.service" "fingerd in.fingerd cfingerd efingerd" "tcp/79" || inetd_on finger; then res FAIL "Finger service is enabled"; else none_found "Finger service is not enabled"; fi; }

