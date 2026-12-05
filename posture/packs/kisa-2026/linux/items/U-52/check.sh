# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-52: Telnet units, processes, tcp/23 and inetd entries
c_U-52() { if svc_on "telnet.socket telnetd.service" "in.telnetd telnetd" "tcp/23" || inetd_on telnet; then res FAIL "Telnet is enabled"; else none_found "Telnet is not enabled"; fi; }

