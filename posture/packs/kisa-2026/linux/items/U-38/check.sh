# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-38: echo, discard, daytime and chargen units, ports and inetd entries
c_U-38() {
  if svc_on "echo.socket discard.socket daytime.socket chargen.socket" "" "tcp/7 udp/7 tcp/9 udp/9 tcp/13 udp/13 tcp/19 udp/19" || inetd_on echo discard daytime chargen; then
    res FAIL "echo, discard, daytime or chargen is enabled"; else none_found "DoS-prone simple services are not enabled"; fi
}

