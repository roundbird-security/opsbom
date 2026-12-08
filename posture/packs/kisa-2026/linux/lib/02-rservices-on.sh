# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# rservices_on - rlogin, rsh or rexec enabled: units, processes, tcp/512-514 or inetd entries
rservices_on() { svc_on "rlogin.socket rsh.socket rexec.socket" "in.rlogind in.rshd in.rexecd rlogind rshd rexecd" "tcp/512 tcp/513 tcp/514" || inetd_on login shell exec rlogin rsh rexec; }

