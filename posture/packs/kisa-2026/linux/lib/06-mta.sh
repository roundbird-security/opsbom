# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
mta() { # prints postfix / sendmail / exim when running or enabled, unknown when only tcp/25 listens
  if svc_on "postfix.service" "master" "" && command -v postconf >/dev/null 2>&1; then echo postfix; return; fi
  if svc_on "sendmail.service" "sendmail" ""; then echo sendmail; return; fi
  if svc_on "exim4.service exim.service" "exim4 exim" ""; then echo exim; return; fi
  port_open tcp 25 && { echo unknown; return; }
}
