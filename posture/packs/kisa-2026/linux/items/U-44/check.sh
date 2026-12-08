# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-44: tftp, talk and ntalk units, processes, ports and inetd entries
c_U-44() {
  if svc_on "tftp.socket tftpd-hpa.service tftp.service talk.socket ntalk.socket" "in.tftpd tftpd talkd in.talkd in.ntalkd" "udp/69 udp/517 udp/518" || inetd_on tftp talk ntalk; then
    res FAIL "tftp, talk or ntalk is enabled"; else none_found "tftp and talk are not enabled"; fi
}

