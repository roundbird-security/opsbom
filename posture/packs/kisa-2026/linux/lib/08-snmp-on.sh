# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# snmp_on - snmpd unit, process or udp/161; snmp_lines - snmpd.conf and snmpd.conf.d, comments stripped
snmp_on() { svc_on "snmpd.service" "snmpd" "udp/161"; }
snmp_lines() { local f; for f in /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.d/*.conf; do [ -r "$f" ] && conf "$f"; done; }
