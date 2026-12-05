# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-58: snmpd unit, process and udp/161
c_U-58() { if snmp_on; then res FAIL "SNMP service is running (if it is required, see U-59 to U-61)"; else none_found "SNMP service is not running"; fi; }
