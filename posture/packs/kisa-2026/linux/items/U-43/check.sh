# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-43: NIS units and processes
c_U-43() { if svc_on "ypserv.service ypbind.service ypxfrd.service yppasswdd.service" "ypserv ypbind ypxfrd rpc.yppasswdd rpc.ypupdated" ""; then res FAIL "NIS is enabled"; else res PASS "NIS is not enabled"; fi; }

