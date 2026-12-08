# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# TST-2026-0001: test item of the throwaway pack tests/packs/tst-example; reads only whether /etc/os-release is
# readable. Flagged fs-scan in its meta so that a run without a time limit reports it MANUAL without running it.
c_TST-2026-0001() {
  if [ -r /etc/os-release ]; then ev "/etc/os-release is readable"; res PASS "Test item: /etc/os-release is readable"; return; fi
  res MANUAL "Test item: /etc/os-release is not readable"
}
