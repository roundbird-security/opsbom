#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Decision-logic tests for the inbound allowance code of rsbom_builder.ps1 (tests/ps1/cases.ps1).
# Runs in a PowerShell container without network; the repository is mounted read-only.
# Usage: bash tests/ps1/run.sh [--builder FILE]
#   PWSH_IMAGE   container image (default: the PowerShell image pinned by digest below)
# PowerShell 7 on Linux: this checks the verdict logic against stubbed cmdlets, not Windows cmdlet behaviour.
# Exit codes: that of cases.ps1 (0 all cases passed); 2 usage error, docker or the builder not found.
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
BUILDER="$ROOT/rsbom_builder.ps1"
while [ $# -gt 0 ]; do
  case "$1" in
    --builder) BUILDER="$2"; shift 2 ;;
    *) echo "usage: run.sh [--builder FILE]" >&2; exit 2 ;;
  esac
done
IMAGE="${PWSH_IMAGE:-mcr.microsoft.com/powershell@sha256:663a172849444279d8e7b50e19977b6e42380eae6856bdc8931ca08e2e03e92a}"
command -v docker >/dev/null 2>&1 || { echo "docker not found: tests/ps1 needs docker (or run: pwsh -NoProfile -File tests/ps1/cases.ps1)" >&2; exit 2; }
[ -f "$BUILDER" ] || { echo "builder not found: $BUILDER" >&2; exit 2; }
BUILDER="$(cd "$(dirname "$BUILDER")" && pwd)/$(basename "$BUILDER")"

exec docker run --rm --network none \
  -v "$ROOT:/repo:ro" -v "$BUILDER:/target/rsbom_builder.ps1:ro" \
  "$IMAGE" pwsh -NoProfile -NonInteractive -File /repo/tests/ps1/cases.ps1 -Path /target/rsbom_builder.ps1
