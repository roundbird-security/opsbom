#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Runs tests/win/unit.ps1 in the PowerShell container (no Windows host needed), with PSScriptAnalyzer.
# The analyzer module (PSScriptAnalyzer 1.25.0) is installed once from the PowerShell Gallery into
# ~/.cache/posture-pwsh-modules. The image is pinned by digest (PowerShell 7 on Linux); POSTURE_PWSH_IMAGE replaces it.
# Usage: bash tests/win/unit.sh   (needs docker; the first run needs network for the module install)
# Exit: the exit code of tests/win/unit.ps1 (0 when every case passes).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
IMG="${POSTURE_PWSH_IMAGE:-mcr.microsoft.com/powershell@sha256:663a172849444279d8e7b50e19977b6e42380eae6856bdc8931ca08e2e03e92a}"
CACHE="${HOME}/.cache/posture-pwsh-modules"
mkdir -p "$CACHE"
docker run --rm -v "$ROOT:/p:ro" -v "$CACHE:/root/.local/share/powershell/Modules" "$IMG" pwsh -NoProfile -Command '
  $ErrorActionPreference = "Stop"
  if (-not (Get-Module -ListAvailable PSScriptAnalyzer)) {
    try { Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser -Force -AcceptLicense } catch { Write-Output "PSScriptAnalyzer install failed: $_" }
  }
  & /p/tests/win/unit.ps1 -Analyzer
  exit $LASTEXITCODE'
