#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# Runs tests/win/unit.ps1 in the PowerShell container (no Windows host needed), with PSScriptAnalyzer.
# The analyzer module (PSScriptAnalyzer 1.23.0) is installed once from the PowerShell Gallery into
# ~/.cache/posture-pwsh-modules. The image is pinned by digest (PowerShell 7 on Linux); POSTURE_PWSH_IMAGE replaces it.
# Usage: bash tests/win/unit.sh   (needs docker; the first run needs network for the module install)
# Exit: the exit code of tests/win/unit.ps1 (0 when every case passes).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
IMG="${POSTURE_PWSH_IMAGE:-mcr.microsoft.com/powershell@sha256:810c4f1e0c9d23022c3ec18c50a6205ee4b60766f1739d329b2948df1fd7d5b0}"
CACHE="${HOME}/.cache/posture-pwsh-modules"
mkdir -p "$CACHE"
docker run --rm -v "$ROOT:/p:ro" -v "$CACHE:/root/.local/share/powershell/Modules" "$IMG" pwsh -NoProfile -Command '
  $ErrorActionPreference = "Stop"
  if (-not (Get-Module -ListAvailable PSScriptAnalyzer)) {
    try { Install-Module PSScriptAnalyzer -RequiredVersion 1.23.0 -Scope CurrentUser -Force -AcceptLicense } catch { Write-Output "PSScriptAnalyzer install failed: $_" }
  }
  & /p/tests/win/unit.ps1 -Analyzer
  exit $LASTEXITCODE'
