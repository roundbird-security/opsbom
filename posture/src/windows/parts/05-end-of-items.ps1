# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# ================================================================ end of items
$script:LibFunctions = @(Get-ChildItem function: | ForEach-Object { $_.Name } | Where-Object { $script:PreFunctions -notcontains $_ })

