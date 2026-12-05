# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# ================================================================ end of items
$script:LibFunctions = @(Get-ChildItem function: | ForEach-Object { $_.Name } | Where-Object { $script:PreFunctions -notcontains $_ })

