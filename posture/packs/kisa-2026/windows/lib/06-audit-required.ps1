# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Guide recommendation: category -> (subcategory GUID, required setting 1 success / 2 failure / 3 both);
# the label is for evidence only, the lookup uses the GUID
$AUDIT_REQUIRED = @(
    @('Account Management (User Account Management)', '{0CCE9235-69AE-11D9-BED3-505054503030}', 2),
    @('Account Logon (Credential Validation)', '{0CCE923F-69AE-11D9-BED3-505054503030}', 3),
    @('Privilege Use (Sensitive Privilege Use)', '{0CCE9228-69AE-11D9-BED3-505054503030}', 3),
    @('DS Access (Directory Service Access)', '{0CCE923B-69AE-11D9-BED3-505054503030}', 2),
    @('Logon/Logoff (Logon)', '{0CCE9215-69AE-11D9-BED3-505054503030}', 3),
    @('Policy Change (Audit Policy Change)', '{0CCE922F-69AE-11D9-BED3-505054503030}', 3)
)
