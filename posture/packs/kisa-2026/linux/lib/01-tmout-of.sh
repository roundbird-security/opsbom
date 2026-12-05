# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# tmout_of FILE - last TMOUT=N in FILE (plain, export, readonly, declare or typeset)
tmout_of() { conf "$1" | sed -nE 's/^(export[[:space:]]+|readonly[[:space:]]+|declare[[:space:]]+-[a-zA-Z]+[[:space:]]+|typeset[[:space:]]+-[a-zA-Z]+[[:space:]]+)?TMOUT=([0-9]+).*/\2/p' | tail -n1; }
