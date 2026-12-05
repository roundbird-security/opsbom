# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# ---------------------------------------------------------------- items
# One function c_<ID> per catalog item (tools/build_catalog.py checks that each exists). It runs in a child,
# reads with read-only commands, adds evidence with ev and records its result with res. The comment above
# each function names what it reads; the check criterion is in catalog/kisa-unix-2026.tsv.
