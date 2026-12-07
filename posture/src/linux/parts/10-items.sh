# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# ---------------------------------------------------------------- items
# One function c_<ID> per catalog item, in the item fragments of the packs (tools/build_posture.py checks that each
# exists). It runs in a child, reads with read-only commands, adds evidence with ev and records its result with
# res. The comment above each function names what it reads; the check criterion is in the item's meta.tsv.
