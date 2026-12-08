# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# ---------------------------------------------------------------- runner
# an item without a function, or one that ends without calling res, is ERROR; the summary is masked and cut
# at 1000 bytes
run_item() { # run in a child: writes <work>/<id>.status .summary .evidence
  local id="$1" fn="c_$1"
  EV_FILE="$WORK_DIR/$id.evidence"; : > "$EV_FILE"
  declare -F "$fn" >/dev/null || { printf 'ERROR\n' > "$WORK_DIR/$id.status"; echo "item not implemented" > "$WORK_DIR/$id.summary"; return; }
  "$fn"
  [ -n "$R_STATUS" ] || { R_STATUS=ERROR; R_SUMMARY="item finished without a result"; }
  printf '%s\n' "$R_STATUS" > "$WORK_DIR/$id.status"
  printf '%s\n' "$R_SUMMARY" | tr -d '\000-\010\013-\037' | mask | cut -c1-1000 | u8 > "$WORK_DIR/$id.summary"
}

# child mode (--run-one, started by the loop below): --full, --keep-addresses and the host name pattern come
# from the PC_* variables the parent exports; the result goes to the work directory, never to stdout
if [ -n "$RUN_ONE" ]; then
  [ -d "$WORK_DIR" ] || die "--work directory missing"
  FULL="${PC_FULL:-$FULL}"; KEEP_ADDR="${PC_KEEP_ADDR:-$KEEP_ADDR}"
  run_item "$RUN_ONE"
  exit 0
fi

