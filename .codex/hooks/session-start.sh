#!/bin/sh
# planning-with-files: SessionStart hook for Codex
# Restore selected planning files only; no transcript helper process.
[ "${PLANNING_DISABLED:-}" = "1" ] && exit 0
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
sh "$SCRIPT_DIR/user-prompt-submit.sh"
exit 0
