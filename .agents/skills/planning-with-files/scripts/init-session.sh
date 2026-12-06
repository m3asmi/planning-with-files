#!/usr/bin/env bash
# Initialize planning files for a new session.
#
# Usage:
#   ./init-session.sh                              # legacy: root-level task_plan.md, findings.md, progress.md
#   ./init-session.sh [--template TYPE]            # legacy with template choice
#   ./init-session.sh "Backend Refactor"           # slug mode: .planning/<date>-backend-refactor/
#   ./init-session.sh --plan-dir                   # slug mode with auto-generated untitled-<short> name
#   ./init-session.sh --plan-dir "Quick Spike"     # slug mode, explicit slug
#   ./init-session.sh --autonomous "Long Run"      # v3 autonomous mode (opt-in): .mode + nonce + auto-attest
#   ./init-session.sh --gated "Gated Run"          # v3 gated mode (opt-in, implies autonomous): adds Stop-gate marker
#   ./init-session.sh --autonomous                 # v3 flags also work in legacy root mode (dotfiles at root)
#
# Legacy mode (zero positional args, no --plan-dir) preserves v1.x behavior so
# upgrades stay non-breaking. Slug mode addresses parallel multi-task isolation
# (issue #148) by writing each plan under .planning/<date>-<slug>/ and pinning
# .planning/.active_plan so resolve-plan-dir.sh can find it.
#
# v3 modes (opt-in): --autonomous / --gated write a .mode marker next to the
# plan, reset the .stop_blocks gate counter, clear stale gate markers, write
# a fresh nonce for delimiter framing, and auto-attest the plan. With NO v3 flag
# and no .mode file, behavior is byte-equivalent to v2.43.0 (no .mode, no nonce,
# no attestation change).

set -e
umask 077 # private planning artifacts by default

usage() {
    cat << 'EOF'
Usage: init-session.sh [OPTIONS] [PROJECT NAME]

Initialize task_plan.md, findings.md, and progress.md for a planning session.

Options:
  -t, --template TYPE  Use the default or analytics template.
      --plan-dir       Create an isolated plan directory without a name.
      --autonomous     Enable autonomous mode and plan attestation.
      --gated          Enable autonomous mode with the completion gate.
  -h, --help           Print this help and exit without changing files.
EOF
}

TEMPLATE="default"
PROJECT_NAME=""
USE_PLAN_DIR=0
MODE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --template|-t)
            TEMPLATE="$2"
            shift 2
            ;;
        --plan-dir)
            USE_PLAN_DIR=1
            shift
            ;;
        --autonomous)
            # autonomous wins only if --gated hasn't already been set (gated
            # implies autonomous and is the stronger marker).
            if [ "$MODE" != "gated" ]; then
                MODE="autonomous"
            fi
            shift
            ;;
        --gated)
            MODE="gated"
            shift
            ;;
        --help|-h|-Help)
            usage
            exit 0
            ;;
        -*)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
        *)
            if [ -z "$PROJECT_NAME" ]; then
                PROJECT_NAME="$1"
            else
                PROJECT_NAME="$PROJECT_NAME $1"
            fi
            shift
            ;;
    esac
done

DATE=$(date +%Y-%m-%d)

# CDPATH must not redirect the cd that locates the sibling scripts.
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
SKILL_ROOT="$(dirname "$SCRIPT_DIR")"
TEMPLATE_DIR="$SKILL_ROOT/templates"

if [ "$TEMPLATE" != "default" ] && [ "$TEMPLATE" != "analytics" ]; then
    echo "Unknown template: $TEMPLATE (available: default, analytics). Using default."
    TEMPLATE="default"
fi

# Slug mode triggers when a project name was given OR --plan-dir was passed.
SLUG_MODE=0
if [ -n "$PROJECT_NAME" ] || [ "$USE_PLAN_DIR" -eq 1 ]; then
    SLUG_MODE=1
fi

slugify() {
    # Lowercase, non-alphanumerics → '-', collapse repeats, trim leading/trailing '-'
    printf '%s' "$1" \
        | tr '[:upper:]' '[:lower:]' \
        | tr '\r\n' '--' \
        | sed -e 's/[^a-z0-9]/-/g' -e 's/-\{2,\}/-/g' -e 's/^-//' -e 's/-$//' \
        | cut -c1-40
}

short_uuid() {
    # Probe each candidate: command -v alone is not enough on Windows because
    # App Execution Aliases report presence but exit non-zero when run.
    _py="${PYTHON_BIN:-}"
    if [ -z "$_py" ]; then
        for _c in python3 python py; do
            if command -v "$_c" >/dev/null 2>&1 && "$_c" -c "import uuid" >/dev/null 2>&1; then
                _py="$_c"
                break
            fi
        done
    fi
    if [ -n "$_py" ]; then
        "$_py" -c "import uuid; print(uuid.uuid4().hex[:8])"
        return
    fi
    if command -v uuidgen >/dev/null 2>&1; then
        uuidgen | tr '[:upper:]' '[:lower:]' | tr -d '-' | cut -c1-8
        return
    fi
    # Last-ditch: seconds timestamp as 8 hex chars
    printf '%08x' "$(date +%s)" | cut -c1-8
}

gen_nonce() {
    # 16 hex chars for the plan-data delimiter framing (security strand rec 8).
    # short_uuid() yields 8 hex chars; concatenate two draws and clip to 16 so
    # the result stays exactly 16 even if a fallback path over-produces.
    _n1="$(short_uuid)"
    _n2="$(short_uuid)"
    # short_uuid's third-level fallback is printf '%08x' "$(date +%s)" with
    # 1-second resolution: two draws in the same second return the SAME 8 hex,
    # collapsing the nonce to the epoch value doubled (32 bits, not 64). When
    # the halves match, mix the PID into the second half so the nonce keeps 64
    # bits of unpredictability on the no-uuid fallback path (Alpine/minimal).
    if [ "$_n1" = "$_n2" ]; then
        printf '%08x%08x' "$(date +%s)" "$$" | tr -d '\n' | cut -c1-16
    else
        printf '%s%s' "$_n1" "$_n2" | tr -d '\n' | cut -c1-16
    fi
}

# Apply v3 opt-in mode side effects to a plan directory.
#   $1 = plan dir (absolute or relative); dotfiles live directly inside it.
#   $2 = plan file path (task_plan.md) used for auto-attestation resolution.
# No-op when MODE is empty (legacy path stays byte-equivalent to v2.43.0).
# Raise MODE to the project's committed floor before the side effects run
# (issue #238). A project that ships a root .mode has made that setting a
# reviewed part of the repo; a new slug plan must not start below it. Without
# this, `init-session.sh <name>` created a plan with no .mode at all, and the
# project's attestation requirement became a flag the agent chose at plan
# creation time.
#
# inject-plan.sh enforces the same floor at read time, so this is not the
# guard. It exists so the effective policy is VISIBLE in the plan directory
# rather than only inside the resolver, and so the new plan gets the nonce and
# the auto-attestation that autonomous mode needs to inject at all.
#
# An explicit --autonomous/--gated is never lowered: gated stays gated.
inherit_root_mode() {
    _root_mode="${PWD}/.mode"
    [ -f "${_root_mode}" ] || return 0
    [ "$MODE" = "gated" ] && return 0
    if grep -q 'gate' "${_root_mode}" 2>/dev/null; then
        MODE='gated'
        return 0
    fi
    if grep -q 'autonomous' "${_root_mode}" 2>/dev/null; then
        MODE='autonomous'
    fi
    return 0
}

apply_v3_mode() {
    _mode_dir="$1"
    _mode_plan="$2"
    [ -z "$MODE" ] && return 0

    ATTESTATION_OK=0
    ATTESTATION_COMMAND="attest-plan.sh"
    ATTESTATION_REASON="task_plan.md was not available for attestation"

    # Replace Unix control files via a verified directory descriptor.
    case "$(/usr/bin/uname -s 2>/dev/null || /bin/uname -s 2>/dev/null || uname -s 2>/dev/null)" in
        Linux|Darwin|FreeBSD|OpenBSD|NetBSD)
            py=""
            for candidate in "${PWF_TRUSTED_PYTHON:-}" "${PYTHON_BIN:-}" /usr/bin/python3 /usr/local/bin/python3 /opt/homebrew/bin/python3; do
                case "$candidate" in /*) ;; *) continue ;; esac
                if [ -f "$candidate" ] && [ -x "$candidate" ]; then py="$candidate"; break; fi
            done
            [ -n "$py" ] || { printf '[planning-with-files] Trusted Python 3 required; set PWF_TRUSTED_PYTHON or PYTHON_BIN to its absolute path.\n' >&2; exit 1; }
            "$py" -I -B - "$_mode_dir" "$MODE" <<'PWF_MODE_PY'
import errno
import os
import secrets
import stat
import sys
from contextlib import ExitStack

def run(stack):
    directory, mode = sys.argv[1:]
    root = os.path.realpath(os.getcwd())
    relative = os.path.relpath(os.path.abspath(directory), root)
    if relative == ".." or relative.startswith("../"):
        raise ValueError("outside project")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    stack.callback(os.close, fd)
    for part in relative.split(os.sep):
        if part == ".":
            continue
        fd = os.open(part, flags, dir_fd=fd)
        stack.callback(os.close, fd)
    updates = {".stop_blocks": b"0\n", ".nonce": (secrets.token_hex(8) + "\n").encode("ascii"),
               ".mode": b"autonomous gate\n" if mode == "gated" else b"autonomous\n"}
    stale = (".gate_last_complete", ".gate_last_progress", ".gate_last_ledger")
    def validate(name):
        try:
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid()):
            raise ValueError("unsafe sidecar")
    for name in (*updates, *stale):
        validate(name)
    def replace(name, data):
        tmp = ".pwf-mode-" + secrets.token_hex(16)
        created = False
        try:
            out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            created = True
            with os.fdopen(out, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            validate(name)
            os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        finally:
            if created:
                try:
                    os.unlink(tmp, dir_fd=fd)
                except FileNotFoundError:
                    pass
    # Publish the new mode only after resetting the counter, nonce and
    # stale progress baseline. Each replacement is atomic.
    for name in (".stop_blocks", ".nonce"):
        replace(name, updates[name])
    for name in stale:
        try:
            validate(name)
            os.unlink(name, dir_fd=fd)
        except FileNotFoundError:
            pass
    replace(".mode", updates[".mode"])
    try:
        os.fsync(fd)
    except OSError as exc:
        # Some filesystems support file sync but not directory sync. Do not
        # strand an otherwise valid mode change on those filesystems.
        unsupported = {errno.EINVAL, errno.EBADF, errno.ENOTSUP, errno.EOPNOTSUPP}
        if exc.errno not in unsupported:
            raise
        print("[planning-with-files] Directory sync unsupported; crash durability is reduced.",
              file=sys.stderr)

try:
    with ExitStack() as stack:
        run(stack)
except (OSError, ValueError):
    print("[planning-with-files] Unsafe or unavailable mode state; initialization refused.", file=sys.stderr)
    sys.exit(1)
PWF_MODE_PY
            ;;
        *)
            for path in "$_mode_dir/.stop_blocks" "$_mode_dir/.nonce" "$_mode_dir/.mode"; do
                if [ -L "$path" ] || { [ -e "$path" ] && [ ! -f "$path" ]; }; then
                    printf 'Unsafe mode file: %s\n' "$path" >&2
                    exit 1
                fi
            done
            # (a) reset the gate block counter and drop the prior run's markers.
            printf '0\n' > "${_mode_dir}/.stop_blocks"
            rm -f "${_mode_dir}/.gate_last_complete" "${_mode_dir}/.gate_last_progress" \
                "${_mode_dir}/.gate_last_ledger" 2>/dev/null || true

            # (b) write a fresh 16-hex nonce for delimiter framing.
            gen_nonce > "${_mode_dir}/.nonce"

            # write the mode marker. gated implies autonomous, so it carries both tokens.
            if [ "$MODE" = "gated" ]; then
                printf 'autonomous gate\n' > "${_mode_dir}/.mode"
            else
                printf 'autonomous\n' > "${_mode_dir}/.mode"
            fi

            ;;
    esac

    # Attest a named plan while it is still in private staging. The root
    # target is explicit, so inherited selectors cannot redirect the write.
    # Translate the root attestation filename to the named-plan convention.
    _attest="${SCRIPT_DIR}/${ATTESTATION_COMMAND}"
    if [ ! -f "${_attest}" ]; then
        ATTESTATION_REASON="${ATTESTATION_COMMAND} was not found beside init-session.sh"
        return 0
    fi
    if [ ! -f "${_mode_plan}" ]; then
        return 0
    fi

    if [ "$SLUG_MODE" -eq 1 ]; then
        if _attest_output="$( (cd "$_mode_dir" && PWF_PLAN_ROOT="" PLAN_ID="" sh "${_attest}" --target root) 2>&1)" &&
            [ -f "$_mode_dir/.plan-attestation" ] && [ ! -L "$_mode_dir/.plan-attestation" ] &&
            mv -- "$_mode_dir/.plan-attestation" "$_mode_dir/.attestation"; then
            ATTESTATION_OK=1
            ATTESTATION_REASON=""
            return 0
        else
            _attest_rc=$?
        fi
    else
        if _attest_output="$(PWF_PLAN_ROOT="" PLAN_ID="" sh "${_attest}" --target root 2>&1)"; then
            ATTESTATION_OK=1
            ATTESTATION_REASON=""
            return 0
        else
            _attest_rc=$?
        fi
    fi

    _attest_reason="$(
        printf '%s\n' "${_attest_output}" |
            sed -n '/[^[:space:]]/ { s/[[:space:]][[:space:]]*/ /g; s/^ //; s/ $//; p; q; }' |
            cut -c1-300
    )"
    if [ -n "${_attest_reason}" ]; then
        ATTESTATION_REASON="${_attest_reason}"
    else
        ATTESTATION_REASON="${ATTESTATION_COMMAND} exited with code ${_attest_rc}"
    fi
    return 0
}

print_v3_mode_status() {
    _status_dir="$1"
    _marker="$(cat "${_status_dir}/.mode")"
    if [ "${ATTESTATION_OK:-0}" -eq 1 ]; then
        printf 'Mode: %s (attested, gate counter reset)\n' "${_marker}"
    else
        printf 'Mode: %s (NOT attested: %s; run %s before the first hook fire)\n' \
            "${_marker}" "${ATTESTATION_REASON:-attestation failed}" "${ATTESTATION_COMMAND:-attest-plan.sh}"
    fi
}

write_default_task_plan() {
    cat > "$1" << 'EOF'
# Task Plan: [Brief Description]

## Goal
[One sentence describing the end state]

## Next Step
[The single next action. Update whenever phase status changes.]

## Current Phase
Phase 1

## Phases

### Phase 1: Requirements & Discovery
- [ ] Understand user intent
- [ ] Identify constraints
- [ ] Document in findings.md
- **Status:** in_progress

### Phase 2: Planning & Structure
- [ ] Define approach
- [ ] Create project structure
- **Status:** pending

### Phase 3: Implementation
- [ ] Execute the plan
- [ ] Write to files before executing
- **Status:** pending

### Phase 4: Testing & Verification
- [ ] Verify requirements met
- [ ] Document test results
- **Status:** pending

### Phase 5: Delivery
- [ ] Review outputs
- [ ] Deliver to user
- **Status:** pending

## Decisions Made
| Decision | Rationale |
|----------|-----------|

## Errors Encountered
| Error | Resolution |
|-------|------------|
EOF
}

write_default_findings() {
    cat > "$1" << 'EOF'
# Findings & Decisions

## Requirements
-

## Research Findings
-

## Technical Decisions
| Decision | Rationale |
|----------|-----------|

## Issues Encountered
| Issue | Resolution |
|-------|------------|

## Resources
-
EOF
}

write_default_progress() {
    local date_value="$1"
    local target="$2"
    cat > "$target" << EOF
# Progress Log

## Session: $date_value

### Current Status
- **Phase:** 1 - Requirements & Discovery
- **Started:** $date_value

### Actions Taken
-

### Test Results
| Test | Expected | Actual | Status |
|------|----------|--------|--------|

### Errors
| Error | Resolution |
|-------|------------|
EOF
}

write_analytics_progress() {
    local date_value="$1"
    local target="$2"
    cat > "$target" << EOF
# Progress Log

## Session: $date_value

### Current Status
- **Phase:** 1 - Data Discovery
- **Started:** $date_value

### Actions Taken
-

### Query Log
| Query | Result Summary | Interpretation |
|-------|---------------|----------------|

### Errors
| Error | Resolution |
|-------|------------|
EOF
}

# Capture the complete template before creating a destination. A sentinel
# preserves trailing newlines through shell command substitution.
copy_template() (
    _template_data="$(cat "$1" && printf '.')" || exit 1
    printf '%s' "${_template_data%.}" > "$2"
)

create_files_in() (
    set -C # create without clobbering existing files
    local target_dir="$1"
    local plan_path="$target_dir/task_plan.md"
    local findings_path="$target_dir/findings.md"
    local progress_path="$target_dir/progress.md"
    for path in "$plan_path" "$findings_path" "$progress_path"; do
        if [ -L "$path" ] || { [ -e "$path" ] && [ ! -f "$path" ]; }; then
            printf 'Unsafe planning file: %s\n' "$path" >&2
            exit 1
        fi
    done

    if [ ! -f "$plan_path" ]; then
        if [ "$TEMPLATE" = "analytics" ] && [ -f "$TEMPLATE_DIR/analytics_task_plan.md" ]; then
            copy_template "$TEMPLATE_DIR/analytics_task_plan.md" "$plan_path"
        else
            write_default_task_plan "$plan_path"
        fi
        echo "Created $plan_path"
    else
        echo "$plan_path already exists, skipping"
    fi

    if [ ! -f "$findings_path" ]; then
        if [ "$TEMPLATE" = "analytics" ] && [ -f "$TEMPLATE_DIR/analytics_findings.md" ]; then
            copy_template "$TEMPLATE_DIR/analytics_findings.md" "$findings_path"
        else
            write_default_findings "$findings_path"
        fi
        echo "Created $findings_path"
    else
        echo "$findings_path already exists, skipping"
    fi

    if [ ! -f "$progress_path" ]; then
        if [ "$TEMPLATE" = "analytics" ]; then
            write_analytics_progress "$DATE" "$progress_path"
        else
            write_default_progress "$DATE" "$progress_path"
        fi
        echo "Created $progress_path"
    else
        echo "$progress_path already exists, skipping"
    fi
)

if [ "$SLUG_MODE" -eq 1 ]; then
    SLUG="$(slugify "$PROJECT_NAME")"
    if [ -z "$SLUG" ]; then
        SLUG="untitled-$(short_uuid)"
    fi
    BASE_ID="${DATE}-${SLUG}"
    PLAN_ID="$BASE_ID"
    PLAN_ROOT=".planning"
    PLAN_SELECTOR="${SCRIPT_DIR}/set-active-plan.sh"
    if [ ! -f "${PLAN_SELECTOR}" ]; then
        echo "Error: set-active-plan.sh is required to create a named plan safely." >&2
        exit 1
    fi
    [ ! -L "${PLAN_ROOT}" ] || { echo "Error: planning directory is linked or outside the project." >&2; exit 1; }
    mkdir -p "${PLAN_ROOT}"
    # Verify the physical planning root and the existing pointer before
    # creating anything below it. A symlink or junction that escapes the
    # project must not redirect init writes, and a linked or non-regular
    # pointer must be refused before a plan directory exists on disk. The
    # selector's check is constant time; --list would parse every plan.
    if ! sh "${PLAN_SELECTOR}" --verify-root; then
        exit 1
    fi
    # Keep the entire plan hidden until files, mode state and attestation
    # are prepared. Never advertise a slug that failed initialization.
    STAGE="$(mktemp -d "$PLAN_ROOT/.pwf-init.XXXXXXXX")" || exit 1
    PENDING_DIR=""
    cleanup_init() {
        # The staging directory is private and belongs to this invocation.
        [ -z "$STAGE" ] || rm -rf -- "$STAGE"
        # A failed publish may leave a reserved directory without a plan.
        # Remove only the files this invocation moved; never remove a
        # published plan or an unexpected directory's contents.
        if [ -n "$PENDING_DIR" ] && [ ! -e "$PENDING_DIR/task_plan.md" ] &&
            [ ! -L "$PENDING_DIR" ]; then
            for name in findings.md progress.md .stop_blocks .nonce .mode .attestation; do
                rm -f -- "$PENDING_DIR/$name"
            done
            rmdir -- "$PENDING_DIR" 2>/dev/null || :
        fi
    }
    trap cleanup_init EXIT
    trap 'exit 1' HUP INT TERM
    inherit_root_mode
    echo "Initializing planning files for: ${PROJECT_NAME:-untitled} (template: $TEMPLATE)"
    create_files_in "$STAGE" >/dev/null
    apply_v3_mode "$STAGE" "$STAGE/task_plan.md"
    if [ -n "$MODE" ] && [ "${ATTESTATION_OK:-0}" -ne 1 ]; then
        printf '[planning-with-files] Named plan not published: %s\n' "${ATTESTATION_REASON:-attestation failed}" >&2
        exit 1
    fi

    # Reserve the final directory exclusively. A concurrent initializer may
    # win a name; choose the next suffix without touching its directory.
    counter=2
    while :; do
        PLAN_DIR="${PLAN_ROOT}/${PLAN_ID}"
        if mkdir "$PLAN_DIR" 2>/dev/null; then
            PENDING_DIR="$PLAN_DIR"
            break
        fi
        if [ ! -e "$PLAN_DIR" ] && [ ! -L "$PLAN_DIR" ]; then
            echo "Error: could not reserve $PLAN_DIR." >&2
            exit 1
        fi
        PLAN_ID="${BASE_ID}-${counter}"
        counter=$((counter + 1))
    done
    # Publish task_plan.md last: discovery scans cannot see a partial plan.
    for name in findings.md progress.md .stop_blocks .nonce .mode .attestation; do
        [ ! -f "$STAGE/$name" ] || mv -- "$STAGE/$name" "$PLAN_DIR/$name"
    done
    mv -- "$STAGE/task_plan.md" "$PLAN_DIR/task_plan.md"
    PENDING_DIR=""
    rmdir -- "$STAGE"
    STAGE=""
    trap - EXIT HUP INT TERM
    # A failed pointer update leaves a complete plan, not an unfinished one.
    if ! sh "${PLAN_SELECTOR}" "${PLAN_ID}" >/dev/null; then
        echo "Error: complete plan $PLAN_ID created, but could not safely update ${PLAN_ROOT}/.active_plan." >&2
        exit 1
    fi
    echo "PLAN_ID=$PLAN_ID"
    echo ""
    echo "Active plan recorded: ${PLAN_ROOT}/.active_plan"
    echo "Pin this terminal to the plan for parallel sessions:"
    echo "  export PLAN_ID=$PLAN_ID"
    if [ -n "$MODE" ]; then
        print_v3_mode_status "${PLAN_DIR}"
    fi
else
    PROJECT_NAME="${PROJECT_NAME:-project}"
    echo "Initializing planning files for: $PROJECT_NAME (template: $TEMPLATE)"
    create_files_in "."
    apply_v3_mode "." "./task_plan.md"
    echo ""
    echo "Planning files initialized!"
    echo "Files: task_plan.md, findings.md, progress.md"
    if [ -n "$MODE" ]; then
        print_v3_mode_status "$(pwd)"
    fi
fi
