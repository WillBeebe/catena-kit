#!/usr/bin/env bash
# ecosystem-demo.sh — Run all nine local WillBeebe agent ecosystem module demos,
# validate each stdout payload strictly against agent-report/v1, and render a
# standalone offline HTML dashboard via Legatus.
#
# Intended repository location: legatus/scripts/ecosystem-demo.sh
# (Also works when staged under <workspace>/integration/ecosystem-demo.sh.)
#
# Security & offline guarantees:
#   - Offline by default: GOWORK=off, GOPROXY=off, GOSUMDB=off (when GOPROXY=off),
#     and GOTOOLCHAIN=local. Override via environment only if you intentionally
#     want to fetch locked third-party dependencies into a cold Go module cache.
#   - Operates strictly on user-provided local sibling checkouts.
#   - Never clones repositories, pulls remote code, or modifies any project repo.
#   - Writes captured JSON reports, logs, and HTML only to --out-dir (a fresh
#     temporary directory by default) and --html.
#
# Portability:
#   - Compatible with bash 3.2+ (macOS default bash) as well as GNU bash 4/5.
#   - Uses only POSIX/standard utilities, Go, and Python 3 standard library.

set -euo pipefail

# Canonical ordered list of the nine standalone ecosystem Go repositories.
PROJECTS=(
  vestigium
  forum
  probatio
  pactum
  posta
  speculum
  fabrica
  legatus
  concordia
)

# Resolve absolute directory containing this script without relying on GNU readlink -f.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Detect default parent directory containing the nine sibling checkouts:
# - When installed at <root>/legatus/scripts/ecosystem-demo.sh -> <root>
# - When staged at    <root>/integration/ecosystem-demo.sh     -> <root>
detect_default_root() {
  if [ -n "${ECOSYSTEM_ROOT:-}" ]; then
    printf '%s\n' "$ECOSYSTEM_ROOT"
    return
  fi

  local script_base parent_dir parent_base
  script_base="$(basename "$SCRIPT_DIR")"
  parent_dir="$(dirname "$SCRIPT_DIR")"
  parent_base="$(basename "$parent_dir")"

  if [ "$script_base" = "scripts" ] && [ "$parent_base" = "legatus" ]; then
    (cd "$SCRIPT_DIR/../.." && pwd)
  else
    (cd "$SCRIPT_DIR/.." && pwd)
  fi
}

usage() {
  cat <<'EOF'
Usage: ecosystem-demo.sh [options]

Runs `go run ./cmd/<project> demo` across all nine local sibling ecosystem repos,
validates that each emits exactly one valid agent-report/v1 JSON object on stdout,
and renders an offline HTML dashboard with `go run ./cmd/legatus render`.

Options:
  --root DIR       Parent directory containing all 9 local sibling checkouts.
                   Defaults to $ECOSYSTEM_ROOT, or auto-detected from script path.
  --out-dir DIR    Directory for validated JSON reports, stderr logs, and default HTML.
                   Defaults to a new temporary directory under ${TMPDIR:-/tmp}.
  --html FILE      Output path for the rendered offline HTML dashboard.
                   Defaults to <out-dir>/dashboard.html.
  --title TEXT     Dashboard title passed to `legatus render -title`.
                   Defaults to "WillBeebe Agent Ecosystem — Local Demo".
  -h, --help       Show this help message and exit.

Environment overrides:
  ECOSYSTEM_ROOT   Default value for --root.
  GOWORK           Defaults to "off" (standalone module mode).
  GOPROXY          Defaults to "off" (no network fetches by default).
  GOSUMDB          Defaults to "off" when GOPROXY=off; otherwise Go's default.
  GOTOOLCHAIN      Defaults to "local" (no automatic toolchain downloads).
  GO_BIN           Go executable to invoke (default: "go").
  PYTHON_BIN       Python 3 executable for JSON validation (default: "python3").

Expected sibling checkouts under --root:
  vestigium, forum, probatio, pactum, posta,
  speculum, fabrica, legatus, concordia
EOF
}

ROOT_DIR="$(detect_default_root)"
OUT_DIR=""
HTML_OUT=""
TITLE="WillBeebe Agent Ecosystem — Local Demo"
GO_BIN="${GO_BIN:-go}"
PYTHON_BIN="${PYTHON_BIN:-python3}"

while [ $# -gt 0 ]; do
  case "$1" in
    --root)
      if [ $# -lt 2 ]; then
        echo "Error: --root requires a directory argument." >&2
        exit 2
      fi
      ROOT_DIR="$2"
      shift 2
      ;;
    --out-dir)
      if [ $# -lt 2 ]; then
        echo "Error: --out-dir requires a directory argument." >&2
        exit 2
      fi
      OUT_DIR="$2"
      shift 2
      ;;
    --html)
      if [ $# -lt 2 ]; then
        echo "Error: --html requires a file path argument." >&2
        exit 2
      fi
      HTML_OUT="$2"
      shift 2
      ;;
    --title)
      if [ $# -lt 2 ]; then
        echo "Error: --title requires a string argument." >&2
        exit 2
      fi
      TITLE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown argument: $1" >&2
      echo "Run with --help for usage." >&2
      exit 2
      ;;
  esac
done

# Default to offline, standalone Go execution.
export GOWORK="${GOWORK:-off}"
export GOPROXY="${GOPROXY:-off}"
if [ "$GOPROXY" = "off" ] && [ -z "${GOSUMDB+x}" ]; then
  export GOSUMDB="off"
fi
export GOTOOLCHAIN="${GOTOOLCHAIN:-local}"

# Verify required local tools exist.
if ! command -v "$GO_BIN" >/dev/null 2>&1; then
  echo "Error: Go executable '$GO_BIN' not found in PATH." >&2
  exit 1
fi
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "Error: Python 3 executable '$PYTHON_BIN' not found in PATH." >&2
  exit 1
fi

# Verify --root exists and normalize to an absolute path.
if [ ! -d "$ROOT_DIR" ]; then
  echo "Error: sibling checkout root directory does not exist: $ROOT_DIR" >&2
  echo "This script only runs against user-provided local checkouts and never clones repos." >&2
  exit 1
fi
ROOT_DIR="$(cd "$ROOT_DIR" && pwd)"

# Pre-flight verify that all nine local sibling checkouts are present.
MISSING_PROJECTS=()
for project in "${PROJECTS[@]}"; do
  proj_dir="${ROOT_DIR}/${project}"
  if [ ! -d "$proj_dir" ] || [ ! -f "${proj_dir}/go.mod" ] || [ ! -d "${proj_dir}/cmd/${project}" ]; then
    MISSING_PROJECTS+=("$project")
  fi
done

if [ "${#MISSING_PROJECTS[@]}" -gt 0 ]; then
  echo "Error: missing or incomplete local sibling checkouts under ${ROOT_DIR}:" >&2
  for project in "${MISSING_PROJECTS[@]}"; do
    echo "  - ${ROOT_DIR}/${project} (requires go.mod and cmd/${project}/)" >&2
  done
  echo "This script only runs against user-provided local checkouts; no auto-cloning is performed." >&2
  exit 1
fi

# Prepare output directories outside all project repositories.
if [ -z "$OUT_DIR" ]; then
  OUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/legatus-ecosystem-demo.XXXXXX")"
else
  mkdir -p "$OUT_DIR"
  OUT_DIR="$(cd "$OUT_DIR" && pwd)"
fi

REPORTS_DIR="${OUT_DIR}/reports"
LOGS_DIR="${OUT_DIR}/logs"
mkdir -p "$REPORTS_DIR" "$LOGS_DIR"

if [ -z "$HTML_OUT" ]; then
  HTML_OUT="${OUT_DIR}/dashboard.html"
else
  html_parent="$(dirname "$HTML_OUT")"
  mkdir -p "$html_parent"
  HTML_OUT="$(cd "$html_parent" && pwd)/$(basename "$HTML_OUT")"
fi

# Validate a captured demo stdout file strictly against agent-report/v1 using
# Python 3 standard library only:
#   - exactly one valid RFC 8259 JSON object (no trailing data, NaN/Inf, or dup keys)
#   - schema  == "agent-report/v1"
#   - project == expected project name
#   - status  in {"ok", "attention", "error"}
#   - summary is a non-empty string
#   - result  is a JSON object (dict)
validate_report() {
  local expected_project="$1"
  local report_file="$2"

  "$PYTHON_BIN" - "$expected_project" "$report_file" <<'PY'
import json
import sys

expected_project = sys.argv[1]
report_path = sys.argv[2]

try:
    with open(report_path, "r", encoding="utf-8") as fh:
        raw = fh.read()
except OSError as exc:
    raise SystemExit(f"cannot read report file: {exc}")

if not raw.strip():
    raise SystemExit("stdout is empty; expected one agent-report/v1 JSON object")

def reject_non_standard_constant(token: str) -> None:
    raise ValueError(f"non-standard JSON constant not allowed: {token}")

def reject_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj

try:
    doc = json.loads(
        raw,
        parse_constant=reject_non_standard_constant,
        object_pairs_hook=reject_duplicate_keys,
    )
except Exception as exc:
    raise SystemExit(f"stdout is not exactly one valid JSON object: {exc}")

if not isinstance(doc, dict):
    raise SystemExit(f"top-level JSON value must be an object, got {type(doc).__name__}")

errors = []
schema = doc.get("schema")
if schema != "agent-report/v1":
    errors.append(f"schema must be 'agent-report/v1', got {schema!r}")

project = doc.get("project")
if project != expected_project:
    errors.append(f"project must be {expected_project!r}, got {project!r}")

status = doc.get("status")
if not isinstance(status, str) or status not in ("ok", "attention", "error"):
    errors.append(f"status must be ok/attention/error, got {status!r}")

summary = doc.get("summary")
if not isinstance(summary, str) or not summary.strip():
    errors.append("summary must be a non-empty string")

result = doc.get("result")
if not isinstance(result, dict):
    errors.append(f"result must be a JSON object, got {type(result).__name__}")

if errors:
    raise SystemExit("; ".join(errors))

print(f"status={status} result_keys={len(result)}")
PY
}

echo "Ecosystem demo root : ${ROOT_DIR}"
echo "Go environment      : GOWORK=${GOWORK} GOPROXY=${GOPROXY} GOSUMDB=${GOSUMDB:-<default>} GOTOOLCHAIN=${GOTOOLCHAIN}"
echo "Output directory    : ${OUT_DIR}"
echo ""

REPORT_FILES=()
FAILED_PROJECTS=()

# Run each of the nine sibling module demos in canonical order and validate stdout.
for project in "${PROJECTS[@]}"; do
  proj_dir="${ROOT_DIR}/${project}"
  report_file="${REPORTS_DIR}/${project}.json"
  stderr_file="${LOGS_DIR}/${project}.stderr.log"

  rc=0
  (
    cd "$proj_dir"
    "$GO_BIN" run "./cmd/${project}" demo
  ) >"$report_file" 2>"$stderr_file" || rc=$?

  if [ "$rc" -ne 0 ]; then
    echo "[FAIL] ${project}: demo exited with code ${rc}" >&2
    if [ -s "$stderr_file" ]; then
      sed 's/^/       /' "$stderr_file" >&2
      if grep -q "GOPROXY=off" "$stderr_file" 2>/dev/null; then
        echo "       Hint: ${project} has external dependencies not yet in GOMODCACHE. Pre-fetch with 'go mod download' or override GOPROXY explicitly." >&2
      fi
    fi
    FAILED_PROJECTS+=("$project")
    continue
  fi

  val_out=""
  val_rc=0
  val_out="$(validate_report "$project" "$report_file" 2>&1)" || val_rc=$?
  if [ "$val_rc" -ne 0 ]; then
    echo "[FAIL] ${project}: invalid agent-report/v1 stdout: ${val_out}" >&2
    FAILED_PROJECTS+=("$project")
    continue
  fi

  echo "[ OK ] ${project}: ${val_out}"
  REPORT_FILES+=("$report_file")
done

echo ""
if [ "${#FAILED_PROJECTS[@]}" -gt 0 ]; then
  echo "Error: ${#FAILED_PROJECTS[@]} of ${#PROJECTS[@]} project demos failed (${FAILED_PROJECTS[*]})." >&2
  echo "Inspect captured outputs and stderr logs under: ${OUT_DIR}" >&2
  exit 1
fi

# Pass all nine validated reports to Legatus to render a standalone offline HTML dashboard.
render_stderr="${LOGS_DIR}/legatus-render.stderr.log"
render_rc=0
(
  cd "${ROOT_DIR}/legatus"
  "$GO_BIN" run ./cmd/legatus render \
    -out "$HTML_OUT" \
    -title "$TITLE" \
    -strict \
    -- "${REPORT_FILES[@]}"
) 2>"$render_stderr" || render_rc=$?

if [ "$render_rc" -ne 0 ]; then
  echo "Error: legatus render failed with exit code ${render_rc}." >&2
  if [ -s "$render_stderr" ]; then
    sed 's/^/  /' "$render_stderr" >&2
  fi
  exit 1
fi

if [ ! -s "$HTML_OUT" ]; then
  echo "Error: legatus render completed without creating a non-empty HTML file at ${HTML_OUT}." >&2
  exit 1
fi

echo "Rendered offline Legatus dashboard from ${#REPORT_FILES[@]} validated reports:"
echo "  Reports : ${REPORTS_DIR}"
echo "  HTML    : ${HTML_OUT}"
