#!/usr/bin/env bash
set -euo pipefail

# BINTRA Linux installer (non-privileged, editable install by default)
# Usage:
#   ./install.sh          # install editable package into .venv (or active venv)
#   ./install.sh --dev    # include dev dependencies (pytest, ruff, tiktoken)
#   ./install.sh --check  # run basic CLI smoke check after install

WITH_DEV=0
RUN_CHECK=0
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

for arg in "$@"; do
  case "$arg" in
    --dev) WITH_DEV=1 ;;
    --check) RUN_CHECK=1 ;;
    -h|--help)
      cat <<'HELP'
BINTRA Linux installer (non-privileged, editable install by default)
Usage:
  ./install.sh          # install editable package into .venv (or active venv)
  ./install.sh --dev    # include dev dependencies (pytest, ruff, tiktoken)
  ./install.sh --check  # run basic CLI smoke check after install
HELP
      exit 0
      ;;
    *)
      echo "Unknown option: $arg (use --dev, --check, or --help)" >&2
      exit 2
      ;;
  esac
done

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "Error: '$PYTHON_BIN' not found. Install Python 3.10+ first." >&2
  exit 1
fi

"$PYTHON_BIN" - << 'PY'
import sys
if sys.version_info < (3, 10):
    raise SystemExit(
        f"Error: Python 3.10+ is required, found {sys.version_info.major}.{sys.version_info.minor}."
    )
PY

if [[ -n "${VIRTUAL_ENV:-}" ]]; then
  PIP_PYTHON="$VIRTUAL_ENV/bin/python"
else
  VENV_DIR="$REPO_ROOT/.venv"
  if [[ ! -x "$VENV_DIR/bin/python" ]]; then
    if ! "$PYTHON_BIN" -m venv "$VENV_DIR"; then
      echo "Error: failed to create virtualenv at $VENV_DIR." >&2
      echo "On Debian/Ubuntu, install python3-venv or activate an existing venv before running ./install.sh." >&2
      exit 1
    fi
  fi
  PIP_PYTHON="$VENV_DIR/bin/python"
fi

echo "Installing bintra (editable) using $PIP_PYTHON ..."
if ! "$PIP_PYTHON" -m pip --version >/dev/null 2>&1; then
  echo "Error: pip is missing inside $PIP_PYTHON. On Debian/Ubuntu, install python3-venv and recreate .venv." >&2
  exit 1
fi
"$PIP_PYTHON" -m pip install --upgrade pip || echo "Warning: pip upgrade skipped (offline or restricted)." >&2
if [[ "$WITH_DEV" -eq 1 ]]; then
  "$PIP_PYTHON" -m pip install -e "$REPO_ROOT[dev]"
else
  "$PIP_PYTHON" -m pip install -e "$REPO_ROOT"
fi

echo "Installed successfully."
if [[ "$RUN_CHECK" -eq 1 ]]; then
  BINTRA_CMD="$(dirname "$PIP_PYTHON")/bintra"
  "$BINTRA_CMD" --version
  "$BINTRA_CMD" sys-perf --format json >/dev/null
  echo "Smoke check passed."
fi
