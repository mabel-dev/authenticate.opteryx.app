#!/usr/bin/env bash
set -euo pipefail

# Ensure we are running from the repo root (so `pyproject.toml` is present).
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
if [ ! -f "$REPO_ROOT/pyproject.toml" ]; then
	echo "Error: pyproject.toml not found in repository root (expected at $REPO_ROOT/pyproject.toml)."
	echo "It looks like you are running this from an incorrect path or the repo root has changed."
	echo "Run: ". $SCRIPT_DIR/venv.sh" from the repo root or call this script using the repository root as working directory."
	echo "If you meant to install the package in the ./app subdirectory, note that ./app is not a self-contained project — install from the repository root with: 'pip install -e .'"
	exit 1
fi

python -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e .
