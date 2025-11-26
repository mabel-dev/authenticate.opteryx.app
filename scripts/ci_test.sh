#!/usr/bin/env bash
set -euo pipefail

# Setup venv and install dependencies then run tests
./scripts/venv.sh
source .venv/bin/activate
pytest -q
