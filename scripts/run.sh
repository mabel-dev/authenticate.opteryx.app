#!/usr/bin/env bash
set -euo pipefail

# Run the app locally using uvicorn and the app package.
PORT=${PORT:-8081}
uvicorn app.main:app --reload --host 0.0.0.0 --port "$PORT"
