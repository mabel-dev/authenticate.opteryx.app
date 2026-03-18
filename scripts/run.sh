#!/usr/bin/env bash
set -euo pipefail

# Run the app locally using uvicorn and the app package.
PORT=${PORT:-8081}
# Set limit-max-requests to 2KB (2048 bytes) to prevent DoS attacks
uvicorn app.main:service --reload --host 0.0.0.0 --port "$PORT" --limit-max-requests 2048
