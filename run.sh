#!/usr/bin/env bash
# NetPilot Ops Center — start the server.
# Usage: ./run.sh  (listens on $PORT or 8000)
set -e
cd "$(dirname "$0")"

if [ ! -d .venv ]; then
  echo "Creating virtual environment..."
  python3 -m venv .venv
fi
.venv/bin/pip install -q -r requirements.txt

PORT="${PORT:-8000}"
echo "NetPilot Ops Center on http://localhost:${PORT}"
exec .venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port "${PORT}"
