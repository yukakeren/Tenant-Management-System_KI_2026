#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# The host shell may export DEBUG=release; local HTTP needs non-secure cookies.
export DEBUG=true
export READ_CIPHER=aes
exec .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
