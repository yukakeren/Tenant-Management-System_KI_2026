#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# The host shell may export DEBUG=release; local HTTP needs non-secure cookies.
export DEBUG=true
export READ_CIPHER=aes
export DATABASE_URL=sqlite:///./kosanku-demo.db
export STORAGE_DIR=./storage/demo-blobs

if [ ! -f kosanku-demo.db ]; then
  .venv/bin/python scripts/seed.py
fi

exec .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
