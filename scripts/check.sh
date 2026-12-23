#!/usr/bin/env bash
# Runs every check. CI and contributors run this same script.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v uv >/dev/null; then
  echo "check: install uv first: https://docs.astral.sh/uv/getting-started/installation/" >&2
  exit 1
fi

# --locked fails when uv.lock is out of date. Run "uv lock" to fix it.
uv sync --locked --quiet
uv run --locked ruff check src tests scripts/check_docs.py
uv run --locked ruff format --check src tests scripts/check_docs.py
uv run --locked pytest -q
uv build --quiet --out-dir "$(mktemp -d)"
# With stdin closed, the server starts, prints the write classes and exits 0.
uv run --locked mcp-server-malcolm </dev/null
uv run --locked python scripts/check_docs.py
echo "check: all passed"
