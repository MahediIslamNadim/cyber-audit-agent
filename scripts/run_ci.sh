#!/usr/bin/env bash
set -euo pipefail

echo "=== [1/3] Ruff Lint ==="
ruff check .

echo "=== [2/3] Bandit Security Scan (Medium & High) ==="
bandit -r . -x ./tests -ll

echo "=== [3/3] Pytest Suite ==="
pytest -v --tb=short
