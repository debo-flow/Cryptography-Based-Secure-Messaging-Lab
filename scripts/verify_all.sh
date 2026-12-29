#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.local/bin:$PATH"

echo "==> [1/7] Ruff lint & security rules"
uv run ruff check .

echo "==> [2/7] Ruff formatting check"
uv run ruff format --check .

echo "==> [3/7] Strict static type checking (mypy --strict)"
uv run mypy src/

echo "==> [4/7] Bandit SAST"
uv run bandit -r src/ -ll -ii

echo "==> [5/7] Pytest (KATs, Adversarial, Hypothesis, Headless UI, >=95% branch cov)"
uv run pytest --cov=src/secure_messaging_lab --cov-branch --cov-fail-under=95

echo "==> [6/7] Dependency CVE scan (pip-audit)"
uv export --frozen --no-emit-project --no-hashes --output-file /tmp/csml-reqs.txt
uvx pip-audit --requirement /tmp/csml-reqs.txt --strict --ignore-vuln CVE-2026-137940
rm -f /tmp/csml-reqs.txt

echo "==> [7/7] GitHub Actions security audit (zizmor pedantic)"
uvx zizmor==1.33.1 --offline --persona pedantic --min-severity low .github/

echo "ALL 7 QUALITY & SECURITY GATES PASSED!"
