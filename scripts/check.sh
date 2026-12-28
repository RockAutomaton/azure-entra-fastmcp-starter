#!/usr/bin/env bash
set -euo pipefail

echo "==> Checking formatting with ruff"
uv run ruff format --check .

echo "==> Linting with ruff"
uv run ruff check .

echo "==> Type checking with ty"
uv run ty check

echo "==> Running pytest with coverage"
uv run pytest --cov=entra_fastmcp

echo "==> Validating Bicep templates"
if command -v az >/dev/null 2>&1 && az bicep version >/dev/null 2>&1; then
  az bicep lint --file infra/modules/acr-pull-role.bicep
  az bicep lint --file infra/main.bicep
  az bicep build --file infra/main.bicep --stdout > /dev/null
  az bicep build-params --file infra/main.bicepparam --stdout > /dev/null
else
  bicep lint infra/modules/acr-pull-role.bicep
  bicep lint infra/main.bicep
  bicep build infra/main.bicep --stdout > /dev/null
  bicep build-params infra/main.bicepparam --stdout > /dev/null
fi

echo "All checks passed."
