#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
docker build -f "${ROOT_DIR}/Dockerfile.sandbox" -t suppliersheet-sandbox:v4 "${ROOT_DIR}"
echo "Built pinned sandbox image: suppliersheet-sandbox:v4"
