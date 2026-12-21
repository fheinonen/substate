#!/usr/bin/env bash
# Backwards-compatible wrapper around scripts/iac-conformance.sh targeting OpenTofu.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${SCRIPT_DIR}/iac-conformance.sh" --engine tofu "$@"
