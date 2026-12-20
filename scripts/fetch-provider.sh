#!/usr/bin/env bash
set -euo pipefail

# Fetches and SHA256-verifies a Terraform/OpenTofu provider binary (linux_amd64)
# from the OpenTofu Registry.
# Default: hashicorp/aws v6.75.0 (supports v6 per-resource `region` attribute).

NAMESPACE="${1:-hashicorp}"
TYPE="${2:-aws}"
VERSION="${3:-6.75.0}"
CACHE_DIR="${SUBSTATE_PROVIDER_CACHE:-.substate/providers}"
OS="linux"
ARCH="amd64"

DEST_DIR="${CACHE_DIR}/registry.opentofu.org/${NAMESPACE}/${TYPE}/${VERSION}/${OS}_${ARCH}"
mkdir -p "$DEST_DIR"

EXISTING="$(find "$DEST_DIR" -maxdepth 1 -type f -name "terraform-provider-${TYPE}*" | head -n 1 || true)"
if [[ -n "$EXISTING" && -x "$EXISTING" ]]; then
  echo "$EXISTING"
  exit 0
fi

META_URL="https://registry.opentofu.org/v1/providers/${NAMESPACE}/${TYPE}/${VERSION}/download/${OS}/${ARCH}"
META_JSON="$(curl -fsSL "$META_URL")"
DOWNLOAD_URL="$(echo "$META_JSON" | jq -r '.download_url')"
SHASUM="$(echo "$META_JSON" | jq -r '.shasum')"

if [[ -z "$DOWNLOAD_URL" || "$DOWNLOAD_URL" == "null" ]]; then
  echo "Failed to resolve download_url from $META_URL" >&2
  exit 1
fi

TMP_ZIP="$(mktemp /tmp/provider-XXXXXX.zip)"
trap 'rm -f "$TMP_ZIP"' EXIT

echo "Downloading ${NAMESPACE}/${TYPE} v${VERSION} (${OS}/${ARCH}) from OpenTofu Registry..." >&2
curl -fsSL "$DOWNLOAD_URL" -o "$TMP_ZIP"

ACTUAL_SHA="$(sha256sum "$TMP_ZIP" | awk '{print $1}')"
if [[ "$ACTUAL_SHA" != "$SHASUM" ]]; then
  echo "SHA256 mismatch! expected=$SHASUM actual=$ACTUAL_SHA" >&2
  exit 1
fi

unzip -qo "$TMP_ZIP" -d "$DEST_DIR"
BIN_PATH="$(find "$DEST_DIR" -maxdepth 1 -type f -name "terraform-provider-${TYPE}*" | head -n 1)"
chmod +x "$BIN_PATH"
echo "$BIN_PATH"
