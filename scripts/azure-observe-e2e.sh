#!/usr/bin/env bash
set -euo pipefail

# Live Azure Option B Observe Pipeline E2E Test (~$0 cost, auto-cleans all resources on exit).
# Provisions a disposable Resource Group + Storage Account + Storage Queue + Blob DLQ +
# Subscription Event Grid Subscription (ResourceWriteSuccess/DeleteSuccess/ActionSuccess)
# plus a free target Network Security Group via `substate apply`, performs a real out-of-band
# `az network nsg update` tag mutation, waits for Azure Event Grid -> Storage Queue delivery
# into `substate observe --azure-storage-account ... --azure-queue-name ... --drifted-only --once`,
# plans & applies remediation, and destroys everything cleanly.
#
# Prerequisites:
#   - Logged-in Azure CLI (`az login`) with Contributor + Storage Queue Data Contributor
#     (or set AZURE_STORAGE_AUTH_MODE=key / AZURE_STORAGE_CONNECTION_STRING)
#   - Microsoft.EventGrid resource provider registered in the target subscription
#
# Usage:
#   AZURE_LOCATION=swedencentral ./scripts/azure-observe-e2e.sh
#
# Never hardcodes subscription IDs, tenant IDs, or credentials.

export PATH="$HOME/.local/opt/go/bin:$HOME/.local/bin:$PATH"

if ! command -v az >/dev/null 2>&1; then
  echo "Missing Azure CLI ('az'). Install Azure CLI and sign in via 'az login'." >&2
  exit 1
fi

SUBSCRIPTION_ID="${ARM_SUBSCRIPTION_ID:-$(az account show --query id -o tsv)}"
if [[ -z "$SUBSCRIPTION_ID" ]]; then
  echo "Unable to resolve Azure subscription ID. Run 'az login' or export ARM_SUBSCRIPTION_ID." >&2
  exit 1
fi
export ARM_SUBSCRIPTION_ID="$SUBSCRIPTION_ID"

LOCATION="${AZURE_LOCATION:-swedencentral}"
AUTH_MODE="${AZURE_STORAGE_AUTH_MODE:-login}"
AZURERM_VERSION="${AZURERM_VERSION:-4.57.0}"

PROVIDER_BIN="$(./zig-out/bin/substate provider fetch hashicorp/azurerm "$AZURERM_VERSION")"
SUFFIX="$(date +%s)$(( RANDOM % 900 + 100 ))"

RG_NAME="rg-substate-obs-${SUFFIX}"
# Storage account names must be 3-24 lowercase alphanumeric characters.
SA_NAME="stsubobs${SUFFIX: -12}"
QUEUE_NAME="substate-obs-events"
DLQ_NAME="substate-obs-dlq"
EG_SUB_NAME="substate-obs-e2e-${SUFFIX}"
NSG_NAME="nsg-substate-target-${SUFFIX}"

WORK_DIR="$(mktemp -d /tmp/substate-azure-observe-XXXXXX)"
DB_PATH="${WORK_DIR}/azure-observe.db"
IR_PATH="${WORK_DIR}/azure-observe.json"

cleanup() {
  echo "--- Cleanup: destroying disposable Azure Event Grid + Storage Queue + NSG resources ---"
  if [[ -f "$DB_PATH" && -f "$IR_PATH" ]]; then
    ./zig-out/bin/substate destroy "$IR_PATH" --db "$DB_PATH" || true
  fi
  # Defensive fallback cleanup in case an early error prevented substate destroy.
  az eventgrid event-subscription delete \
    --name "$EG_SUB_NAME" \
    --source-resource-id "/subscriptions/${SUBSCRIPTION_ID}" \
    --only-show-errors >/dev/null 2>&1 || true
  az group delete --name "$RG_NAME" --yes --no-wait --only-show-errors >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

cat <<EOF > "$IR_PATH"
{
  "ir_version": 1,
  "providers": {
    "azurerm:observe": {
      "binary": "${PROVIDER_BIN}",
      "config": {
        "features": [{}],
        "subscription_id": "${SUBSCRIPTION_ID}"
      }
    }
  },
  "nodes": [
    {
      "id": "observe/azure/rg",
      "account_id": "${SUBSCRIPTION_ID}",
      "region": "${LOCATION}",
      "provider_key": "azurerm:observe",
      "type": "azurerm_resource_group",
      "config": {
        "name": "${RG_NAME}",
        "location": "${LOCATION}",
        "tags": { "managed_by": "substate", "test": "azure-observe-e2e" }
      }
    },
    {
      "id": "observe/azure/sa",
      "account_id": "${SUBSCRIPTION_ID}",
      "region": "${LOCATION}",
      "provider_key": "azurerm:observe",
      "type": "azurerm_storage_account",
      "config": {
        "name": "${SA_NAME}",
        "resource_group_name": { "\$ref": "observe/azure/rg", "attr": "name" },
        "location": { "\$ref": "observe/azure/rg", "attr": "location" },
        "account_tier": "Standard",
        "account_replication_type": "LRS",
        "min_tls_version": "TLS1_2",
        "allow_nested_items_to_be_public": false,
        "tags": { "managed_by": "substate", "test": "azure-observe-e2e" }
      }
    },
    {
      "id": "observe/azure/queue",
      "account_id": "${SUBSCRIPTION_ID}",
      "region": "${LOCATION}",
      "provider_key": "azurerm:observe",
      "type": "azurerm_storage_queue",
      "config": {
        "name": "${QUEUE_NAME}",
        "storage_account_id": { "\$ref": "observe/azure/sa", "attr": "id" }
      }
    },
    {
      "id": "observe/azure/dlq",
      "account_id": "${SUBSCRIPTION_ID}",
      "region": "${LOCATION}",
      "provider_key": "azurerm:observe",
      "type": "azurerm_storage_container",
      "config": {
        "name": "${DLQ_NAME}",
        "storage_account_id": { "\$ref": "observe/azure/sa", "attr": "id" },
        "container_access_type": "private"
      }
    },
    {
      "id": "observe/azure/eg-sub",
      "account_id": "${SUBSCRIPTION_ID}",
      "region": "${LOCATION}",
      "provider_key": "azurerm:observe",
      "type": "azurerm_eventgrid_event_subscription",
      "depends_on": ["observe/azure/queue", "observe/azure/dlq"],
      "config": {
        "name": "${EG_SUB_NAME}",
        "scope": "/subscriptions/${SUBSCRIPTION_ID}",
        "event_delivery_schema": "EventGridSchema",
        "included_event_types": [
          "Microsoft.Resources.ResourceWriteSuccess",
          "Microsoft.Resources.ResourceDeleteSuccess",
          "Microsoft.Resources.ResourceActionSuccess"
        ],
        "storage_queue_endpoint": [
          {
            "storage_account_id": { "\$ref": "observe/azure/sa", "attr": "id" },
            "queue_name": { "\$ref": "observe/azure/queue", "attr": "name" },
            "queue_message_time_to_live_in_seconds": 86400
          }
        ],
        "storage_blob_dead_letter_destination": [
          {
            "storage_account_id": { "\$ref": "observe/azure/sa", "attr": "id" },
            "storage_blob_container_name": { "\$ref": "observe/azure/dlq", "attr": "name" }
          }
        ],
        "retry_policy": [
          {
            "max_delivery_attempts": 5,
            "event_time_to_live": 1440
          }
        ]
      }
    },
    {
      "id": "observe/azure/nsg-target",
      "account_id": "${SUBSCRIPTION_ID}",
      "region": "${LOCATION}",
      "provider_key": "azurerm:observe",
      "type": "azurerm_network_security_group",
      "depends_on": ["observe/azure/eg-sub"],
      "config": {
        "name": "${NSG_NAME}",
        "location": { "\$ref": "observe/azure/rg", "attr": "location" },
        "resource_group_name": { "\$ref": "observe/azure/rg", "attr": "name" },
        "tags": { "managed_by": "substate", "env": "sandbox" }
      }
    }
  ]
}
EOF

echo "=== 1. Provisioning Azure Event Grid -> Storage Queue pipeline + target NSG via substate apply ==="
./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH"

echo "Waiting 15s for brand-new Event Grid subscription warm-up..."
sleep 15

echo "=== 2. Applying real out-of-band tag drift on target NSG via Azure CLI ==="
DRIFT_FOUND=0
for round in 1 2 3; do
  echo "  Round ${round}/3: mutating NSG tags out-of-band..."
  az network nsg update \
    --resource-group "$RG_NAME" \
    --name "$NSG_NAME" \
    --set "tags.drift=live-eventgrid-r${round}" \
    --only-show-errors >/dev/null

  for poll in 1 2 3; do
    sleep 10
    echo "    Azure Storage Queue poll ${poll}/3..."
    OBS_OUT="$(./zig-out/bin/substate observe "$IR_PATH" \
      --db "$DB_PATH" \
      --azure-storage-account "$SA_NAME" \
      --azure-queue-name "$QUEUE_NAME" \
      --azure-auth-mode "$AUTH_MODE" \
      --drifted-only \
      --once)"
    echo "$OBS_OUT"
    if grep -q "drifted=1" <<< "$OBS_OUT"; then
      DRIFT_FOUND=1
      break 2
    fi
  done
done

if [[ "$DRIFT_FOUND" -ne 1 ]]; then
  echo "FAIL: Native Azure Event Grid -> Storage Queue event did not trigger drifted=1." >&2
  exit 1
fi

echo "=== 3. Confirming substate status shows DRIFTED and plan schedules UPDATE ==="
STATUS_OUT="$(./zig-out/bin/substate status --db "$DB_PATH")"
echo "$STATUS_OUT"
grep -q "observe/azure/nsg-target.*\[DRIFTED\]" <<< "$STATUS_OUT"

PLAN_OUT="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH")"
echo "$PLAN_OUT"
grep -q "UPDATE.*observe/azure/nsg-target" <<< "$PLAN_OUT"

echo "=== 4. Remediating live drift via substate apply and verifying zero-diff refresh ==="
APPLY_OUT="$(./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH")"
echo "$APPLY_OUT"
grep -q "updated=1" <<< "$APPLY_OUT"

REFRESH_OUT="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH" --refresh)"
echo "$REFRESH_OUT"
grep -q "0 mutations, 0 drifted" <<< "$REFRESH_OUT"

echo "=== PASS: Live Azure Event Grid -> Storage Queue -> substate observe E2E succeeded! ==="
