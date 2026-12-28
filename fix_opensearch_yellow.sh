#!/usr/bin/env bash
# Universal fix for OpenSearch YELLOW status on single-node Wazuh Indexer clusters.
#
# What it does:
#   1. Verifies the cluster has exactly 1 data node (safety guard for multi-node).
#   2. Finds all indices with UNASSIGNED replica shards (prirep=r).
#   3. Sets index.number_of_replicas = 0 on those indices.
#   4. Sets persistent cluster setting plugins.index_state_management.history.number_of_replicas = 0
#      so newly rolled .opendistro-ism-managed-index-history-* indices stay GREEN.
#   5. Prints before/after cluster health.
#
# Usage:
#   ./fix_opensearch_yellow.sh -u admin -p 'PASSWORD'
#   ./fix_opensearch_yellow.sh -H https://127.0.0.1:9200 -u admin -p 'PASSWORD' --dry-run
#   sudo ./fix_opensearch_yellow.sh --cert /etc/wazuh-indexer/certs/admin.pem \
#     --key /etc/wazuh-indexer/certs/admin-key.pem --cacert /etc/wazuh-indexer/certs/root-ca.pem
#   OPENSEARCH_PASS='PASSWORD' ./fix_opensearch_yellow.sh
#
# Dependencies: bash, curl, python3

set -euo pipefail

HOST="${OPENSEARCH_HOST:-https://127.0.0.1:9200}"
USER="${OPENSEARCH_USER:-admin}"
PASS="${OPENSEARCH_PASS:-}"
CERT=""
KEY=""
CACERT=""
DRY_RUN=0
FORCE=0

usage() {
  cat <<'EOF'
Usage: fix_opensearch_yellow.sh [options]

Options:
  -H, --host URL       OpenSearch URL (default: https://127.0.0.1:9200)
  -u, --user USER      Username (default: admin)
  -p, --pass PASS      Password (or set OPENSEARCH_PASS env var; prompted if omitted)
      --cert FILE      Admin TLS client cert (bypasses OpenSearch Security blocks on system indices)
      --key FILE       Admin TLS client key
      --cacert FILE    Root CA cert (optional; uses -k if omitted)
  -n, --dry-run        Show what would be changed without modifying the cluster
  -f, --force          Skip single-node safety check (use with caution)
  -h, --help           Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -H|--host)    HOST="$2"; shift 2 ;;
    -u|--user)    USER="$2"; shift 2 ;;
    -p|--pass)    PASS="$2"; shift 2 ;;
    --cert)       CERT="$2"; shift 2 ;;
    --key)        KEY="$2"; shift 2 ;;
    --cacert)     CACERT="$2"; shift 2 ;;
    -n|--dry-run) DRY_RUN=1; shift ;;
    -f|--force)   FORCE=1; shift ;;
    -h|--help)    usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

for bin in curl python3; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "Error: required tool '$bin' not found." >&2
    exit 1
  fi
done

CURL_AUTH=()
if [[ -n "$CERT" || -n "$KEY" ]]; then
  if [[ -z "$CERT" || -z "$KEY" ]]; then
    echo "Error: both --cert and --key must be provided together." >&2
    exit 1
  fi
  CURL_AUTH=(--cert "$CERT" --key "$KEY")
  if [[ -n "$CACERT" ]]; then
    CURL_AUTH+=(--cacert "$CACERT")
  else
    CURL_AUTH+=(-k)
  fi
else
  if [[ -z "$PASS" ]]; then
    read -r -s -p "Password for ${USER}@${HOST}: " PASS
    echo
  fi
  CURL_AUTH=(-k -u "${USER}:${PASS}")
fi

api_get() {
  curl -sS "${CURL_AUTH[@]}" "${HOST}$1"
}

# Echoes HTTP code on last line; body on preceding lines
api_put() {
  local path="$1"
  local body="$2"
  curl -sS "${CURL_AUTH[@]}" -w $'\n%{http_code}' -X PUT "${HOST}${path}" \
    -H 'Content-Type: application/json' \
    -d "$body"
}

echo "==> Checking cluster health at ${HOST} ..."
HEALTH_JSON="$(api_get "/_cluster/health")"

read -r STATUS DATA_NODES ACTIVE_SHARDS UNASSIGNED_SHARDS < <(
  python3 -c '
import json, sys
d = json.loads(sys.stdin.read())
print(d.get("status","?"), d.get("number_of_data_nodes",0), d.get("active_shards",0), d.get("unassigned_shards",0))
' <<< "$HEALTH_JSON"
)

echo "    status=${STATUS} | data_nodes=${DATA_NODES} | active_shards=${ACTIVE_SHARDS} | unassigned=${UNASSIGNED_SHARDS}"

if [[ "$DATA_NODES" -ne 1 && "$FORCE" -ne 1 ]]; then
  echo "ABORT: number_of_data_nodes=${DATA_NODES} (expected 1). Refusing to zero replicas on a multi-node cluster." >&2
  exit 2
fi

if [[ "$STATUS" == "green" && "$UNASSIGNED_SHARDS" -eq 0 ]]; then
  echo "==> Cluster is already GREEN with 0 unassigned shards."
else
  echo "==> Looking for indices with UNASSIGNED replica shards ..."
  SHARDS_JSON="$(api_get "/_cat/shards?format=json&h=index,shard,prirep,state,unassigned.reason")"

  INDICES="$(
    python3 -c '
import json, sys
rows = json.loads(sys.stdin.read())
unassigned_r = sorted({r["index"] for r in rows if r.get("state") == "UNASSIGNED" and r.get("prirep") == "r"})
unassigned_p = sorted({r["index"] for r in rows if r.get("state") == "UNASSIGNED" and r.get("prirep") == "p"})
if unassigned_p:
    sys.stderr.write("WARNING: UNASSIGNED PRIMARY shards found (will NOT be modified):\n")
    for idx in unassigned_p:
        sys.stderr.write(f"  - {idx}\n")
for idx in unassigned_r:
    print(idx)
' <<< "$SHARDS_JSON"
  )"

  if [[ -z "$INDICES" ]]; then
    echo "    No indices with UNASSIGNED replica shards found."
  else
    COUNT="$(wc -l <<< "$INDICES" | tr -d ' ')"
    echo "    Found ${COUNT} indices with UNASSIGNED replicas."
    while IFS= read -r idx; do
      [[ -z "$idx" ]] && continue
      if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "    [DRY-RUN] PUT /${idx}/_settings -> number_of_replicas=0"
      else
        RESP="$(api_put "/${idx}/_settings" '{"index":{"number_of_replicas":0}}')"
        HTTP_CODE="$(tail -n1 <<< "$RESP")"
        BODY="$(sed '$d' <<< "$RESP")"
        if [[ "$HTTP_CODE" -ge 200 && "$HTTP_CODE" -lt 300 ]]; then
          echo "    [OK] ${idx} -> number_of_replicas=0"
        else
          echo "    [FAIL] ${idx} (HTTP ${HTTP_CODE}): ${BODY}" >&2
        fi
      fi
    done <<< "$INDICES"
  fi
fi

# Prevent future daily .opendistro-ism-managed-index-history-* indices from creating replicas
echo "==> Updating persistent ISM history replica setting to 0 ..."
ISM_PAYLOAD='{"persistent":{"plugins.index_state_management.history.number_of_replicas":0}}'
if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "    [DRY-RUN] PUT /_cluster/settings -> ${ISM_PAYLOAD}"
else
  RESP="$(api_put "/_cluster/settings" "$ISM_PAYLOAD")"
  HTTP_CODE="$(tail -n1 <<< "$RESP")"
  BODY="$(sed '$d' <<< "$RESP")"
  if [[ "$HTTP_CODE" -ge 200 && "$HTTP_CODE" -lt 300 ]]; then
    echo "    [OK] plugins.index_state_management.history.number_of_replicas = 0"
  else
    echo "    [WARN] HTTP ${HTTP_CODE}: ${BODY}" >&2
  fi
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "==> Dry-run complete. Re-run without --dry-run to apply."
  exit 0
fi

sleep 2
echo "==> Verifying cluster health ..."
api_get "/_cluster/health?pretty"
