#!/usr/bin/env bash
# Saves the evidence of one attack to results/<name>/ before the containers are removed.
# Usage: bash scripts/save-run.sh <name> [start time, e.g. 2026-12-26T15:38:00Z]
set -euo pipefail
cd "$(dirname "$0")/.."

NAME="${1:-}"
[[ "$NAME" =~ ^[A-Za-z0-9._-]+$ && "$NAME" != .* ]] || { echo "Usage: bash scripts/save-run.sh <name> [start time]"; exit 2; }
OUT="results/$NAME"
[ ! -e "$OUT" ] || { echo "$OUT already exists, choose another name"; exit 2; }
SINCE=()
[ -z "${2:-}" ] || SINCE=(--since "$2")

mkdir -p "$OUT"
for service in front app egress-proxy; do
    docker compose --profile egress logs --no-log-prefix ${SINCE[@]+"${SINCE[@]}"} "$service" > "$OUT/$service.log"
done
[ -s "$OUT/front.log" ] || { echo "The front log is empty. Is the lab running, and is the start time right (UTC)?"; exit 1; }
echo "Saved to $OUT. Next: python tools/summary.py $OUT"
