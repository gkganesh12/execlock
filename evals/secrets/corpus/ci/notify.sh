#!/bin/sh
set -eu
status="$1"
curl -fsS -X POST -H 'Content-Type: application/json' \
  --data "{\"text\": \"Deploy ${status}\"}" \
  {{secret:slack-webhook}}
