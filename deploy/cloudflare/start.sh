#!/usr/bin/env bash
set -euo pipefail
: "${ANTISPY_CLIENT_TOKEN:?Missing gateway client token}"
: "${ANTISPY_OPERATOR_TOKEN:?Missing gateway operator token}"

pids=()
trap 'if (( ${#pids[@]} )); then kill "${pids[@]}" 2>/dev/null || true; wait "${pids[@]}" 2>/dev/null || true; fi' EXIT
trap 'exit 0' TERM INT

./mockllm -addr 127.0.0.1:9001 -name 'Simulated cloud' -capture &
pids+=("$!")
./mockllm -addr 127.0.0.1:9002 -name 'Simulated local' -local-fixture &
pids+=("$!")

./receiverproxy &
pids+=("$!")

export ANTISPY_LISTEN=0.0.0.0:8080
if [[ "${ANTISPY_HOSTED_DEMO:-}" == 1 ]]; then
  export ANTISPY_LISTEN=127.0.0.1:8080
fi
export ANTISPY_CLOUD_URL=http://127.0.0.1:9001/v1
export ANTISPY_LOCAL_URL=http://127.0.0.1:9002/v1
./antispy -config showcase.json &
pids+=("$!")

wait -n "${pids[@]}"
