#!/usr/bin/env bash
# Starts the loopback-only competition setup. Use --offline for simulated local answers.
set -euo pipefail
cd "$(dirname "$0")/.."

mode=${1:-}
if [[ -n "$mode" && "$mode" != --offline ]]; then
  echo 'Usage: scripts/showcase.sh [--offline]' >&2
  exit 2
fi
proxy="127.0.0.1:${PORT:-8080}"
cloud="127.0.0.1:${CLOUD_PORT:-9001}"
local_addr="127.0.0.1:${OLLAMA_PORT:-11434}"
model=${LOCAL_MODEL:-qwen2.5:7b}
pids=()
trap 'if (( ${#pids[@]} )); then kill "${pids[@]}" 2>/dev/null || true; wait "${pids[@]}" 2>/dev/null || true; fi' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_ready() {
  local pid=$1 url=$2
  for _ in {1..60}; do
    kill -0 "$pid" 2>/dev/null || return 1
    if curl --noproxy '*' -fsS --max-time 1 "$url" >/dev/null 2>&1; then
      sleep 0.1
      kill -0 "$pid" 2>/dev/null
      return
    fi
    sleep 0.1
  done
  echo "Service unavailable at $url" >&2
  return 1
}

go build -o bin/antispy ./cmd/antispy
go build -o bin/mockllm ./cmd/mockllm

if [[ "$mode" == --offline ]]; then
  local_addr="127.0.0.1:${MOCK_LOCAL_PORT:-9002}"
  ./bin/mockllm -addr "$local_addr" -name 'Simulated local' -local-fixture &
  pids+=("$!")
  wait_ready "$!" "http://$local_addr/healthz"
else
  if ! curl --noproxy '*' -fsS --max-time 3 "http://$local_addr/api/tags" >/dev/null; then
    echo 'Start Ollama on loopback and pull the model, or run scripts/showcase.sh --offline.' >&2
    exit 2
  fi
fi

./bin/mockllm -addr "$cloud" -name 'Simulated cloud' -capture &
pids+=("$!")
wait_ready "$!" "http://$cloud/healthz"

env -u ANTISPY_AUDIT_FILE -u ANTISPY_CLIENT_TOKEN -u ANTISPY_OPERATOR_TOKEN ANTISPY_LISTEN="$proxy" ANTISPY_CLOUD_URL="http://$cloud/v1" \
  ANTISPY_LOCAL_URL="http://$local_addr/v1" ANTISPY_LOCAL_MODEL="$model" \
  ./bin/antispy -config scripts/showcase.config.json &
pids+=("$!")
wait_ready "$!" "http://$proxy/healthz"

printf '\nAnti-Spy Chat           http://%s/chat\nSimulated cloud        http://%s/\n' "$proxy" "$cloud"
if [[ "$mode" == --offline ]]; then
  printf 'Offline mode uses a simulated local model.\n'
fi
wait -n "${pids[@]}"
