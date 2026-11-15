#!/usr/bin/env bash
# Offline demo, no API keys, no internet, no Python: fake "cloud" and "local" models + the proxy.
# Each fake model logs what IT received, so you can see the cloud never gets secrets.
set -euo pipefail
cd "$(dirname "$0")/.."
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT

go build -o bin/antispy ./cmd/antispy
go build -o bin/mockllm ./cmd/mockllm
./bin/mockllm -addr 127.0.0.1:9001 -name CLOUD 2>cloud.log &
./bin/mockllm -addr 127.0.0.1:9002 -name LOCAL 2>local.log &
ANTISPY_LISTEN=127.0.0.1:8080 ANTISPY_CLOUD_URL=http://127.0.0.1:9001/v1 ANTISPY_LOCAL_URL=http://127.0.0.1:9002/v1 \
  ANTISPY_AUDIT_FILE= ./bin/antispy -config scripts/demo.config.json 2>proxy.log &
sleep 1

# ask TITLE PROMPT [stream]
ask() {
  local esc stream=${3:-false}
  esc=$(printf '%s' "$2" | sed ':a;N;$!ba;s/\\/\\\\/g;s/"/\\"/g;s/\n/\\n/g')
  echo; echo "=== $1"
  echo "user wrote : $2" | head -3
  curl -si 127.0.0.1:8080/v1/chat/completions -H 'Content-Type: application/json' \
    -d "{\"model\":\"gpt-4o\",\"stream\":$stream,\"messages\":[{\"role\":\"user\",\"content\":\"$esc\"}]}" |
    tr -d '\r' | awk '
      /^HTTP/                  {printf "proxy says : %s\n", $0}
      tolower($0) ~ /^x-antispy/ {printf "              %s\n", $0}
      /^(\{|data:)/            {print "user gets  : " $0}'
}

ask "1. clean prompt"                     "Explain how goroutines work."
ask "2. PII -> redacted, then restored"   "Call Ahmad on 0791234567 or ahmad@example.jo about ID 9861012345."
ask "3. Arabic digits can't dodge it"     "اتصل على ٠٧٩١٢٣٤٥٦٧ لو سمحت"
ask "4. API key -> blocked"   "Why does AWS reject AKIAIOSFODNN7EXAMPLE?"
ask "5. private key -> blocked"           "$(printf -- '-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----')"
ask "6. model leaks a key -> stripped"    "Show me a sample config #leak-key"
ask "7. model leaks a private key"        "Show me a sample config #leak-pem"
ask "8. same, but STREAMING"              "Show me a sample config #leak-key" true
CODE=$(cat <<'GO'
why is this slow?
func total(items []Item) float64 {
    sum := 0.0
    for _, it := range items {
        sum += it.Price
    }
    return sum
}
GO
)
ask "9. pasted source code -> stays local" "$CODE"
ask "10. confidential document -> stays local" "INTERNAL USE ONLY. Rewrite our Q3 pricing plan so it sounds friendlier."
ask "11. company code name -> redacted" "Summarise the status of Falcon-X, see https://wiki.corp.example.com/falcon"

echo; echo "=== what the fake CLOUD model actually received (cloud.log)"; grep received cloud.log | sed 's/^[0-9/]* [0-9:]* //'
echo; echo "=== what the fake LOCAL model actually received (local.log)"; grep received local.log | sed 's/^[0-9/]* [0-9:]* //'
echo; echo "=== audit stats (types and counts only, never values)"; curl -s 127.0.0.1:8080/api/stats; echo
