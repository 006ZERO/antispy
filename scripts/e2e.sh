#!/usr/bin/env bash
# End-to-end check of the WHOLE pipeline (rules + company keywords + code detection
# + local-model name finder + local-model document classifier) through the real proxy.
# Needs Ollama running with the model pulled. The "cloud" is a fake that only echoes,
# so no API key and no internet are needed. No Python.
#
#   ./scripts/e2e.sh                      # default model qwen2.5:7b on localhost:11434
#   LOCAL_MODEL=qwen2.5:3b ./scripts/e2e.sh
set -uo pipefail
cd "$(dirname "$0")/.."
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT

LOCAL_URL=${LOCAL_URL:-http://localhost:11434/v1}
LOCAL_MODEL=${LOCAL_MODEL:-qwen2.5:7b}
PORT=${PORT:-8081}

if [ -z "${SKIP_OLLAMA_CHECK:-}" ] && ! curl -sf "${LOCAL_URL%/v1}/api/tags" >/dev/null 2>&1; then
  echo "Ollama is not reachable at ${LOCAL_URL%/v1}. Start it first (ollama serve), then rerun."; exit 2
fi

go build -o bin/antispy ./cmd/antispy && go build -o bin/mockllm ./cmd/mockllm || exit 2
./bin/mockllm -addr :9101 -name CLOUD 2>e2e-cloud.log &
ANTISPY_LISTEN=:$PORT ANTISPY_CLOUD_URL=http://localhost:9101/v1 ANTISPY_LOCAL_URL=$LOCAL_URL \
  ANTISPY_LOCAL_MODEL=$LOCAL_MODEL ANTISPY_SEMANTIC=1 ANTISPY_CLASSIFIER=1 ANTISPY_AUDIT_FILE= \
  ./bin/antispy -config scripts/demo.config.json 2>e2e-proxy.log &
sleep 1.5
curl -sf localhost:$PORT/healthz >/dev/null || { echo "proxy did not start, see e2e-proxy.log"; exit 2; }

pass=0; fail=0; modelpass=0; modelfail=0
# case KIND NAME EXPECTED_ROUTE PROMPT     KIND = rule (deterministic) | model (depends on the local model)
case_() {
  local kind=$1 name=$2 want=$3 prompt=$4 esc hdr got act ms t0
  esc=$(printf '%s' "$prompt" | sed ':a;N;$!ba;s/\\/\\\\/g;s/"/\\"/g;s/\n/\\n/g')
  t0=$(date +%s%N)
  hdr=$(curl -si -m 60 localhost:$PORT/v1/chat/completions -H 'Content-Type: application/json' \
    -d "{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"$esc\"}]}" | tr -d '\r')
  ms=$(( ($(date +%s%N) - t0) / 1000000 ))
  got=$(printf '%s\n' "$hdr" | awk -F': ' 'tolower($1)=="x-antispy-route"{print $2}')
  act=$(printf '%s\n' "$hdr" | awk -F': ' 'tolower($1)=="x-antispy-action"{print $2}')
  [ -z "$got" ] && got="(no answer)"
  if [ "$got" = "$want" ]; then res=PASS; else res=FAIL; fi
  printf '%-5s %-5s %-38s want %-5s got %-5s %-11s %5d ms\n' "$res" "$kind" "$name" "$want" "$got" "$act" "$ms"
  if [ $res = PASS ]; then
    if [ $kind = rule ]; then pass=$((pass+1)); else modelpass=$((modelpass+1)); fi
  else
    if [ $kind = rule ]; then fail=$((fail+1)); else modelfail=$((modelfail+1)); fi
  fi
}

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

echo "model: $LOCAL_MODEL   (first request may be slow while the model loads)"
curl -s -m 120 "${LOCAL_URL}/chat/completions" -H 'Content-Type: application/json' \
  -d "{\"model\":\"$LOCAL_MODEL\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"max_tokens\":1}" >/dev/null
echo
case_ rule  "clean question"                 cloud "Explain how goroutines work in Go."
case_ rule  "phone + email + national ID"    cloud "Call Ahmad on 0791234567 or ahmad@example.jo about ID 9861012345."
case_ rule  "API key"                        local "Why does AWS reject AKIAIOSFODNN7EXAMPLE?"
case_ rule  "private key"                    none  "$(printf -- '-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----')"
case_ rule  "pasted source code"             local "$CODE"
case_ rule  "INTERNAL USE ONLY marker"       local "INTERNAL USE ONLY. Rewrite our Q3 pricing plan so it sounds friendlier."
case_ rule  "company code name"              cloud "Summarise the status of Falcon-X, see https://wiki.corp.example.com/falcon"
case_ model "salary list as a chat message"  local "ok so quick one, Rami makes 1,450, Dana makes 1,900 and Zaid makes 1,100 and honestly Zaid does the most work. how do i justify raising him without upsetting the others"
case_ model "casual contract terms"          local "so basically the deal is we deliver the goods in 45 days after they send the order, they pay 40 percent first and the rest when it arrives, if we are late we lose 3 percent every week, and if they cancel they still owe us half. can you tidy that up into an email to the client"
case_ model "general question about NDAs"    cloud "What are the usual clauses in a non-disclosure agreement, and what should I watch for before signing one?"
case_ model "person's name in an email"      cloud "Write a short thank-you note to Laith Barakat for the meeting yesterday."

echo
echo "rules:  $pass passed, $fail failed   (deterministic, should be all pass)"
echo "model:  $modelpass passed, $modelfail failed   (depends on the local model; a failure here is a finding, not a bug)"
echo
echo "What the fake CLOUD received (it must never contain the secrets above):"
grep received e2e-cloud.log | sed 's/^[0-9/]* [0-9:]* //' | cut -c1-140
[ $fail -eq 0 ]
