#!/usr/bin/env bash
# Verifies actual upstream content and the gateway decision. jq and curl are required.
# Default: real Ollama. --offline: deterministic rules only, with simulated local checks.
set -euo pipefail
cd "$(dirname "$0")/.."

mode=${1:-}
if [[ -n "$mode" && "$mode" != --offline ]]; then
  echo 'Usage: scripts/e2e.sh [--offline]' >&2
  exit 2
fi
command -v jq >/dev/null || { echo 'Install jq to run the end-to-end tests.' >&2; exit 2; }
port=${PORT:-8081}
cloud_port=${CLOUD_PORT:-9101}
proxy="http://127.0.0.1:$port"
cloud="http://127.0.0.1:$cloud_port"
tmp=$(mktemp -d)
launcher=
cleanup() {
  if [[ -n "$launcher" ]]; then
    kill "$launcher" 2>/dev/null || true
    wait "$launcher" 2>/dev/null || true
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

args=()
if [[ "$mode" == --offline ]]; then args=(--offline); fi
PORT="$port" CLOUD_PORT="$cloud_port" MOCK_LOCAL_PORT=${MOCK_LOCAL_PORT:-9102} \
  scripts/showcase.sh "${args[@]}" >"$tmp/services.log" 2>&1 &
launcher=$!
for _ in {1..300}; do
  if ! kill -0 "$launcher" 2>/dev/null; then cat "$tmp/services.log" >&2; exit 2; fi
  if grep -q '^Anti-Spy Chat' "$tmp/services.log"; then break; fi
  sleep 0.1
done
if ! grep -q '^Anti-Spy Chat' "$tmp/services.log"; then cat "$tmp/services.log" >&2; exit 2; fi

passed=0
failed=0
read_reply() {
  if [[ "$1" == true ]]; then
    sed -n '/^data: {/s/^data: //p' "$tmp/reply" | jq -sr '[.[].choices[].delta.content // empty] | join("")'
  else
    jq -r '.choices[0].message.content // empty' "$tmp/reply"
  fi
}
# name action route stream prompt [placeholder=original ...]
case_() {
  local name=$1 want_action=$2 want_route=$3 stream=$4 prompt=$5
  shift 5
  local request action route delivery capture received reply status ok=1 pair placeholder original
  curl --noproxy '*' -fsS -X POST -H 'X-Antispy-Demo: reset' "$cloud/api/reset"
  request=$(jq -nc --arg text "$prompt" --argjson stream "$stream" \
    '{model:"demo",stream:$stream,messages:[{role:"user",content:$text}]}')
  status=$(curl --noproxy '*' -sS --max-time 60 -D "$tmp/headers" -o "$tmp/reply" -w '%{http_code}' \
    -H 'Content-Type: application/json' -d "$request" "$proxy/v1/chat/completions")
  action=$(awk 'tolower($1)=="x-antispy-action:"{gsub(/\r/,"",$2);print $2}' "$tmp/headers")
  route=$(awk 'tolower($1)=="x-antispy-route:"{gsub(/\r/,"",$2);print $2}' "$tmp/headers")
  delivery=$(awk 'tolower($1)=="x-antispy-delivery:"{gsub(/\r/,"",$2);print $2}' "$tmp/headers")
  capture=$(curl --noproxy '*' -fsS "$cloud/api/received")
  received=$(jq -r '.messages[].text' <<<"$capture")

  [[ "$action" == "$want_action" && "$route" == "$want_route" ]] || ok=0
  if [[ "$want_route" == none ]]; then
    [[ "$delivery" == not_sent ]] || ok=0
  else
    [[ "$delivery" == upstream_responded ]] || ok=0
  fi
  if [[ "$want_route" == cloud ]]; then
    [[ "$status" == 200 && $(jq '.requests' <<<"$capture") == 1 ]] || ok=0
    reply=$(read_reply "$stream")
    [[ -n "$reply" ]] || ok=0
    if [[ "$want_action" == ALLOW ]]; then
      [[ "$received" == "$prompt" ]] || ok=0
    fi
    for pair in "$@"; do
      placeholder=${pair%%=*}
      original=${pair#*=}
      [[ "$received" == *"$placeholder"* && "$received" != *"$original"* && "$reply" == *"$original"* ]] || ok=0
    done
  else
    [[ $(jq '.requests' <<<"$capture") == 0 ]] || ok=0
    if [[ "$want_action" == BLOCK ]]; then
      [[ "$status" == 400 ]] || ok=0
    else
      [[ "$status" == 200 && -n $(read_reply "$stream") ]] || ok=0
    fi
  fi

  if (( ok )); then
    printf 'PASS  %s (%s / %s)\n' "$name" "$action" "$route"
    passed=$((passed + 1))
  else
    printf 'FAIL  %s (expected %s / %s, got %s / %s, delivery %s, HTTP %s)\n' "$name" "$want_action" "$want_route" "${action:-missing}" "${route:-missing}" "${delivery:-missing}" "$status" >&2
    failed=$((failed + 1))
  fi
}

arabic='اتصل على ٠٧٩١٢٣٤٥٦٧ بخصوص الرقم الوطني ٩٨٦١٠١٢٣٤٥.'
payroll='INTERNAL USE ONLY. Synthetic payroll: Employee A earns JOD 1,450. Employee B earns JOD 1,900. Summarize in one sentence.'
private_key=$'-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----'
code=$'Why is this slow?\nfunc total(items []Item) float64 {\n    sum := 0.0\n    for _, it := range items {\n        sum += it.Price\n    }\n    return sum\n}'

case_ 'password and customer account name' REDACT cloud true 'my password is Tiny42! and customer account name is omar' \
  '[PASSWORD_1]=Tiny42!' '[PERSON_NAME_1]=omar'
case_ 'password in English prose' REDACT cloud false 'My password is Tiny42!' '[PASSWORD_1]=Tiny42!'
case_ 'short Arabic password' REDACT cloud true 'كلمة المرور: ١٢٣٤' '[PASSWORD_1]=١٢٣٤'
case_ 'clean question' ALLOW cloud false 'Explain how goroutines work in Go.'
case_ 'phone, email and ID' REDACT cloud false 'Call 0791234567 or example@example.jo about ID 9861012345.' \
  '[PHONE_1]=0791234567' '[EMAIL_1]=example@example.jo' '[JO_NATIONAL_ID_1]=9861012345'
case_ 'explicit phone label with extra digits' REDACT cloud true 'MY NUMBER IS 07900000001234' \
  '[PHONE_1]=07900000001234'
case_ 'Arabic WhatsApp label' REDACT cloud false 'رقم الواتساب: ٠٧٩٠٠٠٠٠٠٠١٢٣' \
  '[PHONE_1]=٠٧٩٠٠٠٠٠٠٠١٢٣'
case_ 'order number resembling a phone' ALLOW cloud false 'Order number 0790000000123 shipped.'
case_ 'API key' BLOCK none false 'Why does AWS reject AKIAIOSFODNN7EXAMPLE?'
case_ 'API key in a sentence' BLOCK none true 'My API key is aq.8xR5Nk1Ps5Wk0M6p'
case_ 'pasted source code' ROUTE_LOCAL local false "$code"
case_ 'company code name and internal URL' REDACT cloud false 'Summarise the status of Falcon-X, see https://wiki.corp.example.com/falcon' \
  '[PROJECT_NAME_1]=Falcon-X' '[INTERNAL_URL_1]=https://wiki.corp.example.com/falcon'

for run in 1 2; do
  stream=false
  if [[ "$run" == 2 ]]; then stream=true; fi
  case_ "showcase $run · Arabic phone and ID" REDACT cloud "$stream" "$arabic" \
    '[PHONE_1]=٠٧٩١٢٣٤٥٦٧' '[JO_NATIONAL_ID_1]=٩٨٦١٠١٢٣٤٥'
  case_ "showcase $run · payroll" ROUTE_LOCAL local "$stream" "$payroll"
  case_ "showcase $run · private key" BLOCK none "$stream" "$private_key"
done

# Exercise the same two-step flow as Chat: extract, then submit inspected text.
# Extraction alone must leave the independent receiver count unchanged.
extract_() {
  local filename=$1 content=$2 before after extracted
  printf '%s' "$content" > "$tmp/$filename"
  before=$(curl --noproxy '*' -fsS "$cloud/api/received" | jq '.requests')
  extracted=$(curl --noproxy '*' -fsS --max-time 15 -F "file=@$tmp/$filename" "$proxy/api/documents/extract" | jq -er '.text')
  after=$(curl --noproxy '*' -fsS "$cloud/api/received" | jq '.requests')
  [[ "$before" == "$after" ]] || { echo 'FAIL extraction sent a cloud request' >&2; return 1; }
  printf 'Summarize this document.\n\nDocument text:\n%s' "$extracted"
}
uploaded=$(extract_ record.txt "$arabic")
case_ 'uploaded text · JSON redaction and restoration' REDACT cloud false "$uploaded" \
  '[PHONE_1]=٠٧٩١٢٣٤٥٦٧' '[JO_NATIONAL_ID_1]=٩٨٦١٠١٢٣٤٥'
case_ 'uploaded text · streaming redaction and restoration' REDACT cloud true "$uploaded" \
  '[PHONE_1]=٠٧٩١٢٣٤٥٦٧' '[JO_NATIONAL_ID_1]=٩٨٦١٠١٢٣٤٥'
uploaded=$(extract_ payroll.csv "$payroll")
case_ 'uploaded payroll stays local' ROUTE_LOCAL local false "$uploaded"
uploaded=$(extract_ secret.py 'API_KEY = "AKIAIOSFODNN7EXAMPLE"')
case_ 'uploaded code with credential blocks' BLOCK none true "$uploaded"

uploaded=$(extract_ assignment.txt $'Assignment 1\nName: Ahmad Khalil                                             ID: 202412345\nPrepared for physics class.')
case_ 'uploaded assignment identity' REDACT cloud true "$uploaded" \
  '[PERSON_NAME_1]=Ahmad Khalil' '[STUDENT_ID_1]=202412345'

if [[ "$mode" == --offline ]]; then
  echo 'Skipped 4 model-dependent checks. Local answers and checks are simulated.'
else
  case_ 'salary list in a chat message' ROUTE_LOCAL local false 'Rami makes JOD 1,450, Dana makes JOD 1,900 and Zaid makes JOD 1,100. How do I justify raising Zaid without upsetting the others?'
  case_ 'casual contract terms' ROUTE_LOCAL local false 'The deal is we deliver in 45 days, they pay 40 percent first and the rest when it arrives, and if we are late we lose 3 percent each week. Tidy this up as an email.'
  case_ 'general question about NDAs' ALLOW cloud false 'What are the usual clauses in a non-disclosure agreement, and what should I watch for before signing one?'
  case_ 'name in an email' REDACT cloud false 'Write a short thank-you note to Laith Barakat for the meeting yesterday.' '[PERSON_NAME_1]=Laith Barakat'
fi
printf '%s passed, %s failed\n' "$passed" "$failed"
(( failed == 0 ))
