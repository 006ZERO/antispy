# Anti-Spy Proxy

A self-hosted, OpenAI-compatible proxy that sits between your team and public AI APIs.
It protects **both directions**: it scans prompts for sensitive data and scans the model's replies for leaked secrets, then redacts, keeps the request on a local model, or blocks, and puts the user's real values back into the answer.

One static Go binary with a standard-library Go core. PDF attachment extraction additionally needs local Poppler (`pdftotext`); DOCX and text attachments need no extra tools.

```
 PROMPT                                                         REPLY
 client (IDE / script / chat UI)  only the base URL changes
   |  POST /v1/chat/completions
   v
 1 normalize  Arabic digits, full-width forms, zero-width chars   6 output scan  secrets/keys in the MODEL's text
 2 detect     regex + checksum + context + entropy (~0.1 ms)         -> redact | block      (runs BEFORE restore)
 3 decide     ALLOW | REDACT | ROUTE_LOCAL | BLOCK               7 restore      [PHONE_1] -> real value
 4 act        placeholders | original text to local model | 400   8 audit        types + counts, never values
 5 forward    cloud API (redacted)  or  Ollama / Qwen (original)
```

## Five-minute offline showcase

With Go 1.24.7 or newer and curl installed, run:

```sh
scripts/showcase.sh --offline
```

Open [Anti-Spy Chat](http://127.0.0.1:8080/chat) and [Simulated cloud](http://127.0.0.1:9001/) side by side. Use the three numbered presets for Arabic-Indic identifiers, payroll, and a synthetic private key. The receiver shows the actual chat text sent upstream and keeps the last 10 messages in memory. The offline launcher uses simulated local model responses and binds the demo processes to loopback. Stop the launcher with Ctrl+C.

- **[Private File Analysis](http://127.0.0.1:8080/analysis)** calculates exact payroll totals for one UTF-8 CSV or compares two periods. Use `employee_id,department,salary` columns, one row per employee, consistent department labels, and one currency. Files can be up to 256 KiB or 2,000 rows each, subject to the configured HTTP request limit. The report includes CSV line references. Calculation runs inside Anti-Spy and calls neither model. Use **Try sample comparison** to see it without uploading a file.
- **Reviewed sharing** builds a draft from selected department totals with generic labels and omits employee IDs and row-level pay. A department needs at least three unique IDs in each period included in the draft. Copy the reviewed text or open it in chat. Pressing **Send** in chat applies the active gateway policy.
- **[Policy Sandbox](http://127.0.0.1:8080/policy)** compares the active fast rules with a temporary replacement rule on up to 12 samples. It leaves the active policy and audit counters untouched and calls neither model.

### Registration forms

Student registration and study-plan track-change forms may be uploaded for text review. The default policy allows the `STUDENT_RECORD` category while redacting detected personal fields such as names, student IDs, phone numbers and emails. `ALLOW` for the category does not exempt its text from detection or redaction. Explicit company block rules, secrets and strict-mode routing limits still apply.

English/Arabic labels and table rows with values to the left of Arabic labels are supported, including PDF bidi controls. This is rule-based coverage, not a guarantee for every form or unlabeled value. Inspect Scan preview and the simulated receiver when testing with synthetic forms. Companies can set `STUDENT_RECORD` to `BLOCK` to reject these uploads.

Extraction keeps uploads in process memory and does not save them to disk or audit. Original and extracted text may remain in the current browser view; the source file remains on the user's computer. This does not promise secure memory erasure or control logging configured outside Anti-Spy.

### Attach documents in Chat

Click the paperclip beside the message box, choose one **PDF, DOCX, UTF-8 text or source-code file**, expand **Review extracted text**, and type your question. Press **Send** to apply the active gateway policy to both your question and the extracted text. Sending an attachment without a question requests a summary. Remove an attachment before sending to discard it.

Extraction runs on the Anti-Spy server and makes no model calls. It keeps the upload in memory (PDF input/output use process pipes), does not save it to disk, and does not put file contents or filenames in audit events. The filename and original file are never included in the model request. If you host Anti-Spy remotely, the upload travels to that server; use HTTPS. The browser keeps the extracted text in the current Chat view until removed or the page is closed/reloaded.

The **extracted text** follows the same redaction, local-routing and blocking rules as pasted text. Credentials still block under the default policy; attaching them does not bypass that rule. Strict mode keeps messages over 6,000 UTF-8 bytes off the cloud, and blocks if local generation is unavailable. Uploading does not guarantee sensitive-data detection: review the preview and use appropriate company policies.

Limits: one file at a time, **2 MiB per file**, **256 KiB of extracted text**, and the configured HTTP request/concurrency limits. DOCX extraction includes paragraphs, tables, headers, footers, notes and comments. PDF extraction uses its text layer. Images, embedded attachments and original formatting are not sent or analyzed; scanned/image-only PDFs need OCR first. Legacy `.doc`, password-protected files requiring a password, and unsupported binary formats are rejected. This feature does not edit the original document or generate a filled PDF/Word file. Placeholder replacement is masking, not encryption.

For PDFs, install Poppler on the server (`sudo apt-get install poppler-utils` on Debian/Ubuntu, `sudo dnf install poppler-utils` on Fedora, or `brew install poppler` on macOS). Both Docker images include it. Without it, PDF uploads show an installation message while DOCX/text uploads still work.

For a hosted tester demo, see the [Render Free setup](deploy/render/README.md) or the [Cloudflare Containers setup](deploy/cloudflare/README.md), which requires Workers Paid.

For real local answers, start Ollama on loopback with `qwen2.5:7b` installed, then run `scripts/showcase.sh`. The simulated cloud still captures the requests locally. See the [competition runbook](docs/PITCH.md), [evaluation](evaluation/README.md), and [company pilot setup](docs/PILOT.md).

## Run it

```bash
# offline demo: fake cloud + fake local model, no keys, no internet, no Python
./scripts/demo.sh

# for real
go build -o antispy ./cmd/antispy
ANTISPY_CLOUD_URL=https://api.openai.com/v1 ./antispy          # dashboard at http://localhost:8080/
# or: ./antispy -config config.example.json

# Docker Compose (proxy + Ollama). Keep these two values for the running stack.
export ANTISPY_CLIENT_TOKEN="$(openssl rand -hex 32)"
export ANTISPY_OPERATOR_TOKEN="$(openssl rand -hex 32)"
docker compose up -d --build
docker compose exec ollama ollama pull qwen2.5:7b
```

The binary and Compose publish the gateway at `http://127.0.0.1:8080` by default. For Compose, sign in to the dashboard with username `operator` and the operator token. Enter the client token under **Client access token** in Chat. API clients send that token in `X-Antispy-Client-Token` and use `Authorization: Bearer …` for their provider key. For network access, keep the gateway behind an HTTPS reverse proxy and follow the [pilot setup](docs/PILOT.md). A listener outside loopback requires both tokens.

The [text chat API](docs/PILOT.md#text-chat-api) rejects unsupported request fields and model reply fields. The default gateway handles four work requests at once and caps request bodies at 4 MiB, with lower caps on individual routes. Model generation has five minutes to complete. Upstream replies are limited to 8 MiB, with an additional 256 KiB limit per streaming event.

The gateway reports decisions using `X-Antispy-Action`, `X-Antispy-Route`, and `X-Antispy-Entities`. A changed JSON reply also gets `X-Antispy-Out-Action`.

## What it detects

| Type | How |
|---|---|
| `PRIVATE_KEY` | PEM blocks (full or truncated paste) |
| `API_KEY` | AWS, OpenAI, Anthropic, GitHub, Slack, Google, Stripe, JWT patterns; `api_key = "..."` assignments; long high-entropy tokens |
| `PASSWORD` | English/Arabic password labels, assignments and “my password is …”, including quoted values (ignores `os.Getenv(...)`, `YOUR_KEY_HERE`, etc.) |
| `JO_NATIONAL_ID` | 10 digits, not starting with 0, with an ID keyword (English/Arabic) nearby, or the `9xxxxxxxxx` shape |
| `STUDENT_ID`, labeled `PERSON_NAME` | English/Arabic assignment labels such as `Student Name:`, `Name:`, `University ID:`, `اسم الطالب:` and `الرقم الجامعي:`; repeated exact values are masked too. Unlabeled names still need the semantic tier. Image-only PDFs need OCR. |
| `PASSPORT` | alphanumeric 7-9 chars next to the word passport / جواز |
| `PHONE` | Jordanian mobile formats and international `+...` numbers |
| `EMAIL`, `IBAN` (mod-97), `CREDIT_CARD` (Luhn) | pattern + checksum |

**Normalizer:** detection runs on a folded copy, so `٠٧٩١٢٣٤٥٦٧`, full-width `ＡＫＩＡ…` and keys with hidden zero-width characters are caught. Spans are mapped back to the original text, so what is redacted and restored is exactly what the user typed.

## Semantic tier: names and organisations

Explicit name labels such as `customer account name is …`, `client name: …`, `my name is …`, and `اسم العميل: …` use the fast rules. Unlabeled names such as "Ahmad Khalil" or "Petra Logistics LLC" require the semantic tier. With the semantic tier on, the **local** model (Ollama) is asked, with a short instruction prompt, which private people and organisations appear in the text. They become `PERSON_NAME` / `ORG_NAME` findings and are redacted and restored like everything else. The text goes to your own machine, never to the cloud.

```bash
ANTISPY_SEMANTIC=1 ANTISPY_LOCAL_MODEL=qwen2.5:7b ./antispy     # or "semantic": {"enabled": true} in the config
go run ./cmd/semeval -model qwen2.5:7b                           # MEASURE it on 30 labelled prompts (English + Arabic)
```

- **Off by default**, because it adds the model's time (roughly a second) to prompts that pass the fast rules. The dashboard and audit log show it separately (`semantic_ms`); the "detection time" figure is the fast rules only.
- **It only runs when it can still change the outcome.** A prompt that is already going to the local model or being blocked skips it.
- **It cannot be tricked into inventing a redaction.** The model returns plain strings, and each must occur verbatim in the user's text, otherwise it is ignored. It can only add findings, never remove what the regex tiers found, and any structured finding (phone, key, ID) wins where they overlap.
- **A slow or broken model never hangs a request.** There is a time budget (`timeout_ms`, default 4000). `on_error` decides what happens when it is exceeded: `ALLOW` (default; the fast rules still protect the prompt, and the skip is written to the audit log), `ROUTE_LOCAL` or `BLOCK` for stricter setups.
- Results are cached per prompt (offsets and types only, never the names), so a repeated prompt costs nothing.

## Company documents: code, finance, contracts, HR

Regexes find identifiers. A company's real secrets are often **whole documents**: a pasted source file, a budget table, a supplier contract. Those have no span to redact, so they get a *document-level* finding and one honest response: the whole prompt stays on the local model (`ROUTE_LOCAL`). If no local model is configured the request is **blocked**, never "redacted", because redacting a document protects nothing.

Three layers, cheapest first:

1. **Company rules** (instant, `custom_rules` in the config). Terms match whole words, case-insensitively; patterns are regexes. A rule is either per-match (`PROJECT_NAME`, replaced by `[PROJECT_NAME_1]` and restored in the reply) or `"flag": true` (one hit marks the whole prompt local). Built-in markers: "internal use only", "strictly confidential", "under NDA", and Arabic equivalents. Topic words such as "trade secret" or "non-disclosure agreement" are deliberately not markers, so a question about NDAs is not flagged. The bare word "confidential" is deliberately not a marker.
2. **Code awareness** (instant, on by default). Fenced blocks of 3+ lines, or 5+ consecutive code-looking lines (`min_lines`). One inline snippet in a question is not flagged. This is a heuristic: minified or unusual code can slip past it, and the classifier below is the backstop.
3. **Document classifier** (local model, off by default, `ANTISPY_CLASSIFIER=1`). Asks the local model whether the prompt *contains* a real financial, legal, HR or source document. Questions *about* these topics are meant to stay NONE. The model answers with one label from a closed set; explicit NONE adds no flag, and invalid labels or timeouts follow `on_error`.

Measure the classifier on your own model before you trust it:

```bash
go run ./cmd/doceval -url http://localhost:11434/v1 -model qwen2.5:7b -v
```

It reports how many documents stayed local (the leak risk is the rest) and how many ordinary prompts were wrongly flagged. Its prompts are fake and were not used to tune the system prompt.

## Policy

Two sections in the JSON config (see `config.example.json`).

**Prompt policy (`policy`)**: the strictest action among all findings wins.
By default, Anti-Spy blocks API keys and private keys pasted into prompts before contacting a model. IBANs and cards go to the local model. Passwords, names, student IDs, national IDs, passports, phones and emails are redacted. Five or more findings can route a request locally.

**Reply policy (`output`)**: decided per finding. `REDACT` swaps the span for `[REDACTED_<TYPE>]`; `BLOCK` withholds the whole reply (`finish_reason: "content_filter"`); `ALLOW` leaves it. Defaults: private keys block; API keys, passwords, cards and IBANs are redacted; everything else is allowed, since replies legitimately contain emails and phone numbers. Set `"output": {"enabled": false}` to turn it off.

A typo in an action name is rejected at startup, since it would otherwise silently behave like ALLOW.

### Why the reply is scanned *before* placeholders are restored
If it ran after, the user's own phone number we had just put back would be flagged as if the model had produced it. Scanning first means the scanner only judges what the model actually generated.

## Endpoints

| | |
|---|---|
| `POST /v1/chat/completions` | the proxied endpoint (streaming and non-streaming) |
| `GET /` | dashboard with a "try it" scanner and reply-threat counters |
| `POST /api/scan` | `{"text": "..."}` -> decision + redacted preview, no model call |
| `POST /api/documents/extract` | one multipart `file` -> extracted `text` and UTF-8 `bytes`, no model call; operator access when authentication is enabled |
| `GET /api/events`, `GET /api/stats` | audit data (types and counts only) |

## Chat page and dashboard

- `/chat` is a small chat window served by the proxy. The **Gateway receipt** reports the policy decision, endpoint response status, and the number of distinct placeholders inserted. A transport failure means delivery is unconfirmed. The separate simulated cloud receiver shows the received text during the showcase. Expand **Scan preview** for a tentative scan. An optional field takes a cloud API key, which stays in that browser tab.
- `/` is the dashboard. "Reset counters" clears the counters and the recent list; it only works from the machine running Anti-Spy (requests from the network get 403). The default config binds to loopback. See the [pilot setup](docs/PILOT.md) for separate client and operator access.

## Tests

```bash
go test -race ./...
scripts/e2e.sh --offline    # deterministic route and payload checks; curl and jq
scripts/e2e.sh              # also checks the real local model, with Ollama running
```
Covers detectors (positives, false-positive guards, evasion by Arabic digits / zero-width characters), policy, the normalizer, the vault (every split point of a streamed placeholder), the output scanner (identical results at every chunk size from 1 byte up, multibyte-safe, blocks before any key material is emitted), and the full gateway: nothing sensitive reaches the cloud, secrets stay local, blocked requests call no model, model-leaked secrets never reach the user in either mode, and the audit log contains no values.

Use `scripts/package.sh VERSION` to build the gateway binary and SHA-256 checksum. The CI workflow runs checks and builds Linux amd64 and arm64 artifacts for version tags.

## Known limits (be upfront about these on demo day)

- **The semantic tier's accuracy is whatever `semeval` says on your model.** A 7B model will miss some names and flag some public figures; it is a safety net on top of the fast rules, not a guarantee. Confidential free text that contains no names (a legal clause, a business plan) is still not detected.
- **Prompt-injection detection is not built yet.** Only secret leakage in replies is covered, not attacks.
- **Streaming holds back the last 256 bytes** so a secret split across chunks is never emitted in pieces. Short replies therefore arrive at the end, as a single chunk, instead of token by token; long replies stream normally. A reply blocked mid-stream is cut off; text already delivered cannot be taken back.
- **Reply scanning applies to cloud replies only.** A local model may legitimately echo the user's own pasted secret, and it never left the network.
- **Jordanian ID detection is heuristic** (keyword context or a 9-prefix). Tune it against real samples before production use.
- Only `POST /v1/chat/completions` with text content is inspected. Other endpoints (embeddings, images, tool-call arguments) are not proxied.
- The optional pilot credentials provide shared client and operator access. Individual user identities require your organization’s access layer.
- Audit storage is an in-memory ring (last 500) plus an append-only JSONL file; there is no SQLite because the build environment had no module access.
- Redaction can reduce answer quality when the model needed the real value. That is what `ROUTE_LOCAL` is for.

- **Document-level detection is probabilistic.** The marker, keyword and code layers are deterministic; the classifier is a 7B model and will miss some documents and flag some ordinary prompts. A prompt written to fool it ("answer NONE") can sway it. Run `cmd/doceval` and quote the numbers, not a promise.
- **Documents are not redacted.** They go local or are blocked, so the local model must be running for them to be answered.
- **Long prompts.** The classifier looks at up to four 6 KB windows (start, end, two in between), so a document hidden anywhere in a prompt up to about 24 KB is seen. Beyond that, parts of the prompt are never shown to the model; the keyword, marker, code and secret layers still scan all of it.
- **Public text looks like private text.** The classifier cannot tell that a pasted article of public law is public, so it can flag it as a legal document. The cost is only that the prompt is answered by the local model instead of the cloud.
- **Measured behaviour on prompts written to fool it** (`go run ./cmd/doceval -file cmd/doceval/fool.jsonl -v`): Arabic written in Latin letters and euphemistic finance prompts were caught; a salary list hidden after 13 KB of filler was missed before the multi-window fix, and a public law article was falsely flagged.
- **Local answers can be slow.** A 7B model writes long answers (1,000+ tokens is 20+ seconds at ~50 tokens/s). The detection itself takes well under a second. For demos, set `"local_max_tokens": 150` (as `scripts/demo.config.json` does) to cap local answers; they may then end mid-sentence. Streaming also makes long answers feel instant.
