# Company pilot setup

Start with one approved text workflow and synthetic data. Test the workflow with the simulated receiver before changing the cloud URL to a provider. Use a dedicated gateway process for each pilot organization.

1. Copy `config.pilot.example.json` to a local config and select the approved provider and local model. Keep both the gateway and Ollama on loopback. The default pilot config permits text Chat Completions and applies strict checking before cloud forwarding. Its local names tier requires a server that supports JSON-schema response formatting, such as Ollama.
2. Provision two distinct random secrets through the service manager as `ANTISPY_CLIENT_TOKEN` and `ANTISPY_OPERATOR_TOKEN`. Start the Go binary with the local config. Use the operator secret with HTTP Basic username `operator` for the dashboard and chat UI. In the chat UI, fill in the client token when sending a request.
3. Terminate HTTPS at an organization-managed reverse proxy and forward to the loopback listener. Use the TLS URL in clients. Preserve `Authorization` and `X-Antispy-Client-Token` for Chat Completions. Disable request body and sensitive header logging, preserve streaming responses, and restrict access to the organization. Keep network and upstream timeouts aligned with the selected model.
4. Use `X-Antispy-Client-Token` for Anti-Spy access and the provider's usual `Authorization` header for provider credentials. `/healthz` reports basic process health. A live readiness check should also verify the local model and approved provider are reachable.
5. Start with four concurrent requests and a 256 KiB request size limit. An overloaded gateway returns HTTP 429 with `Retry-After`. The pilot keeps the last 200 metadata events in memory. Tune `audit_recent_limit` for the pilot and leave `audit_file` empty to keep retention bounded. Aggregate counters last for the process lifetime or until reset.
6. Verify cloud payloads in the synthetic staging environment, inspect aggregate decisions during the pilot, and retain the previous tested binary and config. To roll back, restart with that pair and confirm a clean request and a protected request behave as expected.

For Docker Compose, follow the [token setup in the README](../README.md#run-it). Compose publishes the gateway on host loopback. Point the HTTPS reverse proxy at that host port, pass both client and operator authentication headers as applicable, and disable buffering for event streams.

## Text chat API

`POST /v1/chat/completions` accepts a model identifier, string-content messages with role `system`, `developer`, `user`, or `assistant`, and the optional fields `stream`, `max_tokens`, `max_completion_tokens`, `temperature`, and `top_p`. The gateway rejects attachments, tools, and unsupported fields before forwarding. It also refuses upstream redirects and rejects unsupported fields in model replies. If a stream fails after text has arrived, clients receive a JSON `error` event followed by `[DONE]`.

With `strict_text` enabled, detected documents and text segments exceeding 6,000 UTF-8 bytes stay on the configured local route. If required checks fail, the gateway blocks cloud forwarding. Classifier decisions remain probabilistic.

Chat's paperclip uploads one file to `POST /api/documents/extract` using multipart field `file`. This operator endpoint extracts text locally without calling a model. The user reviews the extracted text before Chat sends it as ordinary message content to `/v1/chat/completions`. Raw attachment fields remain unsupported in the Chat Completions API. PDF extraction requires Poppler on the server (included in the Docker images); DOCX and UTF-8 text/code extraction use the Go core. Uploaded files are limited to 2 MiB, extracted text to 256 KiB, and the pilot's lower HTTP limit still applies to both upload and subsequent JSON chat requests. PDF images and embedded objects are not inspected. See the [attachment workflow and limits](../README.md#attach-documents-in-chat).

## Pilot exit

For each pilot, record install time, cases sent to the wrong route, protected values observed in the approved staging receiver, unnecessary restrictions, and response latency. Verify rollback with the operator. Use the most frequent blocker to choose the next integration. Publish only synthetic fixtures and approved aggregate results.

## Client compatibility

| Client path | Verification |
|---|---|
| Anti-Spy browser chat | Streaming and final route labels exercised in the offline showcase |
| curl against `POST /v1/chat/completions` | Streaming and non-streaming tested against captured upstream text |
| SDK or IDE with an OpenAI-compatible custom base URL | Requires support for the strict text request shape and the separate client access header |

For an authenticated pilot, set `BASE_URL` to the TLS endpoint and load both secrets from your local environment before running a supported API request:

```sh
curl --fail-with-body "$BASE_URL/v1/chat/completions" \
  -H "Authorization: Bearer $PROVIDER_API_KEY" \
  -H "X-Antispy-Client-Token: $ANTISPY_CLIENT_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"model":"YOUR_APPROVED_MODEL","messages":[{"role":"user","content":"Suggest a short meeting agenda."}]}'
```
