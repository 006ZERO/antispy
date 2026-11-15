# Anti-Spy competition runbook

## Demo setup

Run `scripts/showcase.sh` on the demo laptop with Ollama and `qwen2.5:7b` ready. Keep two browser windows visible side by side.

- Left window: [Anti-Spy Chat](http://127.0.0.1:8080/chat).
- Right window: [Simulated cloud](http://127.0.0.1:9001/).
- Keep the [dashboard](http://127.0.0.1:8080/) in a spare tab.
- Reset the receiver and dashboard immediately before the demo. Use the three numbered chat presets.
- Open the 60-second offline recording from local storage. Switch to it if the live flow stalls for 10 seconds. The video labels the local model as simulated.

## 90-second walkthrough

| Time | Show | Say |
|---|---|---|
| 0–15 s | The two windows and empty receiver | “Work prompts can contain phone numbers, IDs, or company documents. Anti-Spy checks the request before it reaches the AI provider. This window shows what our simulated provider actually received.” |
| 15–40 s | Send **Arabic phone and ID** | “The cloud received placeholders. The chat put the original Arabic-Indic digits back in the reply.” |
| 40–65 s | Send **Payroll** | “Company policy kept this marked payroll excerpt on the laptop. The cloud receiver still shows one request.” |
| 65–80 s | Send **Private key fixture** | “Policy blocked the synthetic key. The receiver count stayed the same.” |
| 80–90 s | Show the aggregate dashboard | “The dashboard records detection types, actions, routes and timing. It keeps prompt values out of the audit trail.” |

Use **Clean question** and **Company code name** as Q&A examples. For a recovery example, send the **API key fixture**, then click **Edit and retry**. Show the placeholder in the editor and point out that the receiver count stays flat until you press **Send**. With `scripts/showcase.sh --offline`, label both models as simulated.

## Private file comparison

Open **File analysis** beside the simulated receiver and reset the receiver. Click **Try sample comparison**. Show the net increase of 700.000 and how Engineering contributed 850.000 of the change while Support decreased by 250.000. Open Engineering’s source rows and show that the receiver count is still zero.

For Q&A, select Engineering and review the draft. It uses the label **Department 1** and the two totals. **Open draft in chat** prepares the editor, and **Send** applies the normal policy. In **Policy sandbox**, load the synthetic samples to compare the current phone rule with a proposed block.

## Results and Q&A

- **What has been tested?** All 11 offline end-to-end checks passed, including two runs of the showcase. The six-case team smoke set exposed 0 of 7 listed protected values at the receiver. The two Arabic or mixed-digit cases exposed 0 of 3. The local model was simulated in these runs.
- **Can it miss data?** Yes. Model classifications can be wrong even when the response format is valid. Public documents can also be routed locally. Strict mode blocks failures to complete required checks and keeps segments over 6,000 UTF-8 bytes local.
- **What happens if Ollama is down?** A request needing detection or local generation stays away from the cloud in strict mode. The chat shows the error.
- **How do companies use it?** A supported Chat Completions client points at the self-hosted gateway. Local routing and detection use Ollama or a compatible local server. The pilot config adds separate operator and client credentials, limits, and bounded in-memory event retention.
- **How does it compare with other tools?** PasteGuard also supports masking and local routing. Show Anti-Spy’s Jordanian examples and the captured payload. A fair head-to-head benchmark uses the same fixtures, hardware, and documented policy settings.

## Release and rehearsal

- **Demo owner** runs the two-window setup and checks the screen layout. **Gateway owner** runs `go test -race ./...` and `scripts/e2e.sh` with Ollama on the demo laptop. **Evaluation owner** collects and freezes the outside-authored fixtures. **Pitch owner** confirms timing, rubric and display setup with organizers.
- Run two timed rehearsals with outside viewers. Ask each viewer which values were hidden, which document stayed local and which request was blocked. Note any confusion and rehearse the revised explanation.
- Test the live setup and local video on the primary and backup machines with Wi-Fi disabled. Warm the real model with a short chat request, then reset the counters.
- The updated deck uses verified offline results. Replace them with real-model results once measured and label each dataset by its authorship. Add the GitHub URL only after a signed-out browser can open it.
- Keep a passing build available. Rerun the affected checks and all three demo scenes after any last-minute change.
