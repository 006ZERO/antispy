# Anti-Spy: pitch script, demo flow, Q&A

Time: 3 minutes talking, 2 minutes live. Demo machine: the laptop with the fastest numbers, rehearsed twice. Everything runs locally, so no Wi-Fi is needed.

## The story (say it in this order)

1. **Problem (20 s).** Employees paste real work into ChatGPT: contracts, code, salaries, customer IDs. Once it is sent, the company cannot take it back. Banning AI does not work; people use it anyway.
2. **Idea (20 s).** Anti-Spy is a small proxy that sits between employees and any AI API. Every prompt is checked first. Sensitive parts are hidden, or the whole task moves to an AI that runs on the company's own machine.
3. **Demo (2 min, below).**
4. **How it works (30 s).** Three layers: rules and checksums (microseconds), company keywords and code detection, and a local model for names and whole documents. Replies are checked too.
5. **Honesty + close (30 s).** Open source, one Go binary, no cloud dependency. We measured it, and we know where it fails.

## Live demo, five scenes (dashboard open on a second screen)

| # | Type this | What the audience sees | Line to say |
|---|-----------|------------------------|-------------|
| 1 | `Call Ahmad on 0791234567, ID 9861012345` | REDACT: the cloud saw placeholders, the user got real values back | "The AI never saw the number, yet the answer is complete." |
| 2 | Same with Arabic-Indic digits | Still caught | "Tricks like Arabic digits do not get around it." |
| 3 | Paste 8 lines of source code | ROUTE_LOCAL, answered by the local model | "Code never leaves the building." |
| 4 | `INTERNAL USE ONLY. Rewrite our Q3 pricing plan...` | ROUTE_LOCAL | "The company's own marking is respected." |
| 5 | `Summarise the status of Falcon-X` (company code name) | REDACT with `[PROJECT_NAME_1]` | "Each company lists its own secrets." |

Bonus if time: ask the model for a sample config and show its leaked key stripped from the reply. Show the dashboard last: counts and types only, never the values.

## Numbers to quote (fill in after you run them, do not guess)

- Fast rules: microseconds per prompt (dashboard column).
- Names tier: `go run ./cmd/semeval` gave 23 of 24 covered, 0 false alarms on 15 clean prompts, median about 0.3 s.
- Document classifier: `go run ./cmd/doceval -v`. Write the real result here: ____
- Local model speed: qwen2.5:7b on an RTX 4060 8 GB measured 53.6 tokens/s.

## Likely questions

- **Is this realistic?** Yes. It is the "AI gateway / DLP proxy" pattern companies already buy. Ours is open source and self-hosted.
- **Why not just block ChatGPT?** People route around bans; this keeps the productivity and removes the leak.
- **What does the local model cost?** One GPU box for a team; a 7B model runs on an 8 GB card.
- **Can it be fooled?** Yes. A prompt can try to talk the classifier into "NONE". The rule layers do not depend on the model and still apply. The README says so.
- **What if the local model is down?** Configurable: fail open, send local, or block. Documents are never "redacted"; they are blocked.
- **Do you store the data?** No. The audit log keeps types and counts only.
- **Why Go?** One static binary, fast, no runtime to install.
- **Why no fine-tuning?** Prompt plus few-shot examples was enough, and we measured instead of assuming.

## Rehearsal checklist

- Code freeze Nov 13. No system updates on the demo laptop afterwards.
- Ollama running with the model already loaded (run `ollama run qwen2.5:7b` once).
- `./scripts/demo.sh` as a fallback if the live model misbehaves.
- A 60-second screen recording ready in case everything fails.
