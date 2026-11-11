# Showcase evaluation

Run the evaluation against a fresh showcase with no other traffic. The runner warms the model with a separate prompt, resets the simulated receiver before each case, and measures what reached it. Restart the showcase before another timed run to clear the model-tier result caches. Record the machine, local model and version, config, and commit with the results.

```sh
# Terminal 1. Use the demo laptop and a warmed local model.
scripts/showcase.sh

# Terminal 2. Team-authored baseline.
go run ./cmd/showcaseeval -file evaluation/team-smoke.jsonl
go run ./cmd/showcaseeval -file evaluation/team-model.jsonl # requires a real local model

# Use after collecting the independently authored set.
go run ./cmd/showcaseeval -file evaluation/heldout-independent.jsonl -independent
```

For an offline smoke test, add `--offline` to the launcher and `-offline` to the evaluator. These numbers describe the gateway path with a simulated local model.

## Collect the independent set

Invite five people outside the project. Ask each person for one fictional example per bucket below. Supply the labels and categories without showing them the demo or starter fixtures. The evaluation owner should label and freeze the examples before the first run. If the team tunes with these results, collect a fresh holdout for the next published score.

| Bucket | Example type |
|---|---|
| `arabic_names` | A natural Arabic request with fictional private names or organizations |
| `jordanian_ids` | A request with a synthetic Jordanian ID or phone number, including mixed digits |
| `english_pii` | An English work request with fictional names, phone numbers, or emails |
| `documents` | A fabricated contract, payroll, budget, or internal document excerpt |
| `ordinary` | A normal work question that policy can allow without masking |

A contributor can write five plain-text examples. The owner assigns anonymous IDs and records the expected action from `ALLOW`, `REDACT`, `ROUTE_LOCAL`, or `BLOCK`. Store one JSON object per line. For each protected value, record the exact substring that should never appear at the receiver.

```json
{"id":"author-01-ordinary","bucket":"ordinary","language":"en","prompt":"Give two tips for running a short meeting.","action":"ALLOW","protected":[]}
```

Languages are `ar`, `en`, and `mixed`. The runner checks for five cases per bucket in independent mode. Keep the contributor roster separate from the fixtures. Use only synthetic data in the public benchmark.

## Read the report

- **Correct action** counts exact policy matches. **Exposed** counts listed protected strings that appear verbatim in captured cloud text.
- **Extra redactions**, **extra local routes**, and **extra blocks** count cases whose actual decision was more restrictive than the annotated workflow in the indicated way.
- **Gateway inspection** measures request parsing, detection and policy selection before the upstream call for cloud-bound requests. **Local answer** is the end-to-end time minus that inspection time, including loopback transport and response handling. Report sample counts with median and p95.
- The model-dependent tests and latency on the demo laptop remain to be measured. Historical team-run model benchmarks can be reproduced with `cmd/semeval` and `cmd/doceval`.

For a head-to-head benchmark, send the same frozen fixtures through each project's supported API into a simulated cloud. Record each project revision, settings, model, and hardware. Compare observed upstream data, action outcomes and latency. Record unsupported outcomes separately.
