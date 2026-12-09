# Sentinel AI

**Windows security events in, explained and prioritized incidents out.**
Sentinel AI reads the Windows Security log, groups related events into incidents with rule-based
detection (MITRE ATT&CK mapped), and uses a local LLM (Ollama) to explain each incident. The model's
output is validated, fact-checked and can never lower an incident's severity. Everything runs locally and free.

![Sentinel AI dashboard](docs/dashboard.png)

## Why it exists
A SOC analyst sees hundreds of raw alerts. 14 failed logons followed by a success is one incident, not 15 alerts,
and it needs an explanation an analyst can trust. Sentinel AI does the grouping with deterministic rules, and uses the
LLM only for explanation, with safeguards for the ways small models go wrong.

## Architecture
```mermaid
flowchart LR
    W["Windows Security log"] --> C["Collector: EvtQuery and XML parser"]
    C --> P["Pipeline: store, dedupe, resume by RecordNumber"]
    P --> D["Detection rules: brute force, spraying, log cleared"]
    D --> DB[("SQLite: events and incidents")]
    DB --> A["AI agent: tools, Ollama, validation"]
    A --> DB
    DB --> API["FastAPI"]
    API --> UI["React dashboard"]
```

## What is in the box
- **Collector** reads the Security log incrementally and survives restarts (resumes from the last `RecordNumber`).
- **Detection** groups events into incidents: brute force, password spraying, brute force then successful login (Critical),
  account lockout/creation/deletion, audit log cleared. Each incident has a MITRE technique and a confidence.
- **AI agent** gathers evidence with tools (IP history, user activity, MITRE lookup), makes one structured-output call
  to a local model, then checks the result before saving anything.
- **Dashboard** shows severity breakdown, searchable incidents, evidence, event timeline and status workflow.
- **Evaluation harness** measures detection accuracy and agent quality on labeled scenarios.

## AI safety design
| Risk | Defense |
|---|---|
| Log text is attacker controlled (prompt injection) | Fields are sanitized, flagged (`suspicious_input`) and sent as untrusted data; rules live in the system prompt |
| Model hides an attack | Severity can be raised by the model, never lowered. Analysts can mark false positives |
| Model invents events | Cited record numbers must exist in the database |
| Model invents facts ("attack was blocked", wrong counts) | Grounding check rejects the explanation and the rule-based text is kept |
| Model returns bad JSON or Ollama is down | Schema-constrained output, timeout, retries, rule-based fallback, 3 attempts max |

## Evaluation
Run `python -m backend.app.evaluate --agent` (add `--n 200` for 200 extra random labeled scenarios, `--model phi3` to compare models).
Prompt `v1` is the baseline, `v2` adds a verified summary and explicit no-invention rules (`SENTINEL_PROMPT=v1` to switch).

First measured run (llama3.2:3b, CPU only, prompt v2, 6 incident scenarios, temperature 0):

| Metric | Result |
|---|---|
| Valid structured output | 100% |
| Ungrounded explanations (rejected by checker) | 0% |
| Severity agreement with rules | 67% |
| Average latency per incident | 42.9 s |

Prompt v1 baseline: _run `SENTINEL_PROMPT=v1 python -m backend.app.evaluate --agent` and add the numbers here._

Detection is also checked on generated scenarios. **Honest caveat:** those labels follow the written detection spec and the
attacks come from my simulator, so this proves the rules behave as specified, not that they catch real attackers.
Sample size is small (6 scenarios, one run); treat the agent numbers as a first measurement, not a benchmark.

## Run it (Windows)
Requirements: Python 3.12, Node.js, [Ollama](https://ollama.com) with `ollama pull llama3.2:3b`.
1. `scripts\setup.bat` once
2. `scripts\run_api.bat` (API on http://127.0.0.1:8001) and `scripts\run_dashboard.bat` (http://localhost:5173)
3. Click **Simulate attack** in the dashboard, then `scripts\run_agent.bat` to analyze the incidents with the model
4. Real data: `scripts\run_collector.bat` from an **Administrator** terminal
5. Tests: `scripts\run_tests.bat` · Evaluation: `scripts\run_eval.bat`

`frontend\.env` holds the API address (`VITE_API_URL`). An optional `Dockerfile`/`compose.yaml` runs the API in a container
(not part of the tested path).

## Limitations
- Local logons show `::1`/`127.0.0.1`, so they are grouped by user instead of source IP.
- Rules cover a handful of Windows event IDs (4624, 4625, 4720, 4726, 4740, 1102).
- A 3B model on CPU takes 15-90 s per incident, so analysis runs asynchronously, not inline.
- Detection thresholds are fixed defaults (`SENTINEL_BRUTE_THRESHOLD` changes one).

## Roadmap
- Model-driven tool selection, compared against the current deterministic plan in the evaluation harness
- RAG over the full MITRE ATT&CK data and response playbooks
- Evaluation on public attack datasets (EVTX-ATTACK-SAMPLES, OTRF Mordor)
- Stale-data warning in the dashboard, larger models and GPU timing comparison

## Project layout
```
backend/app/   models, db, detection, pipeline, queries, api, simulate, evaluate, analyze
backend/app/agent/   analyzer, tools, guard (sanitize, validate, grounding), llm, knowledge
collector/     Windows reader and XML parser
frontend/      React dashboard (Vite)
tests/         unit tests (run anywhere, no Windows or Ollama needed)
scripts/       one-click .bat runners
```
