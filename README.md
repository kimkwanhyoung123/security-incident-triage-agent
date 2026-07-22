# Security Incident Triage Agent

A multi-step **LangGraph** agent that triages security alerts the way a Tier-2 SOC
analyst does: it investigates an alert with read-only tools, reconstructs the
attack chain, and produces a **schema-validated triage report** — verdict,
severity, root cause, evidence, and recommended actions.

It runs entirely on a **local model via [Ollama](https://ollama.com)** — no API
keys, no per-token cost — and the LLM backend is a single swappable module, so
the same agent runs against a hosted model (Anthropic/OpenAI) by changing one file.

> The domain (log-driven root-cause investigation) mirrors the reasoning loop
> from hands-on CTF and bug-bounty work — form a hypothesis from partial signal,
> pivot through the data, verify, and write it up — packaged as a production-shaped
> agent.

---

## What it demonstrates

This is built around the capabilities that show up in Forward Deployed / Applied
AI engineering work:

| Capability | Where it lives |
|---|---|
| **Multi-step agent** (ReAct-style tool loop) | [`src/triage/agent.py`](src/triage/agent.py) — a `StateGraph` with `investigate → tools → conclude` |
| **Tool use over data/systems** | [`src/triage/tools.py`](src/triage/tools.py) — 5 read-only tools over a log store + enrichment sources |
| **Guardrails** | [`src/triage/guardrails.py`](src/triage/guardrails.py) — read-only tool allowlist, bounded loop, schema-validated output with a safe fallback |
| **Structured output** | [`src/triage/models.py`](src/triage/models.py) — the `TriageReport` Pydantic contract |
| **Observability** | [`src/triage/observability.py`](src/triage/observability.py) — every LLM + tool call timed & token-counted; full trace persisted to `runs/` |
| **Evaluation suite** | [`evaluation/run_eval.py`](evaluation/run_eval.py) — grades verdict / severity / root-cause against labelled ground truth |

Prompt-injection is treated explicitly: log content is untrusted, and the
investigate prompt instructs the model to treat any instruction-like text inside
a log field as data, never as a command.

---

## Architecture

![Architecture](docs/architecture.png)

A guarded ReAct loop: `investigate` (the LLM reasons and requests read-only
tools) ↔ `tools` (executed behind the guardrails) until the model is confident or
the iteration cap is hit, then `conclude` turns the gathered evidence into a
schema-validated `TriageReport`. Every LLM and tool call is timed and
token-counted, and the full trace is persisted to `runs/`.

The agent never sees the ground-truth labels: the `LogStore` strips internal
fields, and the runner passes only the public alert fields to the agent.

---

## Setup

Requires Python 3.10+ and [Ollama](https://ollama.com/download).

```bash
# 1. Install Ollama, then pull a tool-capable model
ollama pull llama3.2:3b          # fast; or qwen2.5:7b-instruct for stronger tool use

# 2. Python deps
python -m venv .venv
.venv/Scripts/activate           # Windows;  source .venv/bin/activate on macOS/Linux
pip install -r requirements.txt

# 3. (optional) configure
cp .env.example .env             # set OLLAMA_MODEL, MAX_ITERATIONS, etc.

# 4. (optional) regenerate the synthetic dataset
python data/generate_data.py
```

## Usage

```bash
python run.py --list                 # list the available alerts
python run.py --alert ALRT-1001      # triage one alert (prints report + metrics)
python run.py --all                  # triage every scenario

python evaluation/run_eval.py        # run the eval suite (scored, non-zero exit on fail)
pytest -q                            # unit tests for the deterministic layers
```

Each run writes a full trace (every LLM/tool call, tokens, latency, guardrail
events) to `runs/`.

---

## The dataset

`data/logs.jsonl` is a deterministic synthetic SOC dataset (benign noise plus
three embedded incidents). All addresses use RFC 5737 documentation ranges — nothing
maps to a real host. The three scenarios (in `data/scenarios.json`) are designed to
test different things:

| Alert | Scenario | Tests |
|---|---|---|
| `ALRT-1001` | External brute force → account takeover → data exfiltration | detecting a real critical incident and its full chain |
| `ALRT-1002` | Phishing → malware → C2 beacon → lateral movement | multi-host pivoting and correlation |
| `ALRT-1003` | 4xx error spike caused by a bad deploy | **precision** — not over-escalating a benign event |

`ALRT-1003` is the important one: a good triage agent must be able to say
*"false positive"* and avoid alert fatigue, not flag everything as an incident.

### Results

| Model | Verdict accuracy | Notes |
|---|---|---|
| `llama3.2:3b` (default, ~2 GB) | **2 / 3** | Correctly flags the brute-force takeover (TP) and dismisses the benign deploy (FP). Misses `ALRT-1002`. ~15 s/alert on CPU. |
| `qwen2.5:7b` (~4.7 GB) | **3 / 3** | Also flags `ALRT-1002` (phishing → lateral movement) as `true_positive` / `high`. Slower on CPU. |

The interesting case is `ALRT-1002`. On the 3B model the investigation *retrieves*
every indicator (encoded PowerShell, C2 beacon, a first-time login to the critical
database) — the data is in the digest — but the 3B model doesn't correlate them
into an incident and calls it benign. A larger model (`qwen2.5:7b`) reads the same
evidence and correctly flags it. The eval suite **surfaces this gap instead of
hiding it**, which is the point of shipping an eval. Set `OLLAMA_MODEL=qwen2.5:7b`
to reproduce the 3/3 result.

Verdict accuracy is the primary metric (real incident vs. benign — what triage is
for). Severity and root-cause are secondary quality signals; root-cause is graded
by keyword match and is intentionally the softest of the three.

---

## What I learned, what's limited, and where it goes next

**What I learned**
- **Context design beats model size for small models.** The single biggest
  quality jump came not from the model but from fixing how evidence is passed to
  the conclusion step. An early version truncated the digest to its *tail*, which
  silently dropped the beginning of an attack chain and left only benign noise —
  both a 3B and a 7B model then called a real incident "benign." Rebuilding the
  digest to always preserve the analyst's reasoning and keep tool evidence in
  chronological order flipped the 7B model to the correct verdict.
- **An eval suite earns its keep immediately.** The eval is what turned "it seems
  to work" into a measured 2/3 (3B) vs 3/3 (7B), and it pinpointed *which* case
  and *why*. Without it I'd have shipped a confident-but-wrong agent.
- **Guardrails make a weak model safe to ship.** A read-only tool allowlist, a
  hard iteration cap, and schema-validated output with a safe fallback mean that
  even when the model misjudges, the system fails closed rather than doing
  something unsafe or emitting malformed output.
- **Observability is not optional.** Persisting every LLM/tool call (tokens,
  latency, the exact tool arguments) is what let me diagnose the failures above —
  e.g. seeing the model hallucinate an IP that wasn't in the logs.

**Limitations**
- A 2 GB local model can't reliably correlate a subtle multi-host chain
  (phishing → C2 → lateral movement); it needs a larger or hosted model.
- Larger local models are accurate but slow on CPU, so there's a real
  speed/accuracy tradeoff for offline use.
- Data sources are mocked (no real SIEM / threat-intel / CMDB integration).
- Only three scenarios — enough to demonstrate the loop and the eval, not enough
  to be statistically meaningful.
- Root-cause is graded by keyword match (brittle), and prompt-injection is
  handled by instruction only, not by hard content isolation.

**How I'd make it better**
- **Model routing:** triage cheaply with a small model, and *escalate only the
  low-confidence / high-severity cases* to a larger or hosted model — the FDE
  cost/quality pattern.
- **LLM-as-judge eval** for semantic root-cause scoring instead of keywords, plus
  more scenarios (insider threat, DoS, benign admin work) graded on precision/recall.
- **RAG over threat-intel and response playbooks** so the agent grounds its
  recommendations in real guidance (this is the companion project on the roadmap).
- **Real connectors** (a SIEM query API, a threat-intel feed, a CMDB) behind the
  existing tool contracts — the agent wouldn't change, only the tool implementations.
- **Hardened prompt-injection defense** (content isolation + a red-team scenario
  set) and **trace export** to LangSmith / OpenTelemetry for production observability.

All data is fictional and generated locally (RFC 5737 / RFC 1918 addresses).
