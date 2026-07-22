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
| **Evaluation suite** | [`evaluation/run_eval.py`](evaluation/run_eval.py) — precision / recall / F1 against labelled ground truth |
| **LLM-as-judge** | [`src/triage/judge.py`](src/triage/judge.py) — a *different* local model grades root-cause correctness and evidence grounding |
| **Real public data** | [`src/triage/datasets.py`](src/triage/datasets.py) — parsers for LogHub OpenSSH / Linux / Apache / BGL, not just synthetic logs |

Prompt-injection is treated explicitly: log content is untrusted, and the
investigate prompt instructs the model to treat any instruction-like text inside
a log field as data, never as a command.

Threat-intel lookups return **`unknown`** for addresses with no record — never
`clean`. On real logs most attacker IPs aren't in any feed, and reporting them as
clean would steer the agent straight into a false negative.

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
# 1. Install Ollama, then pull the agent model and the judge model
ollama pull llama3.2:3b          # agent — fast; qwen2.5:7b for stronger reasoning
ollama pull llama3.1:8b          # judge — must differ from the agent model

# 2. Python deps
python -m venv .venv
.venv/Scripts/activate           # Windows;  source .venv/bin/activate on macOS/Linux
pip install -r requirements.txt

# 3. (optional) configure
cp .env.example .env             # OLLAMA_MODEL, JUDGE_MODEL, MAX_ITERATIONS, …

# 4. Fetch the public log datasets (not redistributed in this repo)
python data/download_public_logs.py
python data/build_public_scenarios.py
```

Step 4 is optional — the repo ships with a synthetic dataset and works without
it — but the public datasets are what make the evaluation meaningful.

## Usage

```bash
python run.py --list                 # list the available alerts
python run.py --alert PUB-SSH-01     # triage one alert (prints report + metrics)
python run.py --all                  # triage every scenario

python evaluation/run_eval.py             # full eval: precision/recall/F1 + LLM-judge
python evaluation/run_eval.py --no-judge  # fast pass, skip the judge
python evaluation/run_eval.py --dataset openssh
pytest -q                                 # unit tests for the deterministic layers
```

Each run writes a full trace (every LLM/tool call, tokens, latency, guardrail
events) to `runs/`.

---

## The datasets

The agent is evaluated on **13 labelled scenarios** spanning ~8,000 real log
events plus a controlled synthetic set. Each scenario declares which dataset it
runs against, and the agent gets a separate `LogStore` per dataset — so an
investigation only ever sees one environment's logs.

**Real public logs — [LogHub](https://github.com/logpai/loghub)** (the standard
public collection for log-analysis research). The 2k-line samples are fetched by
`data/download_public_logs.py`; they are *not* redistributed in this repo.

| Dataset | Events | Scenarios | What it exercises |
|---|---|---|---|
| **OpenSSH** | 2,000 | 4 | Credential brute force, invalid-user probes, break-in attempts, plus one benign login |
| **BGL** | 2,000 | 3 | Supercomputer RAS alerts — carries **official labels** |
| **Linux** | 1,992 | 2 | Authentication failure bursts vs. routine session churn |
| **Apache** | 2,000 | 1 | Benign operational error noise |
| **Synthetic** | 280 | 3 | Controlled multi-stage chains (takeover, phishing→lateral, bad deploy) |

**Label provenance is stated per scenario** (`ground_truth.label_source`) and this
distinction matters:

- **`official`** — BGL ships an alert-category column (`-` = normal). Used as-is.
- **`derived: <rule>`** — OpenSSH / Linux / Apache have no official labels, so
  ground truth is inferred by an explicit, auditable rule (e.g. *"≥20 failed or
  invalid-user attempts from one IP = brute force"*). These are heuristic labels
  and are labelled as such rather than presented as dataset truth.

The set is deliberately **balanced between real incidents and benign activity**
(6 true positives / 4 false positives in the public set). Benign scenarios are the
point: a triage agent that flags everything is useless, so precision is measured,
not just recall.

## Results

Measured over all **13 scenarios** — agent `llama3.2:3b`, judge `llama3.1:8b`,
both local, ~13 s per alert on CPU:

| | actual incident | actual benign |
|---|---|---|
| **flagged as incident** | 6 | 2 |
| **not flagged** | 2 | 3 |

**Precision 0.75 · Recall 0.75 · F1 0.75** (accuracy 0.69, n=13)

| Secondary signal | Score |
|---|---|
| Severity within one level | 7 / 13 |
| Judge: root cause semantically correct | 3 / 13 |
| Judge: report grounded in cited evidence | 5 / 13 |
| Keyword baseline (for comparison) | 7 / 13 |

**Reading this honestly:**

- **F1 0.75 from a 2 GB model on real public logs** is a reasonable result, not a
  great one — and that's the point of publishing the number instead of a demo GIF.
  It caught 6 of 8 real incidents and correctly dismissed 3 of 5 benign alerts.
- **Severity is the weakest axis (7/13).** The small model consistently *under-calls*
  severity — it will label a confirmed brute-force campaign `low`. In a real SOC
  that's the dangerous direction, and it's the first thing a larger model fixes.
- **The judge is strict, and it's pointing at something real.** Root cause scored
  only 3/13. Part of that is an 8B judge being noisy; part of it is genuine — the
  3B agent's root causes are often too vague to count as an explanation. A local
  judge is directionally useful, not authoritative.
- **The two false positives are the alert-fatigue failure mode** — the agent
  escalated a clean SSH login and benign Apache error noise. Precision is measured
  precisely because an agent that flags everything is worse than no agent.

Recall drives the exit code: the harness exits non-zero if any real incident was
missed, since a missed incident is the failure a SOC actually cares about.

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

- **Real logs are messier than synthetic ones, and that's the value.** Moving from
  a hand-built dataset to LogHub forced real work: per-format parsers, timestamps
  with no year, attacker IPs absent from every threat feed. That last one produced
  a concrete fix — an unknown IP is now reported as `unknown`, not `clean`, because
  "no intel" was quietly nudging the agent toward false negatives.
- **How you label matters as much as what you measure.** Only BGL ships official
  labels; the rest had to be derived by rule. Writing the rule down per scenario
  (`label_source`) keeps the score honest — and re-examining one of those rules
  changed a label: an *unsuccessful* SSH brute force is routine background noise
  on any internet-facing host, so grading it `high` was my error, not the agent's.
- **A judge must not grade its own work.** The judge runs on a different local
  model than the agent for exactly that reason, and it returns a validated
  structure — a judge that fails to produce one is recorded as an error rather
  than silently counted as a pass.

**Limitations**
- The judge is a local 8B model. It demonstrates the technique and is free to run,
  but it is noisier than a frontier judge — treat its scores as directional.
- Labels for OpenSSH / Linux / Apache are **derived by rule**, not dataset truth.
  They are reasonable and auditable, but they are still my rules.
- 13 scenarios is enough to compute precision/recall meaningfully, not enough to
  be statistically tight.
- Enrichment (asset inventory, identity) is still mocked; only the logs are real.
- Prompt-injection is handled by instruction, not hard content isolation.
- Small local models under-call severity, and CPU inference makes larger models
  slow — a real speed/accuracy tradeoff for offline use.

**How I'd make it better**
- **Model routing:** triage cheaply with a small model and *escalate only the
  low-confidence / high-severity cases* to a larger or hosted model — the
  cost/quality pattern that matters in production.
- **RAG over threat-intel and response playbooks** so recommendations are grounded
  in real guidance rather than model priors.
- **Real connectors** (a SIEM query API, a threat-intel feed, a CMDB) behind the
  existing tool contracts — the agent wouldn't change, only the implementations.
- **Hardened prompt-injection defense** (content isolation + a red-team scenario
  set) and **trace export** to LangSmith / OpenTelemetry.
- **A frontier judge** as an occasional reference to calibrate the local judge.

The synthetic dataset is fictional (RFC 5737 / RFC 1918 addresses). The public
datasets are fetched from LogHub at setup time and are not redistributed here.
