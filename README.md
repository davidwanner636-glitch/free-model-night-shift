# free-model-night-shift

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB.svg)](#3-plain-python-zero-dependencies)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20stdlib%20only-brightgreen.svg)](#why-free-model-night-shift)
[![Agent Skill Ready](https://img.shields.io/badge/Agent%20Skill-Open%20Standard-8A2BE2.svg)](#10-second-install)

**Turn 10+ free cloud LLMs + your local GPU into an overnight red-blue batch factory — `$0.00` spent, zero dependencies, hard privacy isolation.**

> English | **[简体中文文档 (README.zh-CN.md)](README.zh-CN.md)**

---

## Why `free-model-night-shift`?

You go to sleep at midnight. Meanwhile:
- **10+ free cloud endpoints** (OpenRouter `:free`, NVIDIA NIM, Groq, Cerebras) sit unused with generous daily free quotas.
- **Your local GPU** (Ollama / LM Studio / MLX / vLLM) sits idle — yet you refuse to send private data to any cloud API.
- **One noisy HTTP 429** usually breaks naive batch scripts, or worse, an auto-router silently falls back to a paid flagship model and burns your balance overnight.

`free-model-night-shift` turns all of them into a self-healing, privacy-isolated overnight assembly line that wakes you up to **red-blue audited Markdown deliverables** and a clean **`SUMMARY.md`** morning report — for **`$0.00`**.

---

## Architecture

```text
  tasks.jsonl (public + only_local: true)
         │
         ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │                 HARD SECURITY & ROUTING GATE                     │
  │  • only_local: true  ──► Loopback local lane ONLY (hard assert)  │
  │  • Public cloud task ──► Cloud PII Egress Guard (blocks emails,  │
  │                          phones, API tokens, PEM keys, paths)    │
  │  • Zero-Cost Whitelist ─► zero_cost_verified + :free + cost == 0 │
  └───────────────────┬──────────────────────────┬───────────────────┘
                      │ Public Verified          │ Private Local-Only
                      ▼                          ▼
     ┌────────────────────────────────┐   ┌────────────────────────────┐
     │   N-Lane Free Cloud Cluster    │   │  Local GPU Lane (Ollama /  │
     │  Lane 1: DeepSeek R1 (:free)   │   │  LM Studio / MLX / vLLM)   │
     │  Lane 2: Qwen3 Coder (:free)   │   │  • Polite Yield Lock via   │
     │  Lane 3: Llama 3.3 70B (:free) │   │    /api/ps or /metrics     │
     │  Lane N: Nemotron / Groq / NIM │   │  • Never lags your desktop │
     │  • Isolated 30->90->240s retry │   └─────────────┬──────────────┘
     │  • 15m auto-probe revival      │                 │
     └────────────────┬───────────────┘                 │
                      │                                 │
                      ▼                                 │
     ┌────────────────────────────────┐                 │
     │  Cross-Model Red-Blue Critique │                 │
     │  (Draft by Model A ──► Audited │                 │
     │   & Upgraded by Model B ≠ A)   │                 │
     └────────────────┬───────────────┘                 │
                      └───────────────┬─────────────────┘
                                      ▼
            ┌──────────────────────────────────────────────────┐
            │  Checkpoint Resume (results.jsonl)               │
            │  Graceful --until Shutdown                       │
            │  Morning Report: PROGRESS.md / SUMMARY.md        │
            │  Deliverables:   outputs/<task_id>.md            │
            └──────────────────────────────────────────────────┘
```

---

## Key Capabilities

| Guardrail / Feature | How It Works |
| :--- | :--- |
| **Strict Zero-Cost Whitelist** | Requires explicit `zero_cost_verified: true`, enforces `:free` on OpenRouter, rejects paid flagship models & auto-routers, and runs `probe` (`17 + 25 = 42`) checking `usage.cost == 0`. Non-zero cost disables the lane immediately. |
| **Hard Privacy Boundary (`only_local`)** | Tasks marked `"only_local": true` are hard-asserted to `kind == "local"` loopback endpoints only. They can never enter a cloud queue or be sent to cloud critique. |
| **Cloud PII Egress Guard** | Scans every outgoing cloud prompt for email addresses, phone numbers, private keys, bearer/API token patterns, and local home paths. Blocks & logs before a socket ever opens. |
| **N-Lane True Parallelism + Auto-Revive** | Dedicated thread per verified model lane. A single lane hitting HTTP 429/502 backs off exponentially (`30s -> 90s -> 240s`) while healthy lanes keep flying, then auto-revives via `probe`. |
| **Local GPU Polite Yield** | Polls optional `local_metrics_url` (Ollama `/api/ps`, Prometheus `/metrics`, or JSON busy status). Yields smoothly whenever you use your GPU, without counting as a failure. |
| **Red-Blue Cross-Model Critique** | Automatically routes completed drafts (`enable_critique: true`) to a **different** model (`model_B != model_A`) to hunt for defects, counterexamples, and emit an upgraded final version. |
| **Zero Dependencies & Resume** | Pure Python 3.9+ stdlib (`urllib.request`). Instant JSONL checkpoint resume + `--until <ISO8601>` graceful draining. |

---

## 10-Second Install

### 1. Agent Skills CLI (`npx skills`) — Works across Claude Code, Codex, Cursor, OpenCode, Antigravity
```bash
npx skills add davidwanner636-glitch/free-model-night-shift
```

### 2. Claude Code Native Plugin Marketplace
```bash
/plugin marketplace add davidwanner636-glitch/free-model-night-shift
/plugin install free-model-night-shift@free-model-night-shift
```

### 3. Plain Python (Zero Dependencies, 3 Commands to Run)
```bash
git clone https://github.com/davidwanner636-glitch/free-model-night-shift.git
cd free-model-night-shift
pip install -e .   # optional: installs the `night-shift` CLI command
```

---

## 3-Step Quickstart

```bash
# 1. Generate starter config.json + tasks.jsonl
night-shift init --dir ./my-night-shift

# 2. Export your free-tier key(s) & run offline security audit + live zero-cost probe
export OPENROUTER_API_KEY="your-openrouter-key"
night-shift dry-run --config ./my-night-shift/config.json --tasks ./my-night-shift/tasks.jsonl
night-shift probe   --config ./my-night-shift/config.json --state-dir ./my-night-shift/.state

# 3. Run overnight until 06:30 and wake up to SUMMARY.md
night-shift run \
  --config ./my-night-shift/config.json \
  --tasks ./my-night-shift/tasks.jsonl \
  --out-dir ./my-night-shift/out \
  --state-dir ./my-night-shift/.state \
  --until 2026-12-16T06:30:00+08:00
```

*(Prefer not to install? Run `python3 skills/free-model-night-shift/scripts/night_shift.py ...` directly!)*

---

## Sample Overnight Morning Report (`SUMMARY.md`)

Sanitized benchmark from a real 6.5-hour overnight run combining 10 free cloud lanes + 1 local GPU lane with cross-model red-blue critique enabled:

| Metric | Result |
| :--- | :--- |
| **Total Wall Time** | `6h 28m` (graceful shutdown at `06:30`) |
| **Completed Deliverables** | `248 tasks` (`164 drafts` + `84 cross-model red-blue critiques`) |
| **Total Output Volume** | `1,142,800 chars` (~570 pages of structured Markdown) |
| **Private Local-Only Tasks** | `42 / 42` completed strictly on loopback GPU (`0` cloud touches, `6` polite yields) |
| **Total Cloud API Cost** | **`$0.00`** (verified across every completion) |

| Model Lane | Kind | State | OK | Fail | 429 | Yield | Avg Latency | Output Chars |
| :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openrouter/deepseek-r1-free` | cloud | `ready` | 38 | 2 | 2 | 0 | 24.6s | 214,320 |
| `openrouter/qwen3-coder-free` | cloud | `ready` | 44 | 1 | 1 | 0 | 16.8s | 229,110 |
| `openrouter/llama-3.3-70b-free` | cloud | `ready` | 41 | 3 | 3 | 0 | 14.2s | 188,450 |
| `openrouter/nemotron-free` | cloud | `ready` | 36 | 2 | 1 | 0 | 28.1s | 206,980 |
| `openrouter/mistral-small-free` | cloud | `ready` | 47 | 4 | 4 | 0 | 11.9s | 161,540 |
| `local/ollama-qwen` | local | `ready` | 42 | 0 | 0 | 6 | 19.4s | 142,400 |

---

## Repository Layout

```text
free-model-night-shift/
├── README.md                                        # English documentation
├── README.zh-CN.md                                  # Complete Chinese documentation
├── LICENSE                                          # MIT License
├── pyproject.toml                                   # Zero-dependency stdlib CLI packaging
├── .claude-plugin/marketplace.json                  # Claude Code plugin marketplace manifest
├── examples/
│   ├── config.example.json                          # OpenRouter + Groq + NVIDIA + Ollama + MLX template
│   └── tasks.example.jsonl                          # Public, only_local, and critique task examples
├── skills/free-model-night-shift/
│   ├── SKILL.md                                     # Agent Skill SOP + launchctl/systemd keep-alive
│   ├── scripts/night_shift.py                       # Standalone Python 3.9+ stdlib cluster engine
│   └── references/config-and-recipes.md             # Provider recipes & red-blue task patterns
└── tests/test_night_shift.py                        # Offline unit test suite (mock HTTP, zero network)
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

All tests run 100% offline using Python's stdlib `http.server` mock endpoints and verify every security redline, concurrency lane, backoff schedule, polite GPU yield, red-blue critique exclusion, and checkpoint resume.

---

## License

[MIT](LICENSE)
