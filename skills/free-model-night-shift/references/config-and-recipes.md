# Configuration & Red-Blue Recipes

This reference covers provider templates, anti-paid-fallback hardening, local GPU polite yielding, and high-yield overnight task pack design.

---

## 1. Provider Configuration Recipes

Never write raw API keys into `config.json`. Always reference an environment variable name via `"api_key_env"`.

### OpenRouter (`:free` Pool)
OpenRouter exposes multiple zero-cost community models under the `:free` suffix. `night-shift` **requires** the `:free` suffix on every OpenRouter model and verifies `usage.cost == 0` when returned.

```json
{
  "id": "openrouter/deepseek-r1-free",
  "kind": "cloud",
  "provider": "openrouter",
  "base_url": "https://openrouter.ai/api/v1",
  "model": "deepseek/deepseek-r1:free",
  "api_key_env": "OPENROUTER_API_KEY",
  "zero_cost_verified": true,
  "tier": "strong",
  "enabled": true,
  "extra_headers": {
    "HTTP-Referer": "https://github.com/davidwanner636-glitch/free-model-night-shift",
    "X-Title": "free-model-night-shift"
  }
}
```

### NVIDIA NIM / Groq / Cerebras Free Tiers
Providers that offer zero-cost tiers without a `:free` model suffix require both `"zero_cost_verified": true` and `"allow_free_endpoint": true`.

```json
{
  "id": "groq/llama-3.3-70b",
  "kind": "cloud",
  "provider": "groq",
  "base_url": "https://api.groq.com/openai/v1",
  "model": "llama-3.3-70b-versatile",
  "api_key_env": "GROQ_API_KEY",
  "zero_cost_verified": true,
  "allow_free_endpoint": true,
  "tier": "standard",
  "enabled": true
}
```

### Local Ollama (with Polite GPU Yield)
```json
{
  "id": "local/ollama-qwen",
  "kind": "local",
  "provider": "ollama",
  "base_url": "http://127.0.0.1:11434/v1",
  "model": "qwen2.5:14b",
  "api_key_env": "",
  "local_metrics_url": "http://127.0.0.1:11434/api/ps",
  "tier": "strong",
  "enabled": true
}
```
How polite yielding works with Ollama `/api/ps`:
- By default, if another model (different from `"model"`) is currently loaded in VRAM (`size_vram > 0`), the local worker yields for `local_busy_sleep_s` (20s) without recording a failure.
- Set `"busy_on_any_loaded": true` to yield whenever **any** model is resident in VRAM.

### Local MLX / vLLM / llama.cpp (Prometheus `/metrics`)
```json
{
  "id": "local/vllm-qwen",
  "kind": "local",
  "provider": "vllm",
  "base_url": "http://127.0.0.1:8000/v1",
  "model": "Qwen/Qwen2.5-32B-Instruct-AWQ",
  "api_key_env": "",
  "local_metrics_url": "http://127.0.0.1:8000/metrics",
  "tier": "strong",
  "enabled": true
}
```
The engine parses Prometheus gauges (`num_requests_running`, `active_requests`, `requests_processing`, `slots_processing`, `queue_size`) as well as simple JSON endpoints returning `{"busy": true}` or `{"active_requests": 1}`.

---

## 2. How Paid Fallback Is Prevented (Defense in Depth)

`free-model-night-shift` enforces four independent layers:
1. **Static Config Gate**: Rejects any cloud entry missing `"zero_cost_verified": true`, any OpenRouter model lacking `:free`, any paid flagship family name, and any dynamic router/alias (`auto`, `router`, `smart`, `balanced`, `fallback`).
2. **Pre-Flight Live Probe (`night-shift probe`)**: Calls every enabled cloud model with a tiny arithmetic check (`17 + 25 = 42`). Rejects any model that returns a non-zero `usage.cost`, returns an unexpected paid `model` string, or fails HTTP 200.
3. **Runtime Pre-Dispatch Gate**: Re-checks whitelist membership, `only_local` isolation, and cloud PII regexes immediately before opening a socket.
4. **Runtime Post-Response Gate**: Inspects every completion's `model` and `usage.cost`. If an upstream proxy silently falls back to a paid model or reports `cost > 0`, the engine raises `SecurityViolationError`, logs the incident to `security_blocks.jsonl`, and permanently disables that lane for the rest of the run.

---

## 3. Designing High-Yield Red-Blue Task Packs (`tasks.jsonl`)

Each line in `tasks.jsonl` is an independent JSON object:

| Field | Required | Default | Purpose |
| :--- | :---: | :---: | :--- |
| `task_id` | Yes | — | Unique identifier (used for checkpoint resume and output filename) |
| `prompt` | Yes | — | Self-contained user instruction |
| `title` | No | `task_id` | Heading in generated Markdown deliverable |
| `system` | No | `""` | System role prompt |
| `category` | No | `"general"` | Grouping key for `PROGRESS.md` / `SUMMARY.md` breakdown |
| `stage` | No | `"generate"` | `"generate"` or `"critique"` |
| `only_local` | No | `false` | `true` hard-locks task to local loopback lanes only |
| `priority` | No | `50` | Lower number executes first |
| `prefer_strong` | No | `false` | Biases scheduler toward `tier: "strong"` lanes |
| `enable_critique` | No | global default | When `true` on a `generate` task, auto-enqueues `CRITIQUE::<task_id>` excluding the original model |
| `exclude_models` | No | `[]` | Explicit model IDs forbidden from picking this task |

### Tips for Reasoning Free Models
- Free reasoning models (e.g., DeepSeek R1, Nemotron Ultra) often spend 2,000–4,000 tokens in internal reasoning before emitting final content. Keep `defaults.cloud_max_tokens` at `8192` or higher so answers are never truncated mid-thought.
- Always pair at least **2 distinct free cloud models** when `"enable_critique": true`, because the scheduler strictly forbids a model from red-teaming its own draft.
- Keep `"only_local": true` tasks free of unnecessary cross-model cloud critique — they remain strictly inside your local lane(s).
