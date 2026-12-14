---
name: free-model-night-shift
description: Orchestrate 10+ zero-cost cloud LLMs (OpenRouter :free, NVIDIA NIM, Groq, Cerebras) alongside your local GPU (Ollama, LM Studio, MLX, vLLM) into an overnight red-blue batch factory with strict zero-cost enforcement, hard local-only privacy isolation, PII egress guard, polite local GPU yielding, and morning Markdown summaries. Use when batch-generating docs, audits, test matrices, or red-blue reviews overnight at $0 cost.
---

# Free Model Night Shift

Run an overnight multi-model batch factory using pure Python 3.9+ stdlib (`scripts/night_shift.py`). Zero third-party packages, strict `$0.00` guardrails, and code-level privacy isolation.

## Quick Workflow

1. **Bootstrap workspace**:
   ```bash
   python3 skills/free-model-night-shift/scripts/night_shift.py init --dir ./night-work
   ```
2. **Export API keys in your shell** (never hardcode keys in `config.json`):
   ```bash
   export OPENROUTER_API_KEY="your-key-from-env"
   ```
3. **Offline security & routing audit** (zero network requests):
   ```bash
   python3 skills/free-model-night-shift/scripts/night_shift.py dry-run \
     --config ./night-work/config.json --tasks ./night-work/tasks.jsonl
   ```
4. **Live-verify zero-cost endpoints** (arithmetic `17 + 25 = 42` check + `usage.cost == 0`):
   ```bash
   python3 skills/free-model-night-shift/scripts/night_shift.py probe \
     --config ./night-work/config.json --state-dir ./night-work/.state
   ```
5. **Launch the overnight run** (drains gracefully at `--until` and writes `PROGRESS.md` + `SUMMARY.md`):
   ```bash
   python3 skills/free-model-night-shift/scripts/night_shift.py run \
     --config ./night-work/config.json \
     --tasks ./night-work/tasks.jsonl \
     --out-dir ./night-work/out \
     --state-dir ./night-work/.state \
     --until 2026-12-16T06:30:00+08:00
   ```
6. **Check status anytime**:
   ```bash
   python3 skills/free-model-night-shift/scripts/night_shift.py status --state-dir ./night-work/.state
   ```

## Non-Negotiable Privacy & Zero-Cost Guardrails

- **Strict Zero-Cost Whitelist**: Every cloud lane MUST set `"zero_cost_verified": true`. OpenRouter lanes MUST end in `:free`. Other free-tier endpoints (NVIDIA NIM, Groq, Cerebras) require explicit `"allow_free_endpoint": true`. Paid flagship models and auto-routers are hard-rejected both pre-dispatch and post-response. Any non-zero `usage.cost` immediately disables the lane.
- **Hard Local-Only Isolation (`"only_local": true`)**: Sensitive tasks marked `"only_local": true` are hard-asserted at dispatch to `kind == "local"` loopback nodes only (`127.0.0.1` / `localhost`). They never enter a cloud queue and are never sent to cloud models for critique.
- **Cloud PII Egress Guard**: Enabled by default. Blocks cloud prompts containing emails, phone numbers, private key headers, bearer/API token patterns, or local home paths. Never disable `--no-pii-guard` unless all prompts are 100% synthetic public data.
- **Polite Local GPU Yield**: Configure `"local_metrics_url"` (Ollama `/api/ps`, Prometheus `/metrics`, or JSON busy flag) so background jobs yield automatically whenever you actively use your local GPU.

## Unattended Background Execution (Preventing OS Kill)

Plain `nohup ... &` inside an ephemeral IDE subshell can be terminated when the agent session exits. Use an OS supervisor for true overnight runs:

### macOS (`launchctl`)
```bash
launchctl submit -l com.nightshift.batch \
  -o /tmp/night-shift.out -e /tmp/night-shift.err -- \
  /usr/bin/env OPENROUTER_API_KEY="$OPENROUTER_API_KEY" \
  python3 /path/to/scripts/night_shift.py run \
  --config /path/to/config.json \
  --tasks /path/to/tasks.jsonl \
  --out-dir /path/to/out \
  --state-dir /path/to/state \
  --until 2026-12-16T06:30:00+08:00
# Check or stop gracefully (sends SIGTERM -> drains in-flight -> writes SUMMARY.md):
launchctl list com.nightshift.batch
launchctl remove com.nightshift.batch
```
Use `caffeinate -is` if your Mac sleeps on idle.

### Linux (`systemd-run --user`)
```bash
systemd-run --user --unit=night-shift \
  --setenv="OPENROUTER_API_KEY=$OPENROUTER_API_KEY" \
  python3 /path/to/scripts/night_shift.py run \
  --config /path/to/config.json \
  --tasks /path/to/tasks.jsonl \
  --out-dir /path/to/out \
  --state-dir /path/to/state \
  --until 2026-12-16T06:30:00+00:00
# Inspect logs or stop gracefully:
journalctl --user -u night-shift -f
systemctl --user stop night-shift
```

## Task Pack Design & References

- Keep prompts self-contained, specify structured Markdown/JSON deliverables, and set `"enable_critique": true` on high-value tasks so a different model automatically red-teams the draft.
- Re-running with the same `--state-dir` automatically resumes from `results.jsonl` and skips completed `task_id`s.
- For provider recipes (OpenRouter, NVIDIA NIM, Groq, Ollama, MLX, vLLM), paid-fallback defense, and red-blue task patterns, read [references/config-and-recipes.md](references/config-and-recipes.md).
