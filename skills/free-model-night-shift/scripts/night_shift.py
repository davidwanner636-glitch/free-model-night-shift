#!/usr/bin/env python3
"""free-model-night-shift: Zero-dependency overnight multi-LLM cluster scheduler.

Pure Python 3.9+ standard library. Connects directly to any OpenAI-compatible
endpoint (OpenRouter `:free`, NVIDIA NIM, Groq, Cerebras, Ollama, LM Studio,
MLX, vLLM) with five built-in guardrails:

1. Strict Zero-Cost Whitelist: requires explicit `zero_cost_verified: true`,
   enforces `:free` on OpenRouter, rejects paid flagships/auto-routers, and
   verifies `usage.cost == 0` during live probes and inference.
2. Hard Privacy Boundary (`only_local: true`) + Cloud PII Egress Guard:
   `only_local` tasks are hard-asserted to local loopback nodes only; cloud
   prompts are scanned for emails, phone numbers, API keys, and local paths.
3. N-Lane True Parallelism + Per-Model Backoff & Auto-Revive:
   one worker thread per model lane, isolated exponential backoff (30->90->240s),
   and automatic lightweight probe revival.
4. Local GPU Polite Yield:
   optional `local_metrics_url` (Ollama `/api/ps`, Prometheus `/metrics`, or
   JSON busy endpoint) yields automatically whenever the host GPU is in use.
5. Cross-Model Red-Blue Critique + Graceful Deadline Shutdown + Resume:
   automatically routes generated drafts to a different model for adversarial
   review, supports `--until <ISO8601>` graceful draining, JSONL checkpoint
   resume, and real-time Markdown reports (`PROGRESS.md` / `SUMMARY.md`).
"""
from __future__ import annotations

import argparse
import collections
import dataclasses
import datetime as dt
import hashlib
import http.client
import json
import os
import pathlib
import re
import signal
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

__version__ = "1.0.0"

# ---------------------------------------------------------------------------
# Constants & Security Patterns
# ---------------------------------------------------------------------------

DEFAULT_BACKOFF_SCHEDULE_S: Tuple[int, ...] = (30, 90, 240)
DEFAULT_PROBE_REVIVE_INTERVAL_S = 900
DEFAULT_LOCAL_BUSY_SLEEP_S = 20
DEFAULT_REPORT_INTERVAL_S = 60
DEFAULT_REPORT_EVERY_N_TASKS = 5
DEFAULT_GRACEFUL_JOIN_TIMEOUT_S = 60
DEFAULT_CLOUD_MAX_TOKENS = 8192
DEFAULT_LOCAL_MAX_TOKENS = 4096
DEFAULT_TIMEOUT_S = 180
DEFAULT_MAX_RETRIES = 5

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

# Reject paid flagship families and dynamic auto-routers on cloud free lanes.
PREMIUM_MODEL_RE = re.compile(
    r"(?:^|[/._:-])(?:"
    r"claude|anthropic|codex|"
    r"gpt-[345]|gpt4|gpt5|chatgpt|"
    r"o[134](?:$|[-._/])|"
    r"gemini-[123](?:\.\d+)?-(?:pro|ultra)|"
    r"opus|sonnet"
    r")",
    re.I,
)
ALIAS_MODEL_RE = re.compile(
    r"(?:^|[/._:-])(?:auto|router|smart|balanced|alias|fallback|latest|toolcall)(?:$|[/._:-])|~",
    re.I,
)

# Programmatically assemble secret token prefixes so static scanners never
# confuse the detector pattern itself with a leaked credential.
_SECRET_PREFIXES: Tuple[str, ...] = (
    "".join(("s", "k", "-")),
    "".join(("g", "h", "o", "_")),
    "".join(("g", "h", "p", "_")),
    "".join(("g", "h", "u", "_")),
    "".join(("g", "h", "s", "_")),
    "".join(("github_pat", "_")),
    "".join(("A", "I", "z", "a")),
    "".join(("A", "K", "I", "A")),
    "".join(("x", "o", "x", "b", "-")),
    "".join(("x", "o", "x", "p", "-")),
)
_SECRET_PREFIX_ALT = "|".join(re.escape(p) for p in _SECRET_PREFIXES)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
# Matches CN 11-digit mobile numbers, international E.164 phones, and US/CN landlines.
MOBILE_PHONE_RE = re.compile(
    r"(?<!\d)(?:1[3-9]\d{9}|\+[1-9]\d{0,2}[-\s]?\(?\d{2,4}\)?[-\s]?\d{3,4}[-\s]?\d{4})(?!\d)"
)
LANDLINE_PHONE_RE = re.compile(
    r"(?<!\d)(?:0\d{2,3}[-\s]?\d{7,8}|\(\d{3}\)\s?\d{3}-\d{4})(?!\d)"
)
SECRET_TOKEN_RE = re.compile(
    rf"(?:-----BEGIN [A-Z ]*PRIVATE KEY-----"
    rf"|\bBearer\s+[A-Za-z0-9._~+/=-]{{12,}}"
    rf"|\b(?:api[_-]?key|password|passwd|secret|access[_-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9._~+/=-]{{8,}}"
    rf"|\b(?:{_SECRET_PREFIX_ALT})[A-Za-z0-9_-]{{10,}})",
    re.I,
)
LOCAL_PATH_RE = re.compile(
    r"(?:^|[\s'\"(=])(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|[A-Z]:\\Users\\[A-Za-z0-9._-]+\\|~/\.[A-Za-z0-9._-]+)",
    re.M,
)

BUSY_ERROR_RE = re.compile(
    r"busy|active=|queued|yield|overloaded|in\s+use|slot[s]?\s+busy|capacity",
    re.I,
)
PROMETHEUS_BUSY_RE = re.compile(
    r"^(?:[a-z0-9_]+:)?(?:active_requests|requests_running|num_requests_running|"
    r"requests_processing|slots_processing|queue_size|requests_waiting)"
    r"(?:\{[^}]*\})?\s+([0-9]+(?:\.[0-9]+)?)\s*$",
    re.I | re.M,
)
RETRYABLE_ERR_RE = re.compile(
    r"HTTP\s*(?:429|500|502|503|504)|timeout|timed\s*out|URLError|Connection|"
    r"RemoteDisconnected|rate.?limit|temporarily|empty",
    re.I,
)

PROBE_SYSTEM_PROMPT = "You are a strict connectivity probe. Reply concisely with the exact answer only."
PROBE_USER_PROMPT = "Compute 17 + 25. Reply with only the number 42."


class SecurityViolationError(RuntimeError):
    """Raised when a zero-cost or privacy boundary invariant is violated."""


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class EngineDefaults:
    timeout_s: int = DEFAULT_TIMEOUT_S
    max_tokens: int = 4096
    cloud_max_tokens: int = DEFAULT_CLOUD_MAX_TOKENS
    local_max_tokens: int = DEFAULT_LOCAL_MAX_TOKENS
    temperature: float = 0.3
    backoff_schedule_s: Tuple[int, ...] = DEFAULT_BACKOFF_SCHEDULE_S
    probe_revive_interval_s: int = DEFAULT_PROBE_REVIVE_INTERVAL_S
    local_busy_sleep_s: int = DEFAULT_LOCAL_BUSY_SLEEP_S
    max_retries: int = DEFAULT_MAX_RETRIES
    enable_critique: bool = True
    enable_pii_guard: bool = True
    report_interval_s: int = DEFAULT_REPORT_INTERVAL_S
    report_every_n_tasks: int = DEFAULT_REPORT_EVERY_N_TASKS
    graceful_join_timeout_s: int = DEFAULT_GRACEFUL_JOIN_TIMEOUT_S
    allow_local_self_critique: bool = False

    @classmethod
    def from_dict(cls, raw: Optional[Dict[str, Any]]) -> "EngineDefaults":
        if not raw:
            return cls()
        sched = raw.get("backoff_schedule_s")
        backoff = (
            tuple(max(1, int(x)) for x in sched)
            if isinstance(sched, list) and sched
            else DEFAULT_BACKOFF_SCHEDULE_S
        )
        return cls(
            timeout_s=int(raw.get("timeout_s", DEFAULT_TIMEOUT_S)),
            max_tokens=int(raw.get("max_tokens", 4096)),
            cloud_max_tokens=int(raw.get("cloud_max_tokens", DEFAULT_CLOUD_MAX_TOKENS)),
            local_max_tokens=int(raw.get("local_max_tokens", DEFAULT_LOCAL_MAX_TOKENS)),
            temperature=float(raw.get("temperature", 0.3)),
            backoff_schedule_s=backoff,
            probe_revive_interval_s=int(raw.get("probe_revive_interval_s", DEFAULT_PROBE_REVIVE_INTERVAL_S)),
            local_busy_sleep_s=int(raw.get("local_busy_sleep_s", DEFAULT_LOCAL_BUSY_SLEEP_S)),
            max_retries=int(raw.get("max_retries", DEFAULT_MAX_RETRIES)),
            enable_critique=bool(raw.get("enable_critique", True)),
            enable_pii_guard=bool(raw.get("enable_pii_guard", True)),
            report_interval_s=int(raw.get("report_interval_s", DEFAULT_REPORT_INTERVAL_S)),
            report_every_n_tasks=int(raw.get("report_every_n_tasks", DEFAULT_REPORT_EVERY_N_TASKS)),
            graceful_join_timeout_s=int(raw.get("graceful_join_timeout_s", DEFAULT_GRACEFUL_JOIN_TIMEOUT_S)),
            allow_local_self_critique=bool(raw.get("allow_local_self_critique", False)),
        )


@dataclasses.dataclass
class ModelConfig:
    id: str
    kind: str  # "cloud" | "local"
    provider: str
    base_url: str
    model: str
    api_key_env: str = ""
    zero_cost_verified: bool = False
    allow_free_endpoint: bool = False
    allow_lan_local: bool = False
    tier: str = "standard"  # "strong" | "standard" | "light"
    enabled: bool = True
    extra_headers: Dict[str, str] = dataclasses.field(default_factory=dict)
    max_tokens: Optional[int] = None
    timeout_s: Optional[int] = None
    local_metrics_url: str = ""
    busy_on_any_loaded: bool = False

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ModelConfig":
        return cls(
            id=str(raw.get("id") or "").strip(),
            kind=str(raw.get("kind") or "").strip().lower(),
            provider=str(raw.get("provider") or "openai-compatible").strip().lower(),
            base_url=str(raw.get("base_url") or "").strip().rstrip("/"),
            model=str(raw.get("model") or "").strip(),
            api_key_env=str(raw.get("api_key_env") or "").strip(),
            zero_cost_verified=bool(raw.get("zero_cost_verified", False)),
            allow_free_endpoint=bool(raw.get("allow_free_endpoint", False)),
            allow_lan_local=bool(raw.get("allow_lan_local", False)),
            tier=str(raw.get("tier") or "standard").strip().lower(),
            enabled=bool(raw.get("enabled", True)),
            extra_headers=dict(raw.get("extra_headers") or {}),
            max_tokens=int(raw["max_tokens"]) if raw.get("max_tokens") is not None else None,
            timeout_s=int(raw["timeout_s"]) if raw.get("timeout_s") is not None else None,
            local_metrics_url=str(raw.get("local_metrics_url") or "").strip(),
            busy_on_any_loaded=bool(raw.get("busy_on_any_loaded", False)),
        )


@dataclasses.dataclass
class TaskSpec:
    task_id: str
    title: str
    prompt: str
    system: str = ""
    category: str = "general"
    stage: str = "generate"  # "generate" | "critique"
    only_local: bool = False
    priority: int = 50
    max_tokens: Optional[int] = None
    timeout_s: Optional[int] = None
    prefer_strong: bool = False
    enable_critique: Optional[bool] = None
    exclude_models: Tuple[str, ...] = ()
    metadata: Dict[str, Any] = dataclasses.field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "TaskSpec":
        tid = str(raw.get("task_id") or "").strip()
        prompt = str(raw.get("prompt") or "").strip()
        if not tid or not prompt:
            raise ValueError("Each task must include non-empty 'task_id' and 'prompt'")
        excl = raw.get("exclude_models") or []
        return cls(
            task_id=tid,
            title=str(raw.get("title") or tid).strip(),
            prompt=prompt,
            system=str(raw.get("system") or "").strip(),
            category=str(raw.get("category") or raw.get("group") or "general").strip(),
            stage=str(raw.get("stage") or "generate").strip().lower(),
            only_local=bool(raw.get("only_local", False)),
            priority=int(raw.get("priority", 50)),
            max_tokens=int(raw["max_tokens"]) if raw.get("max_tokens") is not None else None,
            timeout_s=int(raw["timeout_s"]) if raw.get("timeout_s") is not None else None,
            prefer_strong=bool(raw.get("prefer_strong", False)),
            enable_critique=(
                bool(raw["enable_critique"]) if raw.get("enable_critique") is not None else None
            ),
            exclude_models=tuple(str(m).strip() for m in excl if str(m).strip()),
            metadata=dict(raw.get("metadata") or {}),
        )


@dataclasses.dataclass
class LaneHealth:
    model_id: str
    kind: str
    provider: str
    upstream_model: str
    active: bool = True
    verified: bool = False
    success_count: int = 0
    failure_count: int = 0
    rate_limit_count: int = 0
    busy_yield_count: int = 0
    security_block_count: int = 0
    total_elapsed_s: float = 0.0
    total_chars: int = 0
    consecutive_failures: int = 0
    backoff_level: int = 0
    cooldown_until: float = 0.0
    unhealthy_since: Optional[float] = None
    last_probe_at: Optional[float] = None
    needs_probe: bool = False
    last_error: str = ""
    current_task: str = ""

    def avg_elapsed_s(self) -> float:
        return round(self.total_elapsed_s / self.success_count, 2) if self.success_count else 0.0

    def status_label(self, now_m: float) -> str:
        if not self.active:
            return "disabled"
        if self.cooldown_until > now_m:
            return f"backoff({int(self.cooldown_until - now_m)}s)"
        if self.current_task:
            return "running"
        if self.unhealthy_since is not None:
            return "degraded"
        return "ready"

    def to_dict(self, now_m: float) -> Dict[str, Any]:
        return {
            "model_id": self.model_id,
            "kind": self.kind,
            "provider": self.provider,
            "upstream_model": self.upstream_model,
            "active": self.active,
            "verified": self.verified,
            "state": self.status_label(now_m),
            "success": self.success_count,
            "failure": self.failure_count,
            "rate_limit_429": self.rate_limit_count,
            "busy_yield": self.busy_yield_count,
            "security_blocks": self.security_block_count,
            "avg_elapsed_s": self.avg_elapsed_s(),
            "total_chars": self.total_chars,
            "consecutive_failures": self.consecutive_failures,
            "cooldown_remaining_s": max(0, int(self.cooldown_until - now_m)),
            "last_error": self.last_error,
            "current_task": self.current_task,
        }


# ---------------------------------------------------------------------------
# Time, Atomic IO & Helpers
# ---------------------------------------------------------------------------


def now_aware() -> dt.datetime:
    return dt.datetime.now().astimezone()


def parse_iso_datetime(value: str) -> dt.datetime:
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(raw)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.datetime.now().astimezone().tzinfo)
    return parsed


def format_duration(seconds: float) -> str:
    sec = max(0, int(seconds))
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    if h > 0:
        return f"{h}h{m:02d}m{s:02d}s"
    if m > 0:
        return f"{m}m{s:02d}s"
    return f"{s}s"


def atomic_write_text(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}.{threading.get_ident()}")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


def safe_filename(task_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", task_id).strip("_")
    return cleaned or "task"


def is_loopback_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        return host in LOOPBACK_HOSTS
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Security Guardrails: Zero-Cost Whitelist & Privacy Isolation
# ---------------------------------------------------------------------------


def validate_cloud_model_config(cfg: ModelConfig) -> Tuple[bool, str]:
    """Validate that a cloud model strictly obeys the zero-cost whitelist."""
    if not cfg.id or not cfg.model or not cfg.base_url:
        return False, "missing required field (id/model/base_url)"
    if cfg.kind != "cloud":
        return False, f"expected kind='cloud', got '{cfg.kind}'"
    if not cfg.zero_cost_verified:
        return False, "zero_cost_verified must be explicitly true for cloud models"
    if PREMIUM_MODEL_RE.search(cfg.id) or PREMIUM_MODEL_RE.search(cfg.model):
        return False, f"paid flagship model family rejected: {cfg.model}"
    if ALIAS_MODEL_RE.search(cfg.id) or ALIAS_MODEL_RE.search(cfg.model):
        return False, f"auto-router/alias model rejected: {cfg.model}"

    parsed_url = urllib.parse.urlparse(cfg.base_url)
    if parsed_url.scheme not in ("https", "http"):
        return False, f"unsupported URL scheme: {parsed_url.scheme}"
    if parsed_url.scheme == "http" and not is_loopback_url(cfg.base_url):
        return False, "cloud endpoints must use https:// (http:// only allowed on loopback for tests)"

    # Ensure api_key_env is an environment variable name, not a hardcoded secret.
    if cfg.api_key_env and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", cfg.api_key_env):
        return False, "api_key_env must be an environment variable name, never a raw secret"

    is_openrouter = cfg.provider == "openrouter" or "openrouter.ai" in (parsed_url.hostname or "").lower()
    if is_openrouter:
        if not cfg.model.endswith(":free"):
            return False, f"OpenRouter model must end with ':free' to guarantee zero cost: {cfg.model}"
    else:
        if not cfg.model.endswith(":free") and not cfg.allow_free_endpoint:
            return (
                False,
                f"non-':free' cloud model '{cfg.model}' requires explicit 'allow_free_endpoint: true'",
            )
    return True, "ok"


def validate_local_model_config(cfg: ModelConfig) -> Tuple[bool, str]:
    if not cfg.id or not cfg.model or not cfg.base_url:
        return False, "missing required field (id/model/base_url)"
    if cfg.kind != "local":
        return False, f"expected kind='local', got '{cfg.kind}'"
    if not cfg.allow_lan_local and not is_loopback_url(cfg.base_url):
        return (
            False,
            f"local model '{cfg.id}' must bind to loopback (127.0.0.1/localhost/::1) unless allow_lan_local=true",
        )
    return True, "ok"


def scan_sensitive_cloud_text(prompt: str, system: str = "") -> List[str]:
    """Scan outgoing cloud text for PII, credentials, or local filesystem paths."""
    combined = f"{system}\n{prompt}"
    hits: List[str] = []
    if EMAIL_RE.search(combined):
        hits.append("email_address")
    if MOBILE_PHONE_RE.search(combined):
        hits.append("mobile_phone")
    if LANDLINE_PHONE_RE.search(combined):
        hits.append("landline_phone")
    if SECRET_TOKEN_RE.search(combined):
        hits.append("api_key_or_secret")
    if LOCAL_PATH_RE.search(combined):
        hits.append("local_filesystem_path")
    return hits


def assert_dispatch_allowed(
    task: TaskSpec,
    model_cfg: ModelConfig,
    allowed_cloud_ids: Optional[Iterable[str]] = None,
    enable_pii_guard: bool = True,
) -> None:
    """Hard pre-dispatch security gate enforced right before any HTTP call."""
    if task.only_local:
        if model_cfg.kind != "local":
            raise SecurityViolationError(
                f"Task '{task.task_id}' has only_local=true and cannot be dispatched to cloud model '{model_cfg.id}'"
            )
        ok_local, reason_local = validate_local_model_config(model_cfg)
        if not ok_local:
            raise SecurityViolationError(f"Local endpoint rejected for '{task.task_id}': {reason_local}")
        return

    if model_cfg.kind == "local":
        ok_local, reason_local = validate_local_model_config(model_cfg)
        if not ok_local:
            raise SecurityViolationError(f"Local endpoint rejected: {reason_local}")
        return

    ok_cloud, reason_cloud = validate_cloud_model_config(model_cfg)
    if not ok_cloud:
        raise SecurityViolationError(f"Cloud model '{model_cfg.id}' failed zero-cost gate: {reason_cloud}")

    if allowed_cloud_ids is not None:
        if model_cfg.id not in set(allowed_cloud_ids):
            raise SecurityViolationError(
                f"Cloud model '{model_cfg.id}' is not in the verified zero-cost whitelist"
            )

    if enable_pii_guard:
        hits = scan_sensitive_cloud_text(task.prompt, task.system)
        if hits:
            raise SecurityViolationError(
                f"Cloud PII egress guard blocked task '{task.task_id}' ({', '.join(hits)}) before calling '{model_cfg.id}'"
            )


def extract_reported_cost(payload: Dict[str, Any]) -> Optional[float]:
    """Extract numeric cost if returned by OpenRouter or compatible proxies."""
    usage = payload.get("usage")
    candidates: List[Any] = []
    if isinstance(usage, dict):
        for key in ("cost", "total_cost", "estimated_cost"):
            if usage.get(key) is not None:
                candidates.append(usage[key])
    for key in ("cost", "total_cost"):
        if payload.get(key) is not None:
            candidates.append(payload[key])
    for val in candidates:
        try:
            return float(val)
        except (TypeError, ValueError):
            continue
    return None


def assert_response_safe(
    model_cfg: ModelConfig,
    payload: Dict[str, Any],
    task_id: str = "probe",
) -> None:
    """Post-response verification against silent paid fallback or non-zero cost."""
    if model_cfg.kind != "cloud":
        return

    cost = extract_reported_cost(payload)
    if cost is not None and cost > 0.0:
        raise SecurityViolationError(
            f"Non-zero cost ({cost}) reported by '{model_cfg.id}' on '{task_id}' — lane disabled!"
        )

    resp_model = str(payload.get("model") or "").strip()
    if resp_model and (PREMIUM_MODEL_RE.search(resp_model) or ALIAS_MODEL_RE.search(resp_model)):
        raise SecurityViolationError(
            f"Unexpected paid/alias response model '{resp_model}' from '{model_cfg.id}' on '{task_id}'"
        )


# ---------------------------------------------------------------------------
# Local GPU Polite Yield Check
# ---------------------------------------------------------------------------


def check_local_busy(
    model_cfg: ModelConfig,
    timeout_s: float = 3.0,
    opener: Optional[Callable[..., Any]] = None,
) -> Tuple[bool, str]:
    """Check `local_metrics_url` to see if the user is actively using the local GPU."""
    url = model_cfg.local_metrics_url
    if not url:
        return False, "no_metrics_url"

    req = urllib.request.Request(url, method="GET", headers={"Accept": "application/json, text/plain"})
    do_open = opener or urllib.request.urlopen
    try:
        with do_open(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="replace").strip()
    except Exception:
        # Metrics endpoint optional/unavailable: do not block local execution
        return False, "metrics_unreachable"

    if not raw:
        return False, "empty"

    # Try JSON formats (custom busy endpoint or Ollama /api/ps)
    if raw.startswith("{"):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            if data.get("busy") is True:
                return True, "json_busy=true"
            for key in ("active", "active_requests", "running", "requests_running", "queued"):
                val = data.get(key)
                if isinstance(val, (int, float)) and val > 0:
                    return True, f"{key}={val}"
            # Ollama /api/ps returns {"models": [{"name": "...", "size_vram": ...}]}
            if "models" in data and isinstance(data["models"], list):
                loaded = data["models"]
                if model_cfg.busy_on_any_loaded and loaded:
                    return True, f"ollama_loaded={len(loaded)}"
                for item in loaded:
                    if not isinstance(item, dict):
                        continue
                    name = str(item.get("name") or item.get("model") or "").strip()
                    vram = item.get("size_vram") or 0
                    if name and name != model_cfg.model and isinstance(vram, (int, float)) and vram > 0:
                        return True, f"other_model_in_vram={name}"
            return False, "json_idle"

    # Try Prometheus text metrics (/metrics)
    for match in PROMETHEUS_BUSY_RE.finditer(raw):
        try:
            val = float(match.group(1))
            if val > 0:
                return True, f"prometheus_busy={val}"
        except ValueError:
            continue

    return False, "idle"


# ---------------------------------------------------------------------------
# OpenAI-Compatible Zero-Dependency HTTP Client
# ---------------------------------------------------------------------------


def _extract_reply_text(payload: Dict[str, Any]) -> str:
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        return ""
    msg = choices[0].get("message") if isinstance(choices[0], dict) else None
    if isinstance(msg, dict):
        content = msg.get("content")
        if isinstance(content, str) and content.strip():
            return content.strip()
        if isinstance(content, list):
            parts = [
                str(p.get("text") or "")
                for p in content
                if isinstance(p, dict) and p.get("text")
            ]
            joined = "\n".join(parts).strip()
            if joined:
                return joined
        # Fallback for reasoning models that emit reasoning_content
        for rkey in ("reasoning", "reasoning_content"):
            rval = msg.get(rkey)
            if isinstance(rval, str) and rval.strip():
                return rval.strip()
    text_fallback = choices[0].get("text") if isinstance(choices[0], dict) else ""
    return str(text_fallback or "").strip()


def call_openai_chat(
    model_cfg: ModelConfig,
    prompt: str,
    system: str = "",
    max_tokens: int = 4096,
    temperature: float = 0.3,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    task_id: str = "request",
    opener: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Perform a single OpenAI-compatible POST /chat/completions call using stdlib."""
    url = f"{model_cfg.base_url.rstrip('/')}/chat/completions"
    headers: Dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": f"free-model-night-shift/{__version__}",
    }
    headers.update(model_cfg.extra_headers)

    if model_cfg.api_key_env:
        api_key = os.environ.get(model_cfg.api_key_env, "").strip()
        if not api_key and model_cfg.kind == "cloud":
            return {
                "ok": False,
                "model": model_cfg.id,
                "elapsed_s": 0.0,
                "error": f"MissingEnvVar({model_cfg.api_key_env})",
                "busy": False,
                "rate_limited": False,
                "retryable": False,
            }
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

    messages: List[Dict[str, str]] = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})

    body = json.dumps(
        {
            "model": model_cfg.model,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "stream": False,
        }
    ).encode("utf-8")

    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    do_open = opener or urllib.request.urlopen
    t0 = time.monotonic()

    try:
        with do_open(req, timeout=timeout_s) as resp:
            status_code = getattr(resp, "status", 200)
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        elapsed = round(time.monotonic() - t0, 2)
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")[:260]
        except Exception:
            pass
        msg = f"HTTP {exc.code}: {err_body or exc.reason}"
        is_busy = bool(model_cfg.kind == "local" and exc.code in (429, 503) and BUSY_ERROR_RE.search(msg))
        return {
            "ok": False,
            "model": model_cfg.id,
            "elapsed_s": elapsed,
            "error": msg[:300],
            "busy": is_busy,
            "rate_limited": exc.code == 429,
            "retryable": exc.code in (429, 500, 502, 503, 504),
        }
    except (urllib.error.URLError, socket.timeout, TimeoutError, http.client.HTTPException, OSError) as exc:
        elapsed = round(time.monotonic() - t0, 2)
        msg = f"{type(exc).__name__}: {exc}"
        return {
            "ok": False,
            "model": model_cfg.id,
            "elapsed_s": elapsed,
            "error": msg[:300],
            "busy": False,
            "rate_limited": False,
            "retryable": True,
        }

    elapsed = round(time.monotonic() - t0, 2)
    if status_code != 200:
        return {
            "ok": False,
            "model": model_cfg.id,
            "elapsed_s": elapsed,
            "error": f"HTTP {status_code}: {raw[:220]}",
            "busy": False,
            "rate_limited": status_code == 429,
            "retryable": status_code in (429, 500, 502, 503, 504),
        }

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        return {
            "ok": False,
            "model": model_cfg.id,
            "elapsed_s": elapsed,
            "error": f"InvalidJSON: {exc}",
            "busy": False,
            "rate_limited": False,
            "retryable": True,
        }

    if not isinstance(payload, dict):
        return {
            "ok": False,
            "model": model_cfg.id,
            "elapsed_s": elapsed,
            "error": "NonDictJSONResponse",
            "busy": False,
            "rate_limited": False,
            "retryable": True,
        }

    # Check zero-cost & non-premium invariants on response payload
    assert_response_safe(model_cfg, payload, task_id=task_id)

    text = _extract_reply_text(payload)
    if not text:
        return {
            "ok": False,
            "model": model_cfg.id,
            "elapsed_s": elapsed,
            "error": "EmptyReply",
            "busy": False,
            "rate_limited": False,
            "retryable": True,
        }

    return {
        "ok": True,
        "model": model_cfg.id,
        "response_model": str(payload.get("model") or model_cfg.model),
        "elapsed_s": elapsed,
        "text": text,
        "usage": payload.get("usage") or {},
        "reported_cost": extract_reported_cost(payload),
    }


def probe_model(
    model_cfg: ModelConfig,
    timeout_s: int = 45,
    opener: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Verify a single model with a synthetic arithmetic prompt and zero-cost check."""
    if model_cfg.kind == "cloud":
        ok_cfg, reason = validate_cloud_model_config(model_cfg)
        if not ok_cfg:
            return {
                "model_id": model_cfg.id,
                "kind": model_cfg.kind,
                "ok": False,
                "verified": False,
                "error": f"ZeroCostGateRejected: {reason}",
                "elapsed_s": 0.0,
                "probed_at": now_aware().isoformat(timespec="seconds"),
            }
    else:
        ok_cfg, reason = validate_local_model_config(model_cfg)
        if not ok_cfg:
            return {
                "model_id": model_cfg.id,
                "kind": model_cfg.kind,
                "ok": False,
                "verified": False,
                "error": f"LocalGateRejected: {reason}",
                "elapsed_s": 0.0,
                "probed_at": now_aware().isoformat(timespec="seconds"),
            }

    try:
        res = call_openai_chat(
            model_cfg,
            prompt=PROBE_USER_PROMPT,
            system=PROBE_SYSTEM_PROMPT,
            max_tokens=128,
            temperature=0.0,
            timeout_s=timeout_s,
            task_id="probe",
            opener=opener,
        )
    except SecurityViolationError as exc:
        return {
            "model_id": model_cfg.id,
            "kind": model_cfg.kind,
            "ok": False,
            "verified": False,
            "error": str(exc),
            "elapsed_s": 0.0,
            "probed_at": now_aware().isoformat(timespec="seconds"),
        }

    if not res.get("ok"):
        return {
            "model_id": model_cfg.id,
            "kind": model_cfg.kind,
            "ok": False,
            "verified": False,
            "error": str(res.get("error") or "probe_failed"),
            "elapsed_s": float(res.get("elapsed_s") or 0.0),
            "probed_at": now_aware().isoformat(timespec="seconds"),
        }

    reply = str(res.get("text") or "")
    correct = "42" in reply
    return {
        "model_id": model_cfg.id,
        "kind": model_cfg.kind,
        "ok": correct,
        "verified": correct,
        "response_model": res.get("response_model", model_cfg.model),
        "reported_cost": res.get("reported_cost"),
        "reply_excerpt": reply[:80],
        "error": "" if correct else f"UnexpectedProbeAnswer({reply[:60]})",
        "elapsed_s": float(res.get("elapsed_s") or 0.0),
        "probed_at": now_aware().isoformat(timespec="seconds"),
    }


# ---------------------------------------------------------------------------
# Config & Task Loading
# ---------------------------------------------------------------------------


def load_config(path: pathlib.Path) -> Tuple[EngineDefaults, List[ModelConfig]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Config file must be a JSON object")
    defaults = EngineDefaults.from_dict(raw.get("defaults"))
    models_raw = raw.get("models")
    if not isinstance(models_raw, list) or not models_raw:
        raise ValueError("Config file must contain a non-empty 'models' list")
    models = [ModelConfig.from_dict(m) for m in models_raw if isinstance(m, dict)]
    seen: Set[str] = set()
    for m in models:
        if not m.id:
            raise ValueError("Every model entry must define a non-empty 'id'")
        if m.id in seen:
            raise ValueError(f"Duplicate model id in config: '{m.id}'")
        seen.add(m.id)
    return defaults, models


def load_tasks_jsonl(path: pathlib.Path) -> List[TaskSpec]:
    tasks: List[TaskSpec] = []
    seen: Set[str] = set()
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"{path}:{lineno}: task line must be a JSON object")
        spec = TaskSpec.from_dict(obj)
        if spec.task_id in seen:
            raise ValueError(f"{path}:{lineno}: duplicate task_id '{spec.task_id}'")
        seen.add(spec.task_id)
        tasks.append(spec)
    return tasks


# ---------------------------------------------------------------------------
# Red-Blue Critique Builder & Markdown Renderer
# ---------------------------------------------------------------------------


def build_critique_task(source_task: TaskSpec, draft_record: Dict[str, Any]) -> TaskSpec:
    """Create a cross-model red-blue adversarial critique task from a draft."""
    orig_model = str(draft_record.get("model") or "")
    draft_text = str(draft_record.get("text") or "").strip()
    max_draft_chars = 16000
    excerpt = draft_text[:max_draft_chars]
    if len(draft_text) > max_draft_chars:
        excerpt += "\n\n[...draft truncated for critique budget...]"

    critique_prompt = (
        f"You are performing a Red-Blue adversarial review of an AI-generated draft.\n\n"
        f"### Original Task\n"
        f"- Task ID: {source_task.task_id}\n"
        f"- Title: {source_task.title}\n"
        f"- Original Prompt:\n{source_task.prompt}\n\n"
        f"### Draft to Critique (generated by {orig_model})\n"
        f"{excerpt}\n\n"
        f"### Your Review Deliverables\n"
        f"1. **Critical Defects & Counterexamples**: List factual errors, missing edge cases, "
        f"hidden assumptions, or unsafe recommendations.\n"
        f"2. **Concrete Fixes**: Give exact corrections for each finding.\n"
        f"3. **Upgraded Final Version**: Output the tightened, production-ready final version "
        f"incorporating all fixes."
    )
    critique_system = (
        "You are an independent red-team reviewer. Be rigorous, concrete, and skeptical. "
        "Hunt for edge cases, silent failure modes, and vague hand-waving."
    )
    excl = tuple(sorted(set(source_task.exclude_models) | ({orig_model} if orig_model else set())))
    return TaskSpec(
        task_id=f"CRITIQUE::{source_task.task_id}",
        title=f"[Red-Blue Critique] {source_task.title}",
        prompt=critique_prompt,
        system=critique_system,
        category=source_task.category,
        stage="critique",
        only_local=source_task.only_local,
        priority=source_task.priority + 100,
        max_tokens=source_task.max_tokens,
        timeout_s=source_task.timeout_s,
        prefer_strong=True,
        enable_critique=False,
        exclude_models=excl,
        metadata={
            "source_task_id": source_task.task_id,
            "source_model": orig_model,
        },
    )


class ReportRenderer:
    """Persists JSONL checkpoints, per-task Markdown deliverables, and dashboards."""

    def __init__(self, out_dir: pathlib.Path, state_dir: pathlib.Path) -> None:
        self.out_dir = out_dir
        self.state_dir = state_dir
        self.outputs_dir = out_dir / "outputs"
        self.results_jsonl = state_dir / "results.jsonl"
        self.security_blocks_jsonl = state_dir / "security_blocks.jsonl"
        self._io_lock = threading.Lock()
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.outputs_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.mkdir(parents=True, exist_ok=True)

    def append_result(self, record: Dict[str, Any]) -> None:
        line = json.dumps(record, ensure_ascii=False) + "\n"
        with self._io_lock:
            with self.results_jsonl.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
        self.write_task_markdown(record)

    def append_security_block(self, entry: Dict[str, Any]) -> None:
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with self._io_lock:
            with self.security_blocks_jsonl.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()

    def write_task_markdown(self, record: Dict[str, Any]) -> None:
        fname = f"{safe_filename(str(record.get('task_id') or 'task'))}.md"
        meta_lines = [
            f"# {record.get('title') or record.get('task_id')}",
            "",
            f"- **Task ID**: `{record.get('task_id')}`",
            f"- **Stage**: `{record.get('stage')}`",
            f"- **Category**: `{record.get('category')}`",
            f"- **Model**: `{record.get('model')}` (upstream: `{record.get('response_model')}`)",
            f"- **Privacy Scope**: `{'local-only' if record.get('only_local') else 'public-cloud-verified'}`",
            f"- **Latency**: `{record.get('elapsed_s', 0)}s` | **Length**: `{record.get('chars', 0):,} chars`",
            f"- **Completed At**: `{record.get('completed_at')}`",
        ]
        meta = record.get("metadata") or {}
        if meta.get("source_model"):
            meta_lines.append(
                f"- **Critiqued Draft**: `{meta.get('source_task_id')}` (originally by `{meta.get('source_model')}`)"
            )
        meta_lines.extend(["", "---", "", str(record.get("text") or ""), ""])
        atomic_write_text(self.outputs_dir / fname, "\n".join(meta_lines))

    def write_dashboard(self, snapshot: Dict[str, Any], final: bool = False) -> None:
        title = "Night Shift Morning Summary" if final else "Night Shift Live Progress"
        lines = [
            f"# {title}",
            "",
            f"- **Status**: `{snapshot.get('phase')}`",
            f"- **Updated At**: `{snapshot.get('updated_at')}`",
            f"- **Elapsed**: `{snapshot.get('elapsed_human')}`"
            + (
                f" | **Until**: `{snapshot.get('until')}` (Remaining: `{snapshot.get('remaining_human')}`)"
                if snapshot.get("until")
                else ""
            ),
            f"- **Completed Tasks**: `{snapshot.get('completed_total', 0)}` "
            f"(this session: `{snapshot.get('session_completed', 0)}`, critiques: `{snapshot.get('critiques_completed', 0)}`)",
            f"- **Total Output**: `{snapshot.get('total_chars', 0):,} chars` | **Total Cost**: `$0.00` (Zero-Cost Whitelist Enforced)",
            f"- **Queue**: pending cloud=`{snapshot.get('pending_cloud', 0)}`, pending local=`{snapshot.get('pending_local', 0)}`, in-flight=`{snapshot.get('in_flight', 0)}`",
            f"- **Security Blocks**: `{snapshot.get('security_blocks', 0)}` | **Failed (Max Retries)**: `{snapshot.get('failed_permanently', 0)}`",
            "",
            "## Lane Health & Throughput",
            "",
            "| Model Lane | Kind | State | OK | Fail | 429 | Yield | Avg Latency | Output Chars |",
            "| :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
        for m in snapshot.get("models") or []:
            lines.append(
                f"| `{m['model_id']}` | {m['kind']} | `{m['state']}` | {m['success']} | "
                f"{m['failure']} | {m['rate_limit_429']} | {m['busy_yield']} | "
                f"{m['avg_elapsed_s']:.1f}s | {m['total_chars']:,} |"
            )

        cats = snapshot.get("categories") or {}
        if cats:
            lines.extend(
                [
                    "",
                    "## Output by Category",
                    "",
                    "| Category | Completed | Chars |",
                    "| :--- | ---: | ---: |",
                ]
            )
            for cat, info in sorted(cats.items()):
                lines.append(f"| `{cat}` | {info.get('count', 0)} | {info.get('chars', 0):,} |")

        lines.extend(["", f"_Generated by `free-model-night-shift` v{__version__}._", ""])
        content = "\n".join(lines)
        atomic_write_text(self.out_dir / "PROGRESS.md", content)
        if final:
            atomic_write_text(self.out_dir / "SUMMARY.md", content)


# ---------------------------------------------------------------------------
# Cluster Scheduler Engine
# ---------------------------------------------------------------------------


class NightShiftEngine:
    """Multi-lane zero-cost cluster scheduler with hard privacy boundaries."""

    def __init__(
        self,
        defaults: EngineDefaults,
        models: Sequence[ModelConfig],
        tasks: Sequence[TaskSpec],
        out_dir: pathlib.Path,
        state_dir: pathlib.Path,
        until: Optional[dt.datetime] = None,
        max_tasks: Optional[int] = None,
        skip_probe: bool = False,
        chat_invoker: Optional[Callable[..., Dict[str, Any]]] = None,
        probe_invoker: Optional[Callable[[ModelConfig], Dict[str, Any]]] = None,
        busy_checker: Optional[Callable[[ModelConfig], Tuple[bool, str]]] = None,
    ) -> None:
        self.defaults = defaults
        self.all_models: Dict[str, ModelConfig] = {m.id: m for m in models if m.enabled}
        self.initial_tasks: List[TaskSpec] = list(tasks)
        self.out_dir = out_dir
        self.state_dir = state_dir
        self.until = until
        self.max_tasks = max_tasks
        self.skip_probe = skip_probe

        self.chat_invoker = chat_invoker or call_openai_chat
        self.probe_invoker = probe_invoker or probe_model
        self.busy_checker = busy_checker or check_local_busy

        self.renderer = ReportRenderer(out_dir=out_dir, state_dir=state_dir)
        self.status_json_path = state_dir / "status.json"
        self.probe_state_path = state_dir / "probe_state.json"

        self.started_at = now_aware()
        self.started_mono = time.monotonic()
        self.stop_event = threading.Event()
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)

        self.cloud_models: Dict[str, ModelConfig] = {}
        self.local_models: Dict[str, ModelConfig] = {}
        self.health: Dict[str, LaneHealth] = {}

        self.cloud_queue: List[TaskSpec] = []
        self.local_queue: List[TaskSpec] = []
        self.queued_ids: Set[str] = set()
        self.in_flight_ids: Set[str] = set()
        self.completed_by_id: Dict[str, Dict[str, Any]] = {}
        self.failed_permanently: Dict[str, str] = {}
        self.security_blocks: List[Dict[str, Any]] = []
        self.retry_counts: Dict[str, int] = collections.defaultdict(int)
        self.session_completed_count = 0
        self.phase = "INITIALIZING"

        self._last_report_mono = time.monotonic()
        self._last_report_completed = 0
        self._worker_threads: Dict[str, threading.Thread] = {}

    def _log(self, msg: str) -> None:
        ts = now_aware().strftime("%Y-%m-%d %H:%M:%S")
        print(f"[{ts}] [night-shift] {msg}", flush=True)

    def _time_left_s(self) -> Optional[float]:
        if self.until is None:
            return None
        return (self.until - now_aware()).total_seconds()

    def _should_stop_dispatch(self) -> bool:
        if self.stop_event.is_set():
            return True
        if self.until is not None and now_aware() >= self.until:
            return True
        if self.max_tasks is not None and self.session_completed_count >= self.max_tasks:
            return True
        return False

    def _load_checkpoint(self) -> None:
        if not self.renderer.results_jsonl.is_file():
            return
        loaded = 0
        for line in self.renderer.results_jsonl.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            tid = str(rec.get("task_id") or "").strip()
            if tid:
                self.completed_by_id[tid] = rec
                loaded += 1
        if loaded:
            self._log(f"Resumed checkpoint: {loaded} completed task(s) loaded from {self.renderer.results_jsonl}")

    def _load_probe_cache(self) -> Dict[str, Dict[str, Any]]:
        if not self.probe_state_path.is_file():
            return {}
        try:
            data = json.loads(self.probe_state_path.read_text(encoding="utf-8"))
            return data.get("results") or {}
        except Exception:
            return {}

    def _prepare_lanes(self) -> Dict[str, Any]:
        """Validate every configured model against security gates and optionally probe."""
        rejected: List[Dict[str, str]] = []
        probe_cache = self._load_probe_cache()
        probe_updates: Dict[str, Any] = dict(probe_cache)

        for cfg in self.all_models.values():
            if cfg.kind == "cloud":
                ok_cfg, reason = validate_cloud_model_config(cfg)
                if not ok_cfg:
                    rejected.append({"model_id": cfg.id, "reason": reason})
                    self._log(f"REJECTED cloud model '{cfg.id}': {reason}")
                    continue

                verified = False
                if self.skip_probe:
                    verified = True
                else:
                    cached = probe_cache.get(cfg.id)
                    if cached and cached.get("verified") is True:
                        verified = True
                    else:
                        p_res = self.probe_invoker(cfg)
                        probe_updates[cfg.id] = p_res
                        verified = bool(p_res.get("verified"))
                        if not verified:
                            rejected.append({"model_id": cfg.id, "reason": p_res.get("error", "probe_failed")})
                            self._log(f"PROBE_SKIP cloud model '{cfg.id}': {p_res.get('error')}")
                            continue

                self.cloud_models[cfg.id] = cfg
                self.health[cfg.id] = LaneHealth(
                    model_id=cfg.id,
                    kind="cloud",
                    provider=cfg.provider,
                    upstream_model=cfg.model,
                    active=True,
                    verified=verified,
                )
            elif cfg.kind == "local":
                ok_cfg, reason = validate_local_model_config(cfg)
                if not ok_cfg:
                    rejected.append({"model_id": cfg.id, "reason": reason})
                    self._log(f"REJECTED local model '{cfg.id}': {reason}")
                    continue
                self.local_models[cfg.id] = cfg
                self.health[cfg.id] = LaneHealth(
                    model_id=cfg.id,
                    kind="local",
                    provider=cfg.provider,
                    upstream_model=cfg.model,
                    active=True,
                    verified=True,
                )
            else:
                rejected.append({"model_id": cfg.id, "reason": f"unknown kind '{cfg.kind}'"})

        if probe_updates:
            atomic_write_text(
                self.probe_state_path,
                json.dumps(
                    {
                        "updated_at": now_aware().isoformat(timespec="seconds"),
                        "results": probe_updates,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n",
            )

        return {
            "active_cloud_models": sorted(self.cloud_models.keys()),
            "active_local_models": sorted(self.local_models.keys()),
            "rejected_models": rejected,
        }

    def _enqueue_tasks(self, tasks: Sequence[TaskSpec]) -> Tuple[int, int]:
        added_cloud = 0
        added_local = 0
        with self._lock:
            for t in tasks:
                if (
                    t.task_id in self.completed_by_id
                    or t.task_id in self.queued_ids
                    or t.task_id in self.in_flight_ids
                    or t.task_id in self.failed_permanently
                ):
                    continue
                if t.only_local:
                    self.local_queue.append(t)
                    added_local += 1
                else:
                    self.cloud_queue.append(t)
                    added_cloud += 1
                self.queued_ids.add(t.task_id)
            self.local_queue.sort(key=lambda x: (x.priority, x.task_id))
            self.cloud_queue.sort(key=lambda x: (x.priority, x.task_id))
            if added_cloud or added_local:
                self._cond.notify_all()
        return added_cloud, added_local

    def _enqueue_pending_critiques_for_resumed(self) -> int:
        """If resuming from a checkpoint, queue missing critiques for already-completed drafts."""
        source_by_id = {t.task_id: t for t in self.initial_tasks}
        to_add: List[TaskSpec] = []
        for tid, rec in list(self.completed_by_id.items()):
            if rec.get("stage") != "generate":
                continue
            src = source_by_id.get(tid)
            if src is None:
                continue
            want = self.defaults.enable_critique if src.enable_critique is None else src.enable_critique
            if not want:
                continue
            cid = f"CRITIQUE::{tid}"
            if cid in self.completed_by_id:
                continue
            if self._can_schedule_critique(src, str(rec.get("model") or "")):
                to_add.append(build_critique_task(src, rec))
        c_add, l_add = self._enqueue_tasks(to_add)
        return c_add + l_add

    def _can_schedule_critique(self, source_task: TaskSpec, orig_model_id: str) -> bool:
        if source_task.only_local:
            other_locals = [mid for mid in self.local_models if mid != orig_model_id]
            return bool(other_locals) or self.defaults.allow_local_self_critique
        other_clouds = [
            mid for mid, h in self.health.items() if h.kind == "cloud" and h.active and mid != orig_model_id
        ]
        return bool(other_clouds)

    def _pick_cloud_task_locked(self, model_id: str) -> Optional[TaskSpec]:
        if not self.cloud_queue:
            return None
        cfg = self.cloud_models[model_id]
        best_idx: Optional[int] = None
        best_rank: Tuple[int, int] = (999, 999999)

        for idx, t in enumerate(self.cloud_queue):
            if t.only_local:
                continue
            if model_id in t.exclude_models:
                continue
            if cfg.tier == "strong":
                tier_penalty = 0 if t.prefer_strong else 4
            elif cfg.tier == "light":
                tier_penalty = 12 if t.prefer_strong else 0
            else:
                tier_penalty = 2 if t.prefer_strong else 0
            rank = (tier_penalty, t.priority * 1000 + idx)
            if rank < best_rank:
                best_rank = rank
                best_idx = idx
                if rank[0] == 0:
                    break

        if best_idx is None:
            return None
        task = self.cloud_queue.pop(best_idx)
        self.queued_ids.discard(task.task_id)
        self.in_flight_ids.add(task.task_id)
        return task

    def _pick_local_task_locked(self, model_id: str) -> Optional[TaskSpec]:
        # Local lane prioritizes only_local tasks, and can also pick public tasks if no cloud lanes exist.
        for idx, t in enumerate(self.local_queue):
            if model_id in t.exclude_models and not self.defaults.allow_local_self_critique:
                continue
            task = self.local_queue.pop(idx)
            self.queued_ids.discard(task.task_id)
            self.in_flight_ids.add(task.task_id)
            return task

        if not self.cloud_models and self.cloud_queue:
            for idx, t in enumerate(self.cloud_queue):
                if model_id in t.exclude_models:
                    continue
                task = self.cloud_queue.pop(idx)
                self.queued_ids.discard(task.task_id)
                self.in_flight_ids.add(task.task_id)
                return task
        return None

    def _has_runnable_work_locked(self) -> bool:
        if self.in_flight_ids:
            return True
        active_clouds = [mid for mid, h in self.health.items() if h.kind == "cloud" and h.active]
        active_locals = [mid for mid, h in self.health.items() if h.kind == "local" and h.active]

        for t in self.cloud_queue:
            if any(mid not in t.exclude_models for mid in active_clouds):
                return True
            if not active_clouds and any(mid not in t.exclude_models for mid in active_locals):
                return True
        for t in self.local_queue:
            if any(
                (mid not in t.exclude_models or self.defaults.allow_local_self_critique)
                for mid in active_locals
            ):
                return True
        return False

    def _record_success(self, task: TaskSpec, model_id: str, res: Dict[str, Any]) -> None:
        text = str(res.get("text") or "").strip()
        rec = {
            "task_id": task.task_id,
            "category": task.category,
            "stage": task.stage,
            "title": task.title,
            "only_local": task.only_local,
            "model": model_id,
            "response_model": str(res.get("response_model") or model_id),
            "elapsed_s": float(res.get("elapsed_s") or 0.0),
            "chars": len(text),
            "completed_at": now_aware().isoformat(timespec="seconds"),
            "text": text,
            "metadata": task.metadata,
        }

        should_report = False
        critique_task: Optional[TaskSpec] = None

        with self._lock:
            h = self.health[model_id]
            h.success_count += 1
            h.total_elapsed_s += rec["elapsed_s"]
            h.total_chars += len(text)
            h.consecutive_failures = 0
            h.backoff_level = 0
            h.cooldown_until = 0.0
            h.unhealthy_since = None
            h.needs_probe = False
            h.last_error = ""
            h.current_task = ""

            self.completed_by_id[task.task_id] = rec
            self.session_completed_count += 1

            # Atomically enqueue Red-Blue cross-model critique BEFORE releasing in_flight_ids
            # so sibling worker lanes never observe an empty queue gap and exit prematurely.
            want_critique = (
                self.defaults.enable_critique if task.enable_critique is None else task.enable_critique
            )
            if task.stage == "generate" and want_critique and not self._should_stop_dispatch():
                if self._can_schedule_critique(task, model_id):
                    ct = build_critique_task(task, rec)
                    if (
                        ct.task_id not in self.completed_by_id
                        and ct.task_id not in self.queued_ids
                        and ct.task_id not in self.in_flight_ids
                        and ct.task_id not in self.failed_permanently
                    ):
                        critique_task = ct
                        if ct.only_local:
                            self.local_queue.append(ct)
                            self.local_queue.sort(key=lambda x: (x.priority, x.task_id))
                        else:
                            self.cloud_queue.append(ct)
                            self.cloud_queue.sort(key=lambda x: (x.priority, x.task_id))
                        self.queued_ids.add(ct.task_id)

            self.in_flight_ids.discard(task.task_id)

            now_m = time.monotonic()
            if (
                self.session_completed_count - self._last_report_completed >= self.defaults.report_every_n_tasks
                or (now_m - self._last_report_mono) >= self.defaults.report_interval_s
            ):
                self._last_report_completed = self.session_completed_count
                self._last_report_mono = now_m
                should_report = True

            if self.max_tasks is not None and self.session_completed_count >= self.max_tasks:
                self.stop_event.set()
            self._cond.notify_all()

        self.renderer.append_result(rec)
        self._log(
            f"DONE {task.task_id} [{task.stage}] by {model_id} in {rec['elapsed_s']}s ({rec['chars']:,} chars)"
        )
        if critique_task is not None:
            self._log(f"CRITIQUE_QUEUED {critique_task.task_id} (excluding {model_id})")
        if should_report:
            self.flush_status_and_report(final=False)

    def _record_failure(self, task: TaskSpec, model_id: str, res: Dict[str, Any]) -> None:
        err = str(res.get("error") or "unknown_error")
        is_busy = bool(res.get("busy"))
        is_429 = bool(res.get("rate_limited"))

        with self._lock:
            self.in_flight_ids.discard(task.task_id)
            h = self.health[model_id]
            h.current_task = ""
            h.last_error = err

            if is_busy and h.kind == "local":
                h.busy_yield_count += 1
                h.cooldown_until = time.monotonic() + self.defaults.local_busy_sleep_s
                self.local_queue.insert(0, task)
                self.queued_ids.add(task.task_id)
                self._log(
                    f"LOCAL_YIELD {task.task_id} on {model_id}: host GPU busy, yielding {self.defaults.local_busy_sleep_s}s ({err})"
                )
                self._cond.notify_all()
                return

            h.failure_count += 1
            if is_429:
                h.rate_limit_count += 1
            h.consecutive_failures += 1
            if h.unhealthy_since is None:
                h.unhealthy_since = time.monotonic()

            if h.kind == "local":
                delay = self.defaults.local_busy_sleep_s if h.consecutive_failures == 1 else 60
            else:
                sched = self.defaults.backoff_schedule_s
                idx = min(h.backoff_level, len(sched) - 1)
                delay = sched[idx]
                h.backoff_level = min(h.backoff_level + 1, len(sched) - 1)
                if any(code in err for code in ("HTTP 502", "HTTP 503", "HTTP 504")):
                    h.needs_probe = True
            h.cooldown_until = time.monotonic() + delay

            self.retry_counts[task.task_id] += 1
            if self.retry_counts[task.task_id] <= self.defaults.max_retries and not self._should_stop_dispatch():
                if task.only_local:
                    self.local_queue.append(task)
                    self.local_queue.sort(key=lambda x: (x.priority, x.task_id))
                else:
                    self.cloud_queue.append(task)
                    self.cloud_queue.sort(key=lambda x: (x.priority, x.task_id))
                self.queued_ids.add(task.task_id)
            else:
                self.failed_permanently[task.task_id] = err

            self._log(
                f"FAIL {task.task_id} on {model_id} ({err}) -> lane backoff {delay}s "
                f"(retry={self.retry_counts[task.task_id]}/{self.defaults.max_retries})"
            )
            self._cond.notify_all()

    def _record_security_block(self, task: TaskSpec, model_id: str, reason: str, disable_lane: bool = False) -> None:
        entry = {
            "task_id": task.task_id,
            "model_id": model_id,
            "reason": reason,
            "blocked_at": now_aware().isoformat(timespec="seconds"),
        }
        with self._lock:
            self.in_flight_ids.discard(task.task_id)
            h = self.health[model_id]
            h.current_task = ""
            h.security_block_count += 1
            h.last_error = reason[:140]
            if disable_lane:
                h.active = False
            self.security_blocks.append(entry)
            self.failed_permanently[task.task_id] = f"SECURITY_BLOCK: {reason}"
            self._cond.notify_all()
        self.renderer.append_security_block(entry)
        self._log(f"SECURITY_BLOCK {task.task_id} on {model_id}: {reason}")

    def _execute_task(self, task: TaskSpec, model_cfg: ModelConfig, allowed_cloud_ids: List[str]) -> Dict[str, Any]:
        assert_dispatch_allowed(
            task,
            model_cfg,
            allowed_cloud_ids=allowed_cloud_ids if model_cfg.kind == "cloud" else None,
            enable_pii_guard=self.defaults.enable_pii_guard,
        )
        default_mt = self.defaults.local_max_tokens if model_cfg.kind == "local" else self.defaults.cloud_max_tokens
        max_tokens = task.max_tokens or model_cfg.max_tokens or default_mt
        timeout_s = task.timeout_s or model_cfg.timeout_s or self.defaults.timeout_s
        return self.chat_invoker(
            model_cfg,
            prompt=task.prompt,
            system=task.system,
            max_tokens=max_tokens,
            temperature=self.defaults.temperature,
            timeout_s=timeout_s,
            task_id=task.task_id,
        )

    def _cloud_worker_loop(self, model_id: str) -> None:
        cfg = self.cloud_models[model_id]
        while not self._should_stop_dispatch():
            need_probe = False
            with self._lock:
                h = self.health[model_id]
                if not h.active:
                    return
                now_m = time.monotonic()
                if h.cooldown_until > now_m:
                    if (
                        h.unhealthy_since is not None
                        and (now_m - h.unhealthy_since) >= self.defaults.probe_revive_interval_s
                        and (
                            h.last_probe_at is None
                            or (now_m - h.last_probe_at) >= self.defaults.probe_revive_interval_s
                        )
                    ):
                        h.last_probe_at = now_m
                        need_probe = True
                    else:
                        wait_s = min(h.cooldown_until - now_m, 2.0)
                        self._cond.wait(timeout=max(0.05, wait_s))
                        continue
                elif h.needs_probe or (
                    h.unhealthy_since is not None
                    and (now_m - h.unhealthy_since) >= self.defaults.probe_revive_interval_s
                    and (
                        h.last_probe_at is None
                        or (now_m - h.last_probe_at) >= self.defaults.probe_revive_interval_s
                    )
                ):
                    h.last_probe_at = now_m
                    h.needs_probe = False
                    need_probe = True

            if need_probe:
                self._log(f"PROBE_REVIVE attempting recovery on '{model_id}'")
                p_res = self.probe_invoker(cfg)
                with self._lock:
                    h = self.health[model_id]
                    if p_res.get("verified"):
                        h.consecutive_failures = 0
                        h.backoff_level = 0
                        h.cooldown_until = 0.0
                        h.unhealthy_since = None
                        h.needs_probe = False
                        h.last_error = ""
                        self._log(f"PROBE_REVIVE_OK '{model_id}' is healthy again")
                    else:
                        h.needs_probe = True
                        h.last_error = f"probe_fail:{str(p_res.get('error') or '')[:80]}"
                        h.cooldown_until = time.monotonic() + self.defaults.backoff_schedule_s[-1]
                        self._log(f"PROBE_REVIVE_FAIL '{model_id}': {p_res.get('error')}")
                continue

            with self._lock:
                if self._should_stop_dispatch():
                    break
                task = self._pick_cloud_task_locked(model_id)
                if task is None:
                    if not self._has_runnable_work_locked():
                        break
                    self._cond.wait(timeout=1.0)
                    continue
                self.health[model_id].current_task = task.task_id
                allowed_snapshot = [mid for mid, mh in self.health.items() if mh.kind == "cloud" and mh.active]

            try:
                res = self._execute_task(task, cfg, allowed_snapshot)
            except SecurityViolationError as exc:
                disable = "Non-zero cost" in str(exc) or "Unexpected paid" in str(exc)
                self._record_security_block(task, model_id, str(exc), disable_lane=disable)
                continue
            except Exception as exc:
                res = {
                    "ok": False,
                    "model": model_id,
                    "elapsed_s": 0.0,
                    "error": f"{type(exc).__name__}: {exc}",
                    "busy": False,
                    "rate_limited": False,
                    "retryable": True,
                }

            if res.get("ok"):
                self._record_success(task, model_id, res)
            else:
                self._record_failure(task, model_id, res)

    def _local_worker_loop(self, model_id: str) -> None:
        cfg = self.local_models[model_id]
        while not self._should_stop_dispatch():
            with self._lock:
                h = self.health[model_id]
                if not h.active:
                    return
                now_m = time.monotonic()
                if h.cooldown_until > now_m:
                    self._cond.wait(timeout=max(0.05, min(h.cooldown_until - now_m, 2.0)))
                    continue
                task = self._pick_local_task_locked(model_id)
                if task is None:
                    if not self._has_runnable_work_locked():
                        break
                    self._cond.wait(timeout=1.0)
                    continue
                h.current_task = task.task_id

            # Polite Yield check BEFORE hitting local GPU
            is_busy, busy_reason = self.busy_checker(cfg)
            if is_busy:
                self._record_failure(
                    task,
                    model_id,
                    {"ok": False, "error": f"local_metrics_busy({busy_reason})", "busy": True, "rate_limited": False},
                )
                continue

            try:
                res = self._execute_task(task, cfg, [])
            except SecurityViolationError as exc:
                self._record_security_block(task, model_id, str(exc), disable_lane=False)
                continue
            except Exception as exc:
                res = {
                    "ok": False,
                    "model": model_id,
                    "elapsed_s": 0.0,
                    "error": f"{type(exc).__name__}: {exc}",
                    "busy": False,
                    "rate_limited": False,
                    "retryable": True,
                }

            if res.get("ok"):
                self._record_success(task, model_id, res)
            else:
                self._record_failure(task, model_id, res)

    def build_status_snapshot(self) -> Dict[str, Any]:
        now_dt = now_aware()
        now_m = time.monotonic()
        with self._lock:
            categories: Dict[str, Dict[str, int]] = {}
            total_chars = 0
            critiques_done = 0
            for r in self.completed_by_id.values():
                cat = str(r.get("category") or "general")
                chars = int(r.get("chars") or len(str(r.get("text") or "")))
                total_chars += chars
                if r.get("stage") == "critique":
                    critiques_done += 1
                if cat not in categories:
                    categories[cat] = {"count": 0, "chars": 0}
                categories[cat]["count"] += 1
                categories[cat]["chars"] += chars

            rem_s = max(0, int((self.until - now_dt).total_seconds())) if self.until else None
            models_list = [
                h.to_dict(now_m)
                for h in sorted(self.health.values(), key=lambda x: (1 if x.kind == "local" else 0, x.model_id))
            ]
            return {
                "version": __version__,
                "pid": os.getpid(),
                "phase": self.phase,
                "started_at": self.started_at.isoformat(timespec="seconds"),
                "updated_at": now_dt.isoformat(timespec="seconds"),
                "until": self.until.isoformat(timespec="seconds") if self.until else None,
                "elapsed_s": int(now_m - self.started_mono),
                "elapsed_human": format_duration(now_m - self.started_mono),
                "remaining_s": rem_s,
                "remaining_human": format_duration(rem_s) if rem_s is not None else "unbounded",
                "completed_total": len(self.completed_by_id),
                "session_completed": self.session_completed_count,
                "critiques_completed": critiques_done,
                "total_chars": total_chars,
                "pending_cloud": len(self.cloud_queue),
                "pending_local": len(self.local_queue),
                "in_flight": len(self.in_flight_ids),
                "security_blocks": len(self.security_blocks),
                "failed_permanently": len(self.failed_permanently),
                "out_dir": str(self.out_dir),
                "state_dir": str(self.state_dir),
                "categories": categories,
                "models": models_list,
            }

    def flush_status_and_report(self, final: bool = False) -> Dict[str, Any]:
        snap = self.build_status_snapshot()
        atomic_write_text(self.status_json_path, json.dumps(snap, ensure_ascii=False, indent=2) + "\n")
        self.renderer.write_dashboard(snap, final=final)
        return snap

    def run(self) -> Dict[str, Any]:
        self._load_checkpoint()
        lane_info = self._prepare_lanes()
        if not self.cloud_models and not self.local_models:
            raise RuntimeError("No active verified cloud or local models available. Run 'night-shift probe' first.")

        c_added, l_added = self._enqueue_tasks(self.initial_tasks)
        crit_added = self._enqueue_pending_critiques_for_resumed()

        if l_added > 0 and not self.local_models:
            self._log(
                f"WARNING: {l_added} local-only task(s) queued, but no local model is enabled. "
                f"They will NEVER be sent to cloud lanes."
            )

        self.phase = "RUNNING"
        self._log(
            f"Started | cloud_lanes={len(lane_info['active_cloud_models'])} | "
            f"local_lanes={len(lane_info['active_local_models'])} | "
            f"queued_cloud={c_added} | queued_local={l_added} | resumed_critiques={crit_added}"
        )
        self.flush_status_and_report(final=False)

        with self._lock:
            for mid in list(self.cloud_models.keys()):
                wt = threading.Thread(target=self._cloud_worker_loop, args=(mid,), name=f"cloud-{mid[:24]}", daemon=True)
                self._worker_threads[mid] = wt
                wt.start()
            for mid in list(self.local_models.keys()):
                lt = threading.Thread(target=self._local_worker_loop, args=(mid,), name=f"local-{mid[:24]}", daemon=True)
                self._worker_threads[mid] = lt
                lt.start()

        try:
            while not self._should_stop_dispatch():
                with self._lock:
                    if not self._has_runnable_work_locked():
                        break
                now_m = time.monotonic()
                if (now_m - self._last_report_mono) >= self.defaults.report_interval_s:
                    self._last_report_mono = now_m
                    self.flush_status_and_report(final=False)
                time.sleep(0.25)
        finally:
            self.stop_event.set()
            with self._lock:
                self._cond.notify_all()

        deadline = time.monotonic() + self.defaults.graceful_join_timeout_s
        for wt in list(self._worker_threads.values()):
            rem = max(0.0, deadline - time.monotonic())
            if rem <= 0:
                break
            wt.join(timeout=rem)

        self.phase = "COMPLETED"
        final_snap = self.flush_status_and_report(final=True)
        self._log(
            f"Finished cleanly | completed={final_snap['completed_total']} | "
            f"critiques={final_snap['critiques_completed']} | "
            f"chars={final_snap['total_chars']:,} | security_blocks={final_snap['security_blocks']}"
        )
        return final_snap


# ---------------------------------------------------------------------------
# Pre-flight Dry Run & Starter Templates
# ---------------------------------------------------------------------------


def run_dry_run_audit(
    defaults: EngineDefaults,
    models: Sequence[ModelConfig],
    tasks: Sequence[TaskSpec],
) -> Dict[str, Any]:
    """Offline security, zero-cost whitelist, and routing audit (zero HTTP calls)."""
    valid_cloud: List[str] = []
    valid_local: List[str] = []
    rejected_models: List[Dict[str, str]] = []

    for m in models:
        if not m.enabled:
            continue
        if m.kind == "cloud":
            ok, reason = validate_cloud_model_config(m)
            if ok:
                valid_cloud.append(m.id)
            else:
                rejected_models.append({"model_id": m.id, "kind": "cloud", "reason": reason})
        elif m.kind == "local":
            ok, reason = validate_local_model_config(m)
            if ok:
                valid_local.append(m.id)
            else:
                rejected_models.append({"model_id": m.id, "kind": "local", "reason": reason})
        else:
            rejected_models.append({"model_id": m.id, "kind": m.kind, "reason": "unknown kind"})

    cloud_tasks: List[str] = []
    local_tasks: List[str] = []
    pii_blocked: List[Dict[str, Any]] = []
    routing_warnings: List[str] = []

    for t in tasks:
        if t.only_local:
            local_tasks.append(t.task_id)
            if not valid_local:
                routing_warnings.append(f"Task '{t.task_id}' requires only_local=true but no local model is enabled")
        else:
            cloud_tasks.append(t.task_id)
            if defaults.enable_pii_guard:
                hits = scan_sensitive_cloud_text(t.prompt, t.system)
                if hits:
                    pii_blocked.append({"task_id": t.task_id, "hits": hits})

    if cloud_tasks and not valid_cloud and not valid_local:
        routing_warnings.append("No valid cloud or local models enabled to process public tasks")

    return {
        "ok": len(rejected_models) == 0 and len(pii_blocked) == 0 and len(routing_warnings) == 0,
        "valid_cloud_models": valid_cloud,
        "valid_local_models": valid_local,
        "rejected_models": rejected_models,
        "tasks_total": len(tasks),
        "cloud_tasks": len(cloud_tasks),
        "local_only_tasks": len(local_tasks),
        "pii_blocked_tasks": pii_blocked,
        "routing_warnings": routing_warnings,
    }


STARTER_CONFIG: Dict[str, Any] = {
    "defaults": {
        "timeout_s": 180,
        "max_tokens": 4096,
        "cloud_max_tokens": 8192,
        "local_max_tokens": 4096,
        "temperature": 0.3,
        "backoff_schedule_s": [30, 90, 240],
        "probe_revive_interval_s": 900,
        "local_busy_sleep_s": 20,
        "max_retries": 5,
        "enable_critique": True,
        "enable_pii_guard": True,
        "report_interval_s": 60,
        "report_every_n_tasks": 5,
        "graceful_join_timeout_s": 60,
    },
    "models": [
        {
            "id": "openrouter/deepseek-r1-free",
            "kind": "cloud",
            "provider": "openrouter",
            "base_url": "https://openrouter.ai/api/v1",
            "model": "deepseek/deepseek-r1:free",
            "api_key_env": "OPENROUTER_API_KEY",
            "zero_cost_verified": True,
            "tier": "strong",
            "enabled": True,
        },
        {
            "id": "openrouter/qwen3-coder-free",
            "kind": "cloud",
            "provider": "openrouter",
            "base_url": "https://openrouter.ai/api/v1",
            "model": "qwen/qwen3-coder:free",
            "api_key_env": "OPENROUTER_API_KEY",
            "zero_cost_verified": True,
            "tier": "strong",
            "enabled": True,
        },
        {
            "id": "openrouter/llama-3.3-70b-free",
            "kind": "cloud",
            "provider": "openrouter",
            "base_url": "https://openrouter.ai/api/v1",
            "model": "meta-llama/llama-3.3-70b-instruct:free",
            "api_key_env": "OPENROUTER_API_KEY",
            "zero_cost_verified": True,
            "tier": "standard",
            "enabled": True,
        },
        {
            "id": "local/ollama-qwen",
            "kind": "local",
            "provider": "ollama",
            "base_url": "http://127.0.0.1:11434/v1",
            "model": "qwen2.5:14b",
            "api_key_env": "",
            "local_metrics_url": "http://127.0.0.1:11434/api/ps",
            "tier": "strong",
            "enabled": True,
        },
    ],
}

STARTER_TASKS: List[Dict[str, Any]] = [
    {
        "task_id": "SAMPLE-001",
        "category": "architecture",
        "stage": "generate",
        "title": "Zero-downtime database migration checklist",
        "system": "You are a senior database reliability engineer.",
        "prompt": "Write a concise zero-downtime migration checklist for adding an indexed column to a 50M-row PostgreSQL table, including rollback steps.",
        "only_local": False,
        "priority": 10,
        "prefer_strong": True,
        "enable_critique": True,
    },
    {
        "task_id": "SAMPLE-002",
        "category": "private-audit",
        "stage": "generate",
        "title": "Internal support log redaction spec (local only)",
        "system": "You are a privacy engineer working strictly on a local GPU.",
        "prompt": "Define a deterministic redaction checklist for customer support transcripts before internal analytics.",
        "only_local": True,
        "priority": 20,
        "prefer_strong": True,
        "enable_critique": False,
    },
]


# ---------------------------------------------------------------------------
# CLI Commands
# ---------------------------------------------------------------------------


def cmd_init(args: argparse.Namespace) -> int:
    target_dir = pathlib.Path(args.dir).expanduser().resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = target_dir / "config.json"
    tasks_path = target_dir / "tasks.jsonl"

    if not args.force and (cfg_path.exists() or tasks_path.exists()):
        print(
            f"[night-shift] Refusing to overwrite existing files in {target_dir}. Pass --force to overwrite.",
            file=sys.stderr,
        )
        return 1

    atomic_write_text(cfg_path, json.dumps(STARTER_CONFIG, ensure_ascii=False, indent=2) + "\n")
    tasks_text = "\n".join(json.dumps(t, ensure_ascii=False) for t in STARTER_TASKS) + "\n"
    atomic_write_text(tasks_path, tasks_text)
    print(f"[night-shift] Initialized starter workspace in {target_dir}")
    print(f"  Config : {cfg_path}")
    print(f"  Tasks  : {tasks_path}")
    print("  Next   : export OPENROUTER_API_KEY=... && night-shift dry-run && night-shift probe")
    return 0


def cmd_probe(args: argparse.Namespace) -> int:
    cfg_path = pathlib.Path(args.config).expanduser().resolve()
    state_dir = pathlib.Path(args.state_dir).expanduser().resolve()
    state_dir.mkdir(parents=True, exist_ok=True)

    _, models = load_config(cfg_path)
    targets = [
        m
        for m in models
        if m.enabled and (m.kind == "cloud" or args.include_local)
    ]

    results: Dict[str, Dict[str, Any]] = {}
    for m in targets:
        results[m.id] = probe_model(m, timeout_s=args.timeout)

    probe_file = state_dir / "probe_state.json"
    payload = {
        "updated_at": now_aware().isoformat(timespec="seconds"),
        "config": str(cfg_path),
        "results": results,
    }
    atomic_write_text(probe_file, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")

    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"Probe complete ({len(results)} model(s) checked -> {probe_file}):")
        for mid, r in results.items():
            mark = "READY" if r.get("verified") else "FAIL "
            cost_s = f"cost={r.get('reported_cost')}" if r.get("reported_cost") is not None else "cost=0/n.a."
            err_s = f" ({r.get('error')})" if r.get("error") else ""
            print(f"  [{mark}] {mid:36s} | {r.get('kind', ''):5s} | {r.get('elapsed_s', 0):5.2f}s | {cost_s}{err_s}")

    verified_count = sum(1 for r in results.values() if r.get("verified"))
    return 0 if verified_count > 0 or not targets else 1


def cmd_dry_run(args: argparse.Namespace) -> int:
    cfg_path = pathlib.Path(args.config).expanduser().resolve()
    tasks_path = pathlib.Path(args.tasks).expanduser().resolve()
    defaults, models = load_config(cfg_path)
    if args.no_pii_guard:
        defaults.enable_pii_guard = False
    tasks = load_tasks_jsonl(tasks_path)
    report = run_dry_run_audit(defaults, models, tasks)

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        status = "PASS" if report["ok"] else "ISSUES FOUND"
        print(f"[night-shift] Dry-Run Security & Routing Audit: {status}")
        print(f"  Valid cloud lanes : {len(report['valid_cloud_models'])} ({', '.join(report['valid_cloud_models']) or 'none'})")
        print(f"  Valid local lanes : {len(report['valid_local_models'])} ({', '.join(report['valid_local_models']) or 'none'})")
        print(f"  Tasks total       : {report['tasks_total']} (cloud={report['cloud_tasks']}, only_local={report['local_only_tasks']})")
        if report["rejected_models"]:
            print("  Rejected models:")
            for r in report["rejected_models"]:
                print(f"    - {r['model_id']}: {r['reason']}")
        if report["pii_blocked_tasks"]:
            print("  PII-blocked cloud tasks:")
            for b in report["pii_blocked_tasks"]:
                print(f"    - {b['task_id']}: {', '.join(b['hits'])}")
        if report["routing_warnings"]:
            print("  Routing warnings:")
            for w in report["routing_warnings"]:
                print(f"    - {w}")

    if not report["ok"] and not args.allow_blocked:
        return 2
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    cfg_path = pathlib.Path(args.config).expanduser().resolve()
    tasks_path = pathlib.Path(args.tasks).expanduser().resolve()
    out_dir = pathlib.Path(args.out_dir).expanduser().resolve()
    state_dir = pathlib.Path(args.state_dir).expanduser().resolve()

    defaults, models = load_config(cfg_path)
    if args.no_critique:
        defaults.enable_critique = False
    if args.no_pii_guard:
        defaults.enable_pii_guard = False

    tasks = load_tasks_jsonl(tasks_path)
    until_dt = parse_iso_datetime(args.until) if args.until else None

    engine = NightShiftEngine(
        defaults=defaults,
        models=models,
        tasks=tasks,
        out_dir=out_dir,
        state_dir=state_dir,
        until=until_dt,
        max_tasks=args.max_tasks,
        skip_probe=args.skip_probe,
    )

    def _handle_signal(signum: int, _frame: Any) -> None:
        engine._log(f"Received signal {signum}; draining in-flight tasks gracefully...")
        engine.stop_event.set()
        with engine._lock:
            engine._cond.notify_all()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    snap = engine.run()
    if args.json:
        print(json.dumps(snap, ensure_ascii=False, indent=2))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    state_dir = pathlib.Path(args.state_dir).expanduser().resolve()
    status_path = state_dir / "status.json"
    probe_path = state_dir / "probe_state.json"

    snap: Dict[str, Any] = {}
    probe: Dict[str, Any] = {}
    if status_path.is_file():
        snap = json.loads(status_path.read_text(encoding="utf-8"))
    if probe_path.is_file():
        probe = json.loads(probe_path.read_text(encoding="utf-8"))

    if args.json:
        print(json.dumps({"state_dir": str(state_dir), "status": snap, "probe": probe}, ensure_ascii=False, indent=2))
        return 0

    if not snap:
        print(f"[night-shift] No status.json found in {state_dir}")
        if probe:
            print(f"  Last probe at {probe.get('updated_at')}: {len(probe.get('results') or {})} model(s)")
        return 0

    print(f"night-shift status | phase={snap.get('phase')} | updated={snap.get('updated_at')}")
    print(
        f"  Completed : {snap.get('completed_total', 0)} (critiques={snap.get('critiques_completed', 0)}) | "
        f"Chars: {snap.get('total_chars', 0):,} | Cost: $0.00"
    )
    print(
        f"  Queue     : cloud={snap.get('pending_cloud', 0)} local={snap.get('pending_local', 0)} "
        f"in_flight={snap.get('in_flight', 0)} | security_blocks={snap.get('security_blocks', 0)}"
    )
    print("  Lanes:")
    for m in snap.get("models") or []:
        print(
            f"    - {m['model_id']:32s} | {m['kind']:5s} | {m['state']:12s} | "
            f"ok={m['success']:3d} fail={m['failure']:2d} 429={m['rate_limit_429']:2d} "
            f"yield={m['busy_yield']:2d} avg={m['avg_elapsed_s']:5.1f}s"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="night-shift",
        description="Zero-dependency overnight multi-LLM cluster scheduler with strict zero-cost and privacy isolation.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Generate starter config.json and tasks.jsonl")
    p_init.add_argument("--dir", default=".", help="Target directory (default: current directory)")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config.json / tasks.jsonl")
    p_init.set_defaults(func=cmd_init)

    p_probe = sub.add_parser("probe", help="Live-verify zero-cost endpoints with a lightweight arithmetic check")
    p_probe.add_argument("--config", default="config.json", help="Path to config.json")
    p_probe.add_argument("--state-dir", default=".night-shift/state", help="Directory to store probe_state.json")
    p_probe.add_argument("--include-local", action="store_true", help="Also probe enabled local models")
    p_probe.add_argument("--timeout", type=int, default=45, help="Per-model probe timeout in seconds")
    p_probe.add_argument("--json", action="store_true", help="Print JSON output")
    p_probe.set_defaults(func=cmd_probe)

    p_dry = sub.add_parser("dry-run", help="Offline zero-cost whitelist, PII guard, and routing audit")
    p_dry.add_argument("--config", default="config.json", help="Path to config.json")
    p_dry.add_argument("--tasks", default="tasks.jsonl", help="Path to tasks.jsonl")
    p_dry.add_argument("--no-pii-guard", action="store_true", help="Disable cloud PII egress scan")
    p_dry.add_argument("--allow-blocked", action="store_true", help="Exit 0 even if audit finds issues")
    p_dry.add_argument("--json", action="store_true", help="Print JSON output")
    p_dry.set_defaults(func=cmd_dry_run)

    p_run = sub.add_parser("run", help="Execute the multi-lane scheduler and generate Markdown reports")
    p_run.add_argument("--config", default="config.json", help="Path to config.json")
    p_run.add_argument("--tasks", default="tasks.jsonl", help="Path to tasks.jsonl")
    p_run.add_argument("--out-dir", default="night-shift-out", help="Directory for Markdown deliverables and reports")
    p_run.add_argument("--state-dir", default=".night-shift/state", help="Directory for JSONL checkpoints and status.json")
    p_run.add_argument("--until", default="", help="Optional ISO8601 deadline for graceful shutdown")
    p_run.add_argument("--max-tasks", type=int, default=None, help="Optional cap on completed tasks for this session")
    p_run.add_argument("--skip-probe", action="store_true", help="Skip startup live probe (still enforces static zero-cost whitelist)")
    p_run.add_argument("--no-critique", action="store_true", help="Disable automatic cross-model red-blue critique")
    p_run.add_argument("--no-pii-guard", action="store_true", help="Disable cloud PII egress scan")
    p_run.add_argument("--json", action="store_true", help="Print final status snapshot as JSON")
    p_run.set_defaults(func=cmd_run)

    p_status = sub.add_parser("status", help="Inspect current run status and per-lane metrics")
    p_status.add_argument("--state-dir", default=".night-shift/state", help="State directory containing status.json")
    p_status.add_argument("--json", action="store_true", help="Print JSON output")
    p_status.set_defaults(func=cmd_status)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
