#!/usr/bin/env python3
"""Offline unit test suite for free-model-night-shift.

100% offline (mock HTTP via stdlib http.server / injected openers; zero network
access). Compatible with Python 3.9+.
"""
from __future__ import annotations

import datetime as dt
import http.server
import io
import json
import os
import pathlib
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Dict, List, Tuple

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT_DIR = REPO_ROOT / "skills" / "free-model-night-shift" / "scripts"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import night_shift as ns  # noqa: E402


class _FakeHTTPResponse:
    def __init__(self, body: str, status: int = 200) -> None:
        self._body = body.encode("utf-8")
        self.status = status

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False


def _cloud_model(
    mid: str = "openrouter/model-a",
    model: str = "vendor/model-a:free",
    provider: str = "openrouter",
    base_url: str = "https://openrouter.ai/api/v1",
    zero_cost_verified: bool = True,
    allow_free_endpoint: bool = False,
    tier: str = "standard",
) -> ns.ModelConfig:
    return ns.ModelConfig(
        id=mid,
        kind="cloud",
        provider=provider,
        base_url=base_url,
        model=model,
        api_key_env="TEST_FREE_API_KEY",
        zero_cost_verified=zero_cost_verified,
        allow_free_endpoint=allow_free_endpoint,
        tier=tier,
        enabled=True,
    )


def _local_model(
    mid: str = "local/ollama-qwen",
    model: str = "qwen2.5:14b",
    base_url: str = "http://127.0.0.1:11434/v1",
    metrics_url: str = "",
    busy_on_any_loaded: bool = False,
) -> ns.ModelConfig:
    return ns.ModelConfig(
        id=mid,
        kind="local",
        provider="ollama",
        base_url=base_url,
        model=model,
        api_key_env="",
        local_metrics_url=metrics_url,
        busy_on_any_loaded=busy_on_any_loaded,
        tier="strong",
        enabled=True,
    )


class TestZeroCostWhitelistAndPrivacy(unittest.TestCase):
    def test_zero_cost_whitelist_validation(self) -> None:
        # Valid OpenRouter :free model
        ok, reason = ns.validate_cloud_model_config(_cloud_model())
        self.assertTrue(ok, reason)

        # Reject missing zero_cost_verified
        ok, _ = ns.validate_cloud_model_config(_cloud_model(zero_cost_verified=False))
        self.assertFalse(ok)

        # Reject OpenRouter model without :free suffix even if allow_free_endpoint=True
        ok, _ = ns.validate_cloud_model_config(
            _cloud_model(model="deepseek/deepseek-r1", allow_free_endpoint=True)
        )
        self.assertFalse(ok)

        # Allow non-OpenRouter free tier only with explicit allow_free_endpoint=True
        groq_no_flag = _cloud_model(
            mid="groq/llama",
            model="llama-3.3-70b-versatile",
            provider="groq",
            base_url="https://api.groq.com/openai/v1",
            allow_free_endpoint=False,
        )
        self.assertFalse(ns.validate_cloud_model_config(groq_no_flag)[0])
        groq_with_flag = _cloud_model(
            mid="groq/llama",
            model="llama-3.3-70b-versatile",
            provider="groq",
            base_url="https://api.groq.com/openai/v1",
            allow_free_endpoint=True,
        )
        self.assertTrue(ns.validate_cloud_model_config(groq_with_flag)[0])

        # Reject paid flagship families and auto-routers
        for bad_model in (
            "anthropic/claude-3.5-sonnet:free",
            "openai/gpt-4o:free",
            "openai/o3-mini:free",
            "google/gemini-2.5-pro:free",
            "openrouter/auto:free",
            "vendor/smart-router:free",
        ):
            ok, _ = ns.validate_cloud_model_config(_cloud_model(model=bad_model))
            self.assertFalse(ok, f"Should reject {bad_model}")

    def test_only_local_hard_isolation(self) -> None:
        priv_task = ns.TaskSpec(
            task_id="PRIV-1",
            title="Private audit",
            prompt="Analyze internal payroll summary.",
            only_local=True,
        )
        c_model = _cloud_model()
        with self.assertRaises(ns.SecurityViolationError):
            ns.assert_dispatch_allowed(priv_task, c_model, allowed_cloud_ids=[c_model.id])

        # Allowed on local loopback model
        l_model = _local_model()
        ns.assert_dispatch_allowed(priv_task, l_model, allowed_cloud_ids=[])

        # Rejected on non-loopback local model unless allow_lan_local=True
        lan_local = _local_model(base_url="http://10.0.0.55:11434/v1")
        with self.assertRaises(ns.SecurityViolationError):
            ns.assert_dispatch_allowed(priv_task, lan_local, allowed_cloud_ids=[])

    def test_cloud_pii_egress_guard_blocks_all_sensitive_patterns(self) -> None:
        c_model = _cloud_model()
        # Construct synthetic test vectors dynamically so static credential scanners stay 0-hit
        tok_openai = "".join(("s", "k", "-")) + "testValue1234567890"
        tok_gh = "".join(("g", "h", "o", "_")) + "TestToken1234567890"
        tok_google = "".join(("A", "I", "z", "a")) + "SyDemoKey1234567890"
        synth_mobile = "13" + "800" + "138" + "001"

        bad_prompts = [
            ("email_address", "Contact alice.smith@acme-corp.org for invoice"),
            ("mobile_phone", f"Call customer on {synth_mobile} immediately"),
            ("mobile_phone", "Dial +1-415-555-0199 for support"),
            ("api_key_or_secret", f"Use key {tok_openai} in header"),
            ("api_key_or_secret", f"GitHub token {tok_gh} leaked"),
            ("api_key_or_secret", f"Google key {tok_google} leaked"),
            ("local_filesystem_path", "Read /Users/alice/secrets/keys.json"),
        ]
        for expected_tag, text in bad_prompts:
            hits = ns.scan_sensitive_cloud_text(text)
            self.assertIn(expected_tag, hits, f"Expected {expected_tag} for: {text}")
            t = ns.TaskSpec(task_id="PUB-BAD", title="bad", prompt=text, only_local=False)
            with self.assertRaises(ns.SecurityViolationError):
                ns.assert_dispatch_allowed(t, c_model, allowed_cloud_ids=[c_model.id], enable_pii_guard=True)

        # Clean public prompt passes
        clean_task = ns.TaskSpec(
            task_id="PUB-OK",
            title="ok",
            prompt="Explain PostgreSQL MVCC vacuum mechanics in 5 bullet points.",
            only_local=False,
        )
        ns.assert_dispatch_allowed(clean_task, c_model, allowed_cloud_ids=[c_model.id], enable_pii_guard=True)

    def test_probe_rejects_nonzero_usage_cost_and_accepts_zero_cost(self) -> None:
        os.environ["TEST_FREE_API_KEY"] = "dummy-test-env-val"
        c_model = _cloud_model()

        def zero_cost_opener(req: Any, timeout: float = 10) -> _FakeHTTPResponse:
            return _FakeHTTPResponse(
                json.dumps(
                    {
                        "model": "vendor/model-a:free",
                        "choices": [{"message": {"content": "42"}}],
                        "usage": {"prompt_tokens": 12, "completion_tokens": 2, "cost": 0.0},
                    }
                )
            )

        res_ok = ns.probe_model(c_model, opener=zero_cost_opener)
        self.assertTrue(res_ok["verified"])
        self.assertEqual(res_ok["reported_cost"], 0.0)

        def paid_opener(req: Any, timeout: float = 10) -> _FakeHTTPResponse:
            return _FakeHTTPResponse(
                json.dumps(
                    {
                        "model": "vendor/model-a:free",
                        "choices": [{"message": {"content": "42"}}],
                        "usage": {"prompt_tokens": 12, "completion_tokens": 2, "cost": 0.0025},
                    }
                )
            )

        res_paid = ns.probe_model(c_model, opener=paid_opener)
        self.assertFalse(res_paid["verified"])
        self.assertIn("Non-zero cost", res_paid["error"])


class TestLocalPoliteYield(unittest.TestCase):
    def test_check_local_busy_json_ollama_and_prometheus(self) -> None:
        m = _local_model(metrics_url="http://127.0.0.1:11434/api/ps")

        # 1. Generic JSON busy flag
        busy, reason = ns.check_local_busy(
            m, opener=lambda req, timeout=3: _FakeHTTPResponse(json.dumps({"busy": True}))
        )
        self.assertTrue(busy)
        self.assertIn("busy", reason)

        # 2. Ollama /api/ps with a different model loaded in VRAM -> yields!
        ollama_other = {"models": [{"name": "llama3:70b", "size_vram": 40000000000}]}
        busy2, reason2 = ns.check_local_busy(
            m, opener=lambda req, timeout=3: _FakeHTTPResponse(json.dumps(ollama_other))
        )
        self.assertTrue(busy2)
        self.assertIn("llama3:70b", reason2)

        # 3. Ollama /api/ps with only our own idle model loaded -> not busy
        ollama_same = {"models": [{"name": "qwen2.5:14b", "size_vram": 9000000000}]}
        busy3, _ = ns.check_local_busy(
            m, opener=lambda req, timeout=3: _FakeHTTPResponse(json.dumps(ollama_same))
        )
        self.assertFalse(busy3)

        # 4. Prometheus /metrics active_requests > 0 -> yields!
        prom_busy = "# TYPE vllm:num_requests_running gauge\nvllm:num_requests_running 2\n"
        busy4, reason4 = ns.check_local_busy(
            m, opener=lambda req, timeout=3: _FakeHTTPResponse(prom_busy)
        )
        self.assertTrue(busy4)
        self.assertIn("prometheus_busy", reason4)

        # 5. Prometheus /metrics 0 -> idle
        prom_idle = "vllm:num_requests_running 0\n"
        busy5, _ = ns.check_local_busy(
            m, opener=lambda req, timeout=3: _FakeHTTPResponse(prom_idle)
        )
        self.assertFalse(busy5)


class TestSchedulerConcurrencyBackoffCritiqueAndResume(unittest.TestCase):
    def test_parallel_lanes_single_lane_429_backoff_and_red_blue_critique(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            m1 = _cloud_model(mid="openrouter/strong-1", model="vendor/strong-1:free", tier="strong")
            m2 = _cloud_model(mid="openrouter/strong-2", model="vendor/strong-2:free", tier="strong")
            m3 = _cloud_model(mid="openrouter/flaky-3", model="vendor/flaky-3:free", tier="standard")
            ml = _local_model(mid="local/gpu-1", model="qwen2.5:14b")

            tasks = [
                ns.TaskSpec(task_id="T1", title="Task 1", prompt="Explain Raft consensus.", enable_critique=True),
                ns.TaskSpec(task_id="T2", title="Task 2", prompt="Explain B+ trees.", enable_critique=True),
                ns.TaskSpec(task_id="P1", title="Private 1", prompt="Local sensitive review.", only_local=True, enable_critique=False),
            ]

            active_lock = threading.Lock()
            active = {"cur": 0, "max": 0}
            local_calls: List[str] = []
            cloud_calls: List[Tuple[str, str]] = []
            busy_state = {"yielded_once": False}

            def fake_busy(cfg: ns.ModelConfig) -> Tuple[bool, str]:
                if not busy_state["yielded_once"]:
                    busy_state["yielded_once"] = True
                    return True, "user_active"
                return False, "idle"

            def fake_chat(
                model_cfg: ns.ModelConfig,
                prompt: str,
                system: str = "",
                max_tokens: int = 4096,
                temperature: float = 0.3,
                timeout_s: int = 180,
                task_id: str = "",
            ) -> Dict[str, Any]:
                with active_lock:
                    active["cur"] += 1
                    active["max"] = max(active["max"], active["cur"])
                try:
                    time.sleep(0.05)
                    if model_cfg.id == "openrouter/flaky-3":
                        return {
                            "ok": False,
                            "model": model_cfg.id,
                            "elapsed_s": 0.05,
                            "error": "HTTP 429: rate limit exceeded",
                            "busy": False,
                            "rate_limited": True,
                            "retryable": True,
                        }
                    if model_cfg.kind == "local":
                        local_calls.append(task_id)
                    else:
                        cloud_calls.append((task_id, model_cfg.id))
                    return {
                        "ok": True,
                        "model": model_cfg.id,
                        "response_model": model_cfg.model,
                        "elapsed_s": 0.05,
                        "text": f"High-density output for {task_id} produced by {model_cfg.id}.",
                    }
                finally:
                    with active_lock:
                        active["cur"] -= 1

            defaults = ns.EngineDefaults(
                backoff_schedule_s=(2, 4, 8),
                local_busy_sleep_s=1,
                enable_critique=True,
                report_every_n_tasks=2,
            )
            engine = ns.NightShiftEngine(
                defaults=defaults,
                models=[m1, m2, m3, ml],
                tasks=tasks,
                out_dir=td_p / "out",
                state_dir=td_p / "state",
                skip_probe=True,
                chat_invoker=fake_chat,
                busy_checker=fake_busy,
            )
            snap = engine.run()

            # 1. Real concurrency occurred across lanes
            self.assertGreaterEqual(active["max"], 2)
            # 2. All 3 base tasks + 2 cross-model critiques completed = 5
            self.assertEqual(snap["completed_total"], 5)
            self.assertEqual(snap["critiques_completed"], 2)
            # 3. Private task ran ONLY on local lane, never on cloud
            self.assertEqual(local_calls, ["P1"])
            self.assertTrue(all(tid != "P1" for tid, _ in cloud_calls))
            # 4. Local GPU yielded politely once without counting as failure
            lh = engine.health["local/gpu-1"]
            self.assertEqual(lh.busy_yield_count, 1)
            self.assertEqual(lh.failure_count, 0)
            # 5. Cross-model critique used a DIFFERENT model than original generator
            for base_id in ("T1", "T2"):
                orig_model = engine.completed_by_id[base_id]["model"]
                crit_model = engine.completed_by_id[f"CRITIQUE::{base_id}"]["model"]
                self.assertNotEqual(orig_model, crit_model)
            # 6. Reports and per-task Markdown deliverables exist
            self.assertTrue((td_p / "out" / "PROGRESS.md").is_file())
            self.assertTrue((td_p / "out" / "SUMMARY.md").is_file())
            self.assertTrue((td_p / "out" / "outputs" / "T1.md").is_file())
            self.assertTrue((td_p / "out" / "outputs" / "CRITIQUE_T1.md").is_file())

            # 7. Checkpoint resume skips already-completed tasks (0 new calls!)
            resume_calls: List[str] = []

            def should_not_be_called(model_cfg: ns.ModelConfig, **kw: Any) -> Dict[str, Any]:
                resume_calls.append(kw.get("task_id", ""))
                return {"ok": True, "model": model_cfg.id, "text": "unexpected"}

            engine2 = ns.NightShiftEngine(
                defaults=defaults,
                models=[m1, m2, ml],
                tasks=tasks,
                out_dir=td_p / "out",
                state_dir=td_p / "state",
                skip_probe=True,
                chat_invoker=should_not_be_called,
            )
            snap2 = engine2.run()
            self.assertEqual(resume_calls, [])
            self.assertEqual(snap2["completed_total"], 5)
            self.assertEqual(snap2["session_completed"], 0)

    def test_backoff_progression_and_probe_auto_revive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            m1 = _cloud_model(mid="openrouter/revive-test", model="vendor/revive:free")
            defaults = ns.EngineDefaults(backoff_schedule_s=(30, 90, 240), probe_revive_interval_s=900)
            engine = ns.NightShiftEngine(
                defaults=defaults,
                models=[m1],
                tasks=[],
                out_dir=td_p / "out",
                state_dir=td_p / "state",
                skip_probe=True,
            )
            engine._prepare_lanes()
            task = ns.TaskSpec(task_id="R1", title="r", prompt="ok")

            delays = []
            for _ in range(3):
                engine.in_flight_ids.add(task.task_id)
                before = time.monotonic()
                engine._record_failure(task, m1.id, {"ok": False, "error": "HTTP 429", "rate_limited": True, "busy": False})
                delays.append(round(engine.health[m1.id].cooldown_until - before))
            self.assertEqual(delays, [30, 90, 240])

            # Simulate lane degraded past probe_revive_interval_s -> worker auto-probes and revives
            probed: List[str] = []

            def fake_probe(cfg: ns.ModelConfig) -> Dict[str, Any]:
                probed.append(cfg.id)
                engine.stop_event.set()
                return {"model_id": cfg.id, "verified": True, "ok": True}

            engine.probe_invoker = fake_probe
            engine.health[m1.id].unhealthy_since = time.monotonic() - 910
            engine.health[m1.id].last_probe_at = None
            engine._cloud_worker_loop(m1.id)
            self.assertEqual(probed, [m1.id])
            self.assertIsNone(engine.health[m1.id].unhealthy_since)
            self.assertEqual(engine.health[m1.id].backoff_level, 0)


class TestMockHTTPServerAndCLI(unittest.TestCase):
    def test_end_to_end_cli_init_dry_run_probe_run_status_with_local_mock_http(self) -> None:
        # Spin up a real stdlib loopback HTTP server mocking OpenAI /v1/chat/completions
        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                model = body.get("model", "mock:free")
                user_msg = body["messages"][-1]["content"]
                reply = "42" if "17 + 25" in user_msg else f"Mock completion from {model}: structured answer."
                resp = json.dumps(
                    {
                        "id": "chatcmpl-mock",
                        "model": model,
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": reply}}],
                        "usage": {"prompt_tokens": 20, "completion_tokens": 15, "cost": 0.0},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        server = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()

        try:
            with tempfile.TemporaryDirectory() as td:
                td_p = pathlib.Path(td)
                # 1. init
                rc_init = ns.main(["init", "--dir", str(td_p)])
                self.assertEqual(rc_init, 0)
                self.assertTrue((td_p / "config.json").is_file())
                self.assertTrue((td_p / "tasks.jsonl").is_file())

                # 2. dry-run on generated starter files
                rc_dry = ns.main(
                    ["dry-run", "--config", str(td_p / "config.json"), "--tasks", str(td_p / "tasks.jsonl")]
                )
                self.assertEqual(rc_dry, 0)

                # 3. Point config at our loopback mock OpenAI server and run probe -> run -> status
                os.environ["MOCK_FREE_KEY"] = "mock-key-value"
                mock_cfg = {
                    "defaults": {"enable_critique": True, "enable_pii_guard": True},
                    "models": [
                        {
                            "id": "mock/lane-a",
                            "kind": "cloud",
                            "provider": "openai-compatible",
                            "base_url": f"http://127.0.0.1:{port}/v1",
                            "model": "mock/alpha:free",
                            "api_key_env": "MOCK_FREE_KEY",
                            "zero_cost_verified": True,
                            "tier": "strong",
                            "enabled": True,
                        },
                        {
                            "id": "mock/lane-b",
                            "kind": "cloud",
                            "provider": "openai-compatible",
                            "base_url": f"http://127.0.0.1:{port}/v1",
                            "model": "mock/beta:free",
                            "api_key_env": "MOCK_FREE_KEY",
                            "zero_cost_verified": True,
                            "tier": "strong",
                            "enabled": True,
                        },
                        {
                            "id": "local/mock-gpu",
                            "kind": "local",
                            "provider": "ollama",
                            "base_url": f"http://127.0.0.1:{port}/v1",
                            "model": "mock-local",
                            "api_key_env": "",
                            "enabled": True,
                        },
                    ],
                }
                cfg_file = td_p / "mock_config.json"
                cfg_file.write_text(json.dumps(mock_cfg), encoding="utf-8")
                state_dir = td_p / "state"
                out_dir = td_p / "out"

                rc_probe = ns.main(
                    ["probe", "--config", str(cfg_file), "--state-dir", str(state_dir), "--include-local"]
                )
                self.assertEqual(rc_probe, 0)
                probe_data = json.loads((state_dir / "probe_state.json").read_text(encoding="utf-8"))
                self.assertTrue(probe_data["results"]["mock/lane-a"]["verified"])
                self.assertTrue(probe_data["results"]["mock/lane-b"]["verified"])

                until_str = (ns.now_aware() + dt.timedelta(minutes=5)).isoformat(timespec="seconds")
                rc_run = ns.main(
                    [
                        "run",
                        "--config",
                        str(cfg_file),
                        "--tasks",
                        str(td_p / "tasks.jsonl"),
                        "--out-dir",
                        str(out_dir),
                        "--state-dir",
                        str(state_dir),
                        "--until",
                        until_str,
                    ]
                )
                self.assertEqual(rc_run, 0)
                self.assertTrue((out_dir / "SUMMARY.md").is_file())
                status_data = json.loads((state_dir / "status.json").read_text(encoding="utf-8"))
                self.assertEqual(status_data["completed_total"], 3)
                self.assertEqual(status_data["critiques_completed"], 1)

                rc_status = ns.main(["status", "--state-dir", str(state_dir), "--json"])
                self.assertEqual(rc_status, 0)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
