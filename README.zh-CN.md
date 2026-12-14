# free-model-night-shift（零付费多模型通宵集群工厂）

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB.svg)](#3-纯-python-零依赖3-行跑通)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20纯标准库-brightgreen.svg)](#为什么需要它)
[![Agent Skill Ready](https://img.shields.io/badge/Agent%20Skill-开放标准-8A2BE2.svg)](#10-秒极速安装)

**睡前一键发车，把 10+ 路免费云端大模型 + 你的本地显卡，变成一台 `$0.00` 通宵红蓝对抗自动化加工厂——纯 Python 零依赖、代码级公私数据硬隔离、Agent Skill 开箱即用。**

> **[English Documentation (README.md)](README.md)** | 简体中文

---

## 为什么需要它？

每天凌晨 0 点到 6 点半，你睡觉的时候，其实浪费着一座免费的算力矿山：
- **云端白嫖额度闲置**：OpenRouter `:free`、NVIDIA NIM、Groq、Cerebras 每天白送大量免费调用；
- **本地显卡空转，但私密数据不敢上云**：Ollama / LM Studio / MLX / vLLM 跑在自己机器上，既想让它夜里干活，又怕白天用电脑时被后台任务卡死；
- **普通批处理脚本一碰就碎**：一路遇到 `HTTP 429` 全盘卡死；更可怕的是某些自动路由静默回落到付费旗舰模型，睡一觉醒来账单爆表。

**`free-model-night-shift` 一次性解决上述全部痛点**：
- **严守 `$0.00` 白名单**，绝不偷偷扣一分钱；
- **代码级公私硬隔离**，`only_local: true` 死锁本地回环网卡 + 云端发包前强制 PII 敏感信息拦截；
- **N 路真并行 + 单路退避复活 + 本地 GPU 忙时礼让**；
- **跨模型红蓝对抗**：模型 A 写完初稿，自动派给模型 B（`B != A`）找茬挑刺并输出终稿；
- **到点优雅收车**，早上醒来直接收割 `SUMMARY.md` 晨间战报与全部 Markdown 成品！

---

## 核心架构

```text
  tasks.jsonl（公开批量任务 + only_local: true 隐私任务）
         │
         ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │                    硬安全门禁与零付费校验层                        │
  │  • only_local: true  ──► 死锁本地回环节点（127.0.0.1），严禁入云   │
  │  • 公开云端任务      ──► PII 敏感外发拦截器（邮箱/电话/密钥/路径） │
  │  • 零付费白名单      ──► zero_cost_verified + :free + cost == 0  │
  └───────────────────┬──────────────────────────┬───────────────────┘
                      │ 公开验活队列              │ 隐私本地队列
                      ▼                          ▼
     ┌────────────────────────────────┐   ┌────────────────────────────┐
     │     N 路免费云端真并行集群       │   │  本地 GPU 通道（Ollama /   │
     │  通道 1: DeepSeek R1 (:free)   │   │  LM Studio / MLX / vLLM）  │
     │  通道 2: Qwen3 Coder (:free)   │   │  • 忙时礼让锁（/api/ps 或   │
     │  通道 3: Llama 3.3 70B (:free) │   │    /metrics 检测主人占用）  │
     │  通道 N: Nemotron / Groq / NIM │   │  • 自动避让，绝不卡桌面     │
     │  • 单路退避 30s -> 90s -> 240s │   └─────────────┬──────────────┘
     │  • 15 分钟自动 probe 探活复活   │                 │
     └────────────────┬───────────────┘                 │
                      │                                 │
                      ▼                                 │
     ┌────────────────────────────────┐                 │
     │      跨模型红蓝对抗质检环        │                 │
     │  模型 A 初稿 ──► 强制派给模型 B  │                 │
     │  (B != A) 找反例、修缺陷出终稿   │                 │
     └────────────────┬───────────────┘                 │
                      └───────────────┬─────────────────┘
                                      ▼
            ┌──────────────────────────────────────────────────┐
            │  JSONL 实时断点续传（重启自动跳过已完成任务）       │
            │  --until 准点优雅收车（等在途请求安全落盘）         │
            │  晨间战报：PROGRESS.md / SUMMARY.md              │
            │  逐条成品：outputs/<task_id>.md                  │
            └──────────────────────────────────────────────────┘
```

---

## 五大硬核特性

1. **严格零付费白名单（绝不偷偷扣费）**
   - 每条云端线路必须显式配置 `"zero_cost_verified": true`，OpenRouter 强制校验 `:free` 后缀，其他免费层需显式声明 `"allow_free_endpoint": true`；
   - 硬拒所有付费旗舰模型与 `auto/router/fallback` 动态路由；
   - `probe` 子命令发送 `17 + 25 = 42` 算术探活并校验 `usage.cost == 0`，推理期间若上游返回任何非零费用立即熔断停用该通道。
2. **代码级公私硬隔离 + 云端 PII 防泄密门禁**
   - 标记 `"only_local": true` 的任务在调度入口硬断言只能走 `kind == "local"` 且默认仅允许回环地址（`127.0.0.1` / `localhost`）；
   - 发往云端前默认扫描邮箱、手机号、座机号、API Key/Token 模式、私钥头及本地用户目录路径，命中即阻断并记入 `security_blocks.jsonl`。
3. **N 路真并行 + 单路指数退避 + 自动探活复活**
   - 每条验活模型独占 1 个工作线程，互不拖累；某一路遇 `429/502/超时` 仅对该单路指数退避（`30s -> 90s -> 240s`），任务立刻由其他健康线路接手，冷却后自动 `probe` 复活。
4. **本地 GPU 忙时礼让锁**
   - 支持配置 `local_metrics_url`（兼容 Ollama `/api/ps`、vLLM/MLX/llama.cpp 的 Prometheus `/metrics` 及自定义 JSON 忙闲接口），检测到你正在用本地模型时自动礼让休眠，不计故障、不卡电脑。
5. **跨模型红蓝对抗 + 到点优雅收车 + 断点续传**
   - `enable_critique: true` 自动把首轮初稿派给**异构模型**挑刺升级；支持 `--until 2026-12-16T06:30:00+08:00` 准点停派并等在途任务安全落盘；JSONL 实时追加，随时中断随时续跑。

---

## 10 秒极速安装

### 1. Agent Skills 标准一键安装（通吃 Claude Code / Codex / Cursor / OpenCode / Antigravity）
```bash
npx skills add davidwanner636-glitch/free-model-night-shift
```

### 2. Claude Code 插件市场一键安装
```bash
/plugin marketplace add davidwanner636-glitch/free-model-night-shift
/plugin install free-model-night-shift@free-model-night-shift
```

### 3. 纯 Python 零依赖（3 行跑通）
```bash
git clone https://github.com/davidwanner636-glitch/free-model-night-shift.git
cd free-model-night-shift
pip install -e .   # 可选：安装全局 `night-shift` 命令；也可直接用 python3 运行脚本
```

---

## 3 步发车上手

```bash
# 1. 一键生成示例配置与任务包
night-shift init --dir ./my-night-shift

# 2. 导出免费云端 API Key -> 离线脱敏体检 -> 实测零付费探活
export OPENROUTER_API_KEY="你的免费账号Key"
night-shift dry-run --config ./my-night-shift/config.json --tasks ./my-night-shift/tasks.jsonl
night-shift probe   --config ./my-night-shift/config.json --state-dir ./my-night-shift/.state

# 3. 发车干到明早 06:30，准点优雅收车并输出晨间战报
night-shift run \
  --config ./my-night-shift/config.json \
  --tasks ./my-night-shift/tasks.jsonl \
  --out-dir ./my-night-shift/out \
  --state-dir ./my-night-shift/.state \
  --until 2026-12-16T06:30:00+08:00
```

随时查看实时战绩：
```bash
night-shift status --state-dir ./my-night-shift/.state
```

---

## 脱敏实测通宵战报示例（`SUMMARY.md`）

以下为 6.5 小时通宵多路并发（云端免费池 + 本地 GPU + 跨模型红蓝对抗）的脱敏实测对比数据：

| 指标 | 实测结果 |
| :--- | :--- |
| **总运行耗时** | `6h 28m`（06:30 准点优雅收车） |
| **完成成品总数** | `248 条`（`164 条初稿` + `84 条跨模型红蓝终稿`） |
| **累计高密度产出** | `1,142,800 字`（全量 Markdown 落盘） |
| **隐私本地任务** | `42 / 42` 全程本地回环完成（云端外发 `0` 次，忙时礼让 `6` 次） |
| **云端总费用** | **`$0.00`**（逐条回执核验零费用） |

| 模型通道 | 类型 | 状态 | 成功 | 失败 | 429 | 礼让 | 平均耗时 | 累计字数 |
| :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openrouter/deepseek-r1-free` | cloud | `ready` | 38 | 2 | 2 | 0 | 24.6s | 214,320 |
| `openrouter/qwen3-coder-free` | cloud | `ready` | 44 | 1 | 1 | 0 | 16.8s | 229,110 |
| `openrouter/llama-3.3-70b-free` | cloud | `ready` | 41 | 3 | 3 | 0 | 14.2s | 188,450 |
| `openrouter/nemotron-free` | cloud | `ready` | 36 | 2 | 1 | 0 | 28.1s | 206,980 |
| `openrouter/mistral-small-free` | cloud | `ready` | 47 | 4 | 4 | 0 | 11.9s | 161,540 |
| `local/ollama-qwen` | local | `ready` | 42 | 0 | 0 | 6 | 19.4s | 142,400 |

---

## 离线单元测试

```bash
python3 -m unittest discover -s tests -v
```

测试完全离线运行（内置标准库本地 mock HTTP 服务，零外网调用），完整覆盖零付费白名单、`usage.cost > 0` 熔断、`only_local` 硬隔离、云端 PII 拦截、多路并发与单路 429 指数退避、自动探活复活、本地 GPU 礼让、红蓝对抗排除原模型及断点续传。

---

## 开源协议

[MIT License](LICENSE)
