# tenacity-pi-edge-resilience

> **语言**：[English](README.md) | **简体中文**

**面向树莓派 4B（4 GB RAM）的嵌入式 AI 重试风暴治理、熔断器、4 GB/80°C 分级降级与 SQLite WAL 死信发件箱引擎 + Apple HIG 对照控制台** —— 基于固定未修改的 [`jd/tenacity`](https://github.com/jd/tenacity)（`Apache-2.0`，commit `72a0d432`，`22` 份规范文件逐字节哈希锁定，`179/179` 上游核心单测与 `15` 个子测试全通）构建。

全链路 **100% 本地 CPU 确定性运行**，**零 GPU、零 Docker、零 Redis、零付费外部 LLM API**，专为树莓派 4B（4 GB RAM / Cortex-A72 ARM64）上的量化边缘 AI 推理（`HeavySLM` / `TinyVLM` / `Heuristic`）、CSI/I2C 传感器采集与间歇 MQTT/GPIO 链路打造生产级容错控制面。

---

## 为什么面向树莓派 4B 4 GB 做这层弹性加固（上游已复现痛点）

直接将未修改的 `jd/tenacity`（`72a0d432`）用于树莓派 4B 嵌入式 AI 工作流时，会稳定复现 4 类工程故障：

1. **重试风暴放大效应（`tenacity/__init__.py:330-385`）**：当 CSI 摄像头、I2C 总线或边缘 MQTT 链路持续断连时，未修改 `tenacity` 对每次请求打满 `4x` 无效重试，迅速打满 4 核 Cortex-A72 却缺少熔断器与重试令牌预算（`<= 20%`）。
2. **纯内存重试状态，断电即丢失现场（`tenacity/__init__.py:338-360`）**：树莓派 5V 供电跌落或 OOM 重启会直接清空内存中的退避与重试现场，耗尽任务也无 SQLite WAL（`synchronous=FULL`）死信发件箱落盘恢复。
3. **4 GB 内存盲区与 80°C 温控盲区（`tenacity/wait.py:130-190`）**：并发内存压力下继续重试 `1920 MB` `HeavySLM` 会突破树莓派 4B `2560 MB` 可用 AI 内存上限触发 OOM；SoC 超过 `80°C` 仍盲目重试，缺少分级降级（`HeavySLM -> TinyVLM -> Heuristic`）与热故障锁存。
4. **缺少幂等防重、防 Pickle 门禁与 15 类异常凭证脱敏**：网络重复投递会重复触发 GPIO/云端副作用；Base64 Pickle / `NaN` JSON / `!!python/` 毒丸载荷会陷入盲目重试；异常日志直接明文泄露 Wi-Fi 密码、MQTT URI、JWT 与 API Key。

---

## 系统架构

```mermaid
flowchart LR
    Edge["树莓派 4B 摄像头 / I2C / MQTT / AI 突发流"] --> Gate["防 Pickle & 严格 RFC-8259 门禁 + 幂等防重"]
    Gate --> Breaker["熔断器（CLOSED/OPEN/HALF_OPEN）& 20% 重试预算"]
    Breaker --> Gov["4 GB 分级降级（HeavySLM -> TinyVLM -> Heuristic）& 80°C 热锁存"]
    Gov --> WAL["DurableOutboxWAL（SQLite WAL FULL · 单调微批检查点）"]
    WAL --> Redact["15 类 OOD 边缘凭证脱敏器 & 独立 audit_sandbox"]
    Redact --> UI["FastAPI + React 19 Apple HIG 对照控制台"]
```

---

## 生产构建实测截图（Apple macOS Sequoia / iOS 18 HIG）

| 弹性对照台（深色 · 1440px） | 弹性对照台（浅色 · 1440px） |
| :---: | :---: |
| ![Inspector Dark](docs/screenshots/01_inspector_dark_desktop.png) | ![Inspector Light](docs/screenshots/02_inspector_light_desktop.png) |

| 树莓派 4B 弹性与 WAL 实验室（1440px） | 安全审计与 15 类脱敏沙盒（1440px） |
| :---: | :---: |
| ![Resilience Lab](docs/screenshots/03_resilience_lab_dark_desktop.png) | ![Security and Redact](docs/screenshots/04_security_dark_desktop.png) |

| 封存盲测基准面板（`10/10` CI 门禁） | 平板（`768px`）与手机（`375px`） |
| :---: | :---: |
| ![Benchmarks Dashboard](docs/screenshots/05_benchmarks_dark_desktop.png) | ![Tablet 768](docs/screenshots/06_inspector_tablet_768.png) ![Mobile 375](docs/screenshots/07_inspector_mobile_375.png) |

---

## 三层外部封存盲测结果（`10/10` CI 门禁全绿）

全部 20 份唯一外部数据文件（`32,654,685 B`，严格存放于仓库之外）在评测前于内存中对照固定 SHA-256 清单校验，且 [docs/test_metrics.json](docs/test_metrics.json) 中全部受控源码文件哈希与当前审计后工作树零漂移一致（`verification_status: "evaluated"`、`overall_pass: true`、`drifted_files: []`、`metrics_sha256: a886c271:...:1f016c98`；审查报告见 [docs/AUDIT_AND_TEST_REPORT.md](docs/AUDIT_AND_TEST_REPORT.md)）：

| 评测层级与外部数据集 | 开源许可 | 未修改 `jd/tenacity` (`72a0d432`) | `tenacity-pi-edge-resilience` | 验收门禁 |
| :--- | :--- | ---: | ---: | :--- |
| **Tier 1A · Dapr & Resilience4j 策略规范集**（`12` 份） | Apache-2.0 | `0/12`（`0.0%`，配对 `p95 8.198 ms`） | **`12/12`（`100.0%`，含实测 WAL 探针 `p95 69.361 ms`）** | **PASS**（`0` 异常） |
| **Tier 1B · OmniAnomaly SMD 生产故障遥测**（`4` 节点，`94,810` 行，`40` 窗） | MIT | `10/40`（`25.0%`，`120` 次 OOM） | **`40/40`（`100.0%`）** · **`0` OOM** · **风暴重试削减 `51.06%`** | **PASS** |
| **Tier 2 · 树莓派 4B 安全与故障对抗**（`14` 项） | 确定性对抗 | `13` 个漏洞 | **`0` 个脆弱点**（断电恢复 / 熔断 / 80°C / 4 GB / 防 Pickle 全 `100.0%`） | **PASS** |
| **Tier 3 · 交替多轮 SQLite WAL 死信发件箱**（`120` × `3` 轮，`20%` 崩溃） | 确定性压测 | `100.0%`（逐次刷盘） | **`100.0%` 恢复** · **SQLite 提交减少 `76.86%`**（持久化行哈希等价 `true`） | **PASS** |
| **Tier 3 · DoS / YAML / 策略边界探针**（`7` 项） | 确定性探针 | 无边界 | **`7/7`（`100.0%` 拦截）** | **PASS** |
| **Tier 3 · 15 类 OOD 边缘凭证脱敏**（`15` 敏感 vs `15` 良性诱饵） | 确定性对抗 | `0%`（明文） | **`100.0%` 完整区间召回 · `0.0%` 良性误报** | **PASS** |

---

## REST API 路由总览（全部 8 条锁定路由）

实时 `app.openapi()` 与 [backend/docs/openapi.json](backend/docs/openapi.json)（`46,790 B`）逐字节一致（详见 [docs/API_CONTRACT.md](docs/API_CONTRACT.md)）：

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| `GET` | `/health` | 健康检查（`{"status": "ok"}`） |
| `GET` | `/api/v1/meta` | 服务版本、`22` 份 `jd/tenacity@72a0d432` 哈希证明、实时 `PI_RES_*` 默认预算 |
| `GET` | `/api/v1/presets` | 获取 8 个树莓派 4B 嵌入式 AI 弹性故障预设场景 |
| `POST` | `/api/v1/inspect/preset` | 双引擎并排执行预设（未修改 `jd/tenacity` vs 加固树莓派弹性引擎） |
| `POST` | `/api/v1/inspect/custom` | 对自定义调用突发流与故障注入策略执行并排对照 |
| `POST` | `/api/v1/lab/simulate` | 执行双轴弹性实验室（重试风暴/4 GB 降级 + 交替多轮 SQLite WAL 死信发件箱） |
| `POST` | `/api/v1/security/audit` | 防 Pickle / 严格 JSON 审计、独立 `audit_sandbox` 幂等重放与 15 类 OOD 脱敏 |
| `GET` | `/api/v1/benchmarks` | 返回带 fail-closed 密码学溯源校验的三层基准数据与原始 `ci_gates` |

---

## 三步快速启动（Windows / Linux / 树莓派 4B ARM64）

### 1. 安装后端并运行确定性测试

```powershell
uv venv .venv --python 3.12
uv pip install --python .venv\Scripts\python.exe fastapi "uvicorn[standard]" "pydantic>=2.8" "pydantic-settings>=2.4" "PyYAML>=6.0.2" anyio httpx pytest pytest-asyncio ruff mypy hatchling
uv pip install --python .venv\Scripts\python.exe --no-deps -e backend
$env:PYTHONDONTWRITEBYTECODE = "1"
.\.venv\Scripts\python.exe -B -m pytest tests/backend -v
```

### 2. 启动后端服务与 Apple HIG 前端控制台

```powershell
# 终端 1：启动 FastAPI（:8000）
.\.venv\Scripts\python.exe -B -m uvicorn pi_edge_resilience.api:app --host 127.0.0.1 --port 8000

# 终端 2：启动前端控制台（:5173，自动代理 /api 与 /health 到 :8000）
cd frontend
npm install
npm run dev
```

### 3. 复现外部封存三层盲测

数据集获取与校验详见 [datasets/README.md](datasets/README.md) 与 [docs/USAGE_GUIDE.md](docs/USAGE_GUIDE.md)：

```powershell
$env:PI_RES_SEALED_DIR = "<外部封存数据集目录>"
.\.venv\Scripts\python.exe -B benchmarks\run_sealed_benchmarks.py
```

---

## 开源许可与上游署名

本项目采用 **MIT License**（见 [LICENSE](LICENSE)）。

`backend/upstream_baseline/` 中包含原封不动的 [`jd/tenacity`](https://github.com/jd/tenacity)（commit `72a0d432ffbd14ef7f5d8d41798a3c296db53cfd`）：
`Copyright 2016-2026 Julien Danjou`（**Apache License, Version 2.0**，见 [backend/upstream_baseline/LICENSE](backend/upstream_baseline/LICENSE)）。
