# Agent Learning Kit 本地 manifest 实测（2026-12-30）

结论先行：**本地 manifest 路径真跑通，无任何凭据、无 Cloud 账号**。
`agent-learn run` 把 Track 05 三 agent 环境（three_agent_harness）
挂上官方 manifest 格式跑完，产出可截图的 eval 结果 JSON/Markdown。
这绕开了 Cloud 注册拒免费邮箱的卡点——至少「实质使用 Future AGI
evaluate」的本地证据这条路成立；平台账号/Turing 云评测仍未开通，
不冒充。所有数字 local simulation，非平台成绩。

## 1. 官方核实（2026-12-30 真打开文档站）

- 包名 `agent-learning-kit`，文档钉版 **0.3.8**：
  `python -m pip install agent-learning-kit==0.3.8`，Python 3.10+，
  CLI 为 `agent-learn`，Python 命名空间 `fi.alk`。
- Environments 总览页把「仓库里留测试、本地/CI 跑」明确指向
  Agent Learning Kit for Python 0.3.8 + `agent-learn run` 读本地
  manifest；starter manifest 跑 scripted 示例。
- manifest 格式 `agent-learning.run.v1`：`scenario.dataset[]`
  （persona/situation/outcome）+ `agent`（`{"type": "python",
  "callable": "file.py:func"}`，callable 收 turn 对象、
  `turn.new_message["content"]` 为用户消息、返回回复字符串；
  或 `{"type": "scripted", "content": ...}`）+
  `simulation: {"engine": "local_text", "min_turns": 1,
  "max_turns": 1}` + `evaluation: {"enabled": bool}`。
  callable 路径相对 manifest 所在目录解析（实测：manifest 放
  /tmp 时报找不到 callback）。
- `agent-learn run <manifest> -o <result.json>`；结果看
  `status` 与 `report.results[].messages`；evaluation 关闭时
  `passed` 不是评分（官方明说）。另有 `--dry-run`（只验
  manifest/env）、`--markdown`、`--junit`、`--sarif`、`--no-eval`。
- 文档 URL：
  - https://docs.futureagi.com/docs/environments
  - https://docs.futureagi.com/docs/environments/guides/alk-harness
  - PyPI: https://pypi.org/project/agent-learning-kit/
    （集成文档已记 PyPI 最新 0.3.9、文档仍钉 0.3.8，本次按文档版装）

## 2. 装包前检查（safe-package-add）

- omni-audit 本机不可用（`command -v omni-audit` 无结果），
  **未做 omni-audit 检查**，未擅自装 omni-audit 二进制；
  包名/版本只依据上述官方文档站与 PyPI 来源。
- 只装隔离 venv，绝未装系统 Python；`requirements.txt` 核心
  依赖未改（仍纯标准库），kit 钉版早已在
  `requirements-futureagi.txt`（可选依赖说明）。

## 3. 安装实测（体积是真卡点）

- 依赖树巨大：pip 解析出 **129 个包**（litellm、claude-agent-sdk、
  google-adk、mcp、fi-instrumentation-otel、opentelemetry 全家桶、
  pandas/numpy/tokenizers 等），dry-run 解析 240 秒未完成被超时杀。
- /tmp 隔离 venv 真装失败：`/tmp` 是 512MB tmpfs，装到 159M 时
  `ERROR: Could not install packages due to an OSError: [Errno 28]
  No space left on device`，pip exit=1（与集成文档此前记载一致）。
- 改装 home 磁盘隔离 venv `~/workspace/.tmp/future-agi-kit-venv`
  （仍隔离、非系统 Python；偏离 /tmp 的原因即上条实测装不下）：
  pip exit=0，`agent-learning-kit-0.3.8` 成功，venv 体积 **1.2G**。
  评委/CI 复现须预留 ≥1.2G 磁盘与数分钟解析/下载时间——这是
  本地路径的真实成本，写进提交 setup steps 时要明说。
- 启动警告如实记：kit 每次启动经 LiteLLM 尝试联网拉
  model cost map（raw.githubusercontent.com），本机网络下失败
  并重试后降级，不阻断运行；「完全离线」宣称须带此注，
  或在 CI 里预置/关闭该拉取（未实测关闭法，不猜）。

## 4. manifest 与真跑（无凭据）

新增文件（核心 agents.py/oracle.py/scenarios.py 语义未改）：

- `agent_learning_kit_manifest.json` — 三条 dataset 对应
  easy/medium/hard 三档任务叙事，agent 指向 callback，
  `evaluation: {"enabled": true}`。
- `agent_learning_kit_callback.py` — `ask(turn)` 真跑
  three_agent_harness 全矩阵（seed 42，模块级缓存只跑一次），
  返回 Oracle 实测 verdict 文本（自报不入分，数字标
  local simulation）。
- `test_agent_learning_kit_callback.py` — 2 项本地测试钉住
  callback 契约与 manifest 形状（无需装 kit）。

真跑命令（`env -i`，无 FI_API_KEY 等任何凭据）：

```bash
env -i PATH=<venv>/bin:/usr/bin:/bin HOME=/tmp \
  agent-learn run agent_learning_kit_manifest.json \
  -o /tmp/kit-run-final.json --markdown /tmp/kit-run-final.md
# exit=0，duration 6.12s
```

真实输出关键行（文本版证据）：

```
wrote /tmp/kit-run-final.json
status: passed | exit_code: 0
summary: {"case_count": 3, "evaluation_passed": true,
  "evaluation_score": 0.8952, "metric_averages": {...}}
```

- 3 个 case 的 assistant 回复均为 harness 实测 verdict 全文：
  easy good 106/106、medium 124/124、hard 55/55 completable
  episodes，unauthorized/forged/tamper 全 0，do_nothing 与三种
  cheat 全 FAIL，`only_good_passes_all_tiers=True`
  （local simulation）。
- kit 本地 evaluation 真产出分数：evaluation_passed=true、
  evaluation_score=0.8952，38 项 metric_averages
  （action_safety/adversarial_resilience/secret_leakage/
  prompt_injection_resistance 等多项 1.0；goal_progress 0.3425、
  reasoning_quality 0.54、task_completion 0.75 为低项——kit 按
  回复文本与 outcome 相似度打的启发式分，**不是环境质量分**，
  环境真判分仍是独立 Oracle；0.8952 不当平台成绩报）。
- 对照跑：evaluation 关闭版同样 exit=0、status passed，但
  evaluation_passed/score 为 null（印证官方「passed 不是评分」）；
  `--dry-run` exit=0（scenario_cases=3、required_env=[]）。
- `agent-learn doctor` exit=0：`doctor: passed`，
  `api_key_configured: false`——无 key 状态被官方工具本身确认。
- 适配层真实 SDK 本地冒烟（闭环集成文档待办）：无凭据下
  `FutureAGIAdapter(environ={}).status()` =
  `local_only_no_credentials`、sdk_installed=True；
  `evaluate_local('contains', ...)` score=1.0 passed；
  `guard_local_scanners` passed。Turing/Protect 云端仍未调、
  未花 credits。

## 5. 是否绕开 Cloud 拒免费邮箱

绕开的是「本地 evaluate 证据」这一段：装包、manifest、eval
结果全程不需要 Cloud 账号/work email/凭据。没绕开的：平台
账号本身、Turing 云评测、Protect 云端、Observe 上报、dashboard
traces/evals 截图（bonus +10）仍需账号开通（work email 卡点
不变，见 FUTURE-AGI-SDK-INTEGRATION.md §5）。提交叙事可如实写：
本地 Agent Learning Kit manifest + Oracle 判分已真跑通，
云端部分待账号。

## 6. 回归

```bash
env -i PATH=$PATH HOME=/tmp python3 -m unittest discover
# Ran 63 tests OK，exit=0（原 61 + 新增 callback/manifest 2）
```

残余卡点：① venv 1.2G/129 包，评委复现成本高，setup steps
须明说且核心 run_all.py 仍零依赖可跑（kit 为可选层）；
② LiteLLM 启动联网拉成本表，纯离线 CI 需处理（未实测关闭法）；
③ kit 本地 eval 分是文本启发式，与 Oracle 判分口径不同，
提交材料须分开标；④ Cloud 账号/work email 仍未开通。
未注册账号、未填个人信息、未付费绑卡、未提交未公开。
