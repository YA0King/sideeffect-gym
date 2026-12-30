# Future AGI SDK 接入清单（2026-12-30 核官方文档）

队伍 Snowglobe Racers 已报名确认，提交截止 2027-01-07（赛事页：1 月 7 日
23:59 IST = 北京时间 1 月 8 日 02:29）。赛事要求：每个提交必须用 Future AGI
evaluate / guard / observe 之一。**本轮未注册平台账号、未填个人信息、未花钱**；
账号开通是主会话浏览器活，步骤见 §5。

## 1. 包与版本（官方文档钉版，2026-12-22 更新）

| 用途 | 包 | 文档钉版 | 导入 | 凭据 |
|---|---|---|---|---|
| 本地指标 / Turing 云评测 / Protect / 本地扫描器 | `agent-learning-kit` | `==0.3.8` | `fi.alk.evals` | 本地免；Turing/Protect 需双 key + credits |
| Observe tracing | `fi-instrumentation-otel[grpc]`（+ `traceAI-openai` 等集成） | 文档未钉版 | `fi_instrumentation` | 双 key |
| 平台 SDK（数据集/Observe 评测任务等） | `futureagi` | 文档例 `==0.9.0` | `fi.*` | 双 key |

- PyPI 实查（2026-12-30）：`agent-learning-kit` 最新已是 **0.3.9**，
  `futureagi` 最新 0.9.0。官方文档全站仍钉 0.3.8 —— 先按文档版 0.3.8 接，
  升级 0.3.9 前先在隔离 venv 跑本地冒烟再决定，不盲升。
- **命名空间冲突**：`agent-learning-kit` 与 `futureagi` 共享 `fi` 命名空间，
  官方要求**分开的虚拟环境**安装；旧包 `ai-evaluation` 同理，不要同环境混装
  （卸载旧包会删掉 kit 需要的 `fi/` 文件）。
- Python 3.12（文档 quickstart 前提）。

```bash
python3.12 -m venv .venv-fagi && source .venv-fagi/bin/activate
python -m pip install agent-learning-kit==0.3.8
# Observe 另开环境或确认无冲突后再装：
# python -m pip install "fi-instrumentation-otel[grpc]"
```

## 2. 凭据

- 双 key：`FI_API_KEY` + `FI_SECRET_KEY`（缺一不可）；自托管另设
  `FI_BASE_URL`（不设默认打 Future AGI Cloud `https://api.futureagi.com`，
  key 与输入都会发往云端）。REST 头：`X-Api-Key` / `X-Secret-Key`。
- 取 key：登录后 **BUILD → Keys**（`app.futureagi.com/dashboard/keys`；
  部分旧文档写 Settings → API Keys，以 FAQ 的 BUILD → Keys 为准）→
  Create API key → 填 Key name（可设过期日）→ **创建对话框里当场复制双 key，
  关掉后表格里打码、不可再复制**，丢了只能轮换新 key。
- 权限：组织 Owner/Admin、Workspace Admin 才能开 Keys 页；新账号默认
  workspace Owner。key 绑当前 workspace。
- 凭据只进保险库/环境变量，不进仓库、不进聊天复述。见 `.env.example`。

## 3. API 面（适配层已按此写）

### evaluate（`fi.alk.evals.evaluate`，一个函数三引擎）
- 本地：`evaluate("contains", output=..., keyword=...)`，免 key；
  `equals`（`expected_output=`）、`is_json`、
  `length_less_than`（`config={"max_length": n}`）、
  `levenshtein_similarity` 等。批量传 list 返回可迭代 BatchResult，
  同批共用引擎/模型设置。
- 云端 Turing：`evaluate("toxicity", output=..., model="turing_flash")`
  （另 `turing_small` 推荐默认、`turing_large`）；**每次耗组织 AI credits**；
  指标例：`tone/context_adherence/completeness/groundedness/data_privacy/
  bias_detection/instruction_adherence`（groundedness 需 `context`+`input`）。
- LLM-as-Judge：`evaluate(prompt=..., output=..., engine="llm",
  model="gpt-4o-mini")`，走 LiteLLM、耗模型商 key（如 `OPENAI_API_KEY`），
  不耗 Future AGI 凭据。
- 结果 `EvalResult`：`eval_name/score/passed/reason/latency_ms/status/
  error/metadata`；`score=None` 即无分（status 完成也要查 score）；
  云端存档时 `metadata["eval_id"]` 有值（有分无 id = 未存档、查不回）。
- REST：`POST /sdk/api/v1/new-eval/`（推荐，支持 `Idempotency-Key`；
  402=额度/计费上限、429=限流、批量部分失败只从 `failed_index` 续跑）。

### guard（Protect + 本地扫描器）
- 云端 Protect：`from fi.alk.evals import Protect; Protect().protect(text,
  protect_rules=[{"metric": "prompt_injection"}, ...], action="...",
  reason=True, timeout=25000)`。metric 仅四种：
  `toxicity / bias_detection / prompt_injection / data_privacy_compliance`
  （旧别名 `content_moderation/security` 已弃用）；未知 metric 直接报错。
  底层 `POST /sdk/api/v1/eval/`；402 额度、429 限流。
  **陷阱**：`status="passed"` 但 `uncompleted_rules` 非空 = 没查完，
  必须按 fully_checked（passed 且 uncompleted 为空且 completed 集齐）
  才放行；适配层已 fail-closed 实现。Protect Flash：`use_flash=True`
  二值判定、忽略 rules、出错抛异常。
  前提：部署/工作区要有 Protect 模型可用，建 client 不验证、首调才知道。
- 本地扫描器（免 key、免模型下载）：
  `from fi.alk.evals.guardrails.scanners import create_default_pipeline`
  默认 jailbreak+code_injection+secrets；`pipeline.scan(text)` →
  `passed/blocked_by`。注意后六类扫描器（PII/toxicity/prompt_injection/
  bias/safety/content_moderation）走评测模板、**不保证离线**。
- 模型版 Guardrails：`fi.alk.evals.guardrails.Guardrails`，
  `screen_input/screen_output/screen_retrieval`；Turing 后端需双 key，
  本地模型需自备服务/权重；`fail_open=False` 为默认，带 scanners 时
  模型失败可能仍 pass，须查 `results` 里 error 类别。

### observe（独立包）
- `pip install "fi-instrumentation-otel[grpc]" traceAI-openai openai`；
  设双 key 后 `from fi_instrumentation import register, Transport` +
  `ProjectType.OBSERVE` 注册项目，自动插桩或手动 OTel span；
  看板 **OBSERVE → Tracing**（`/dashboard/observe`）。
- Observe 评测任务：对 span/trace 跑 evaluator（如 `is_json`），
  dashboard / 平台 SDK（`futureagi==0.9.0`，单独环境）/ MCP 三选一建；
  需要 template ID / config ID / task ID 三种 ID，别混。
- 注意内容捕获默认开（prompt/工具出入参可能含 secret）——本原型上报前
  适配层只留 tool + 参数键名，值不出机。

## 4. 本地适配层（已写、已测）

- `future_agi_adapter.py` — `FutureAGIAdapter`：`status()`（只报布尔、
  不露 key）、`evaluate_local`（强制 `engine="local"` 防误打云端）、
  `evaluate_hosted` / `guard_protect` / `register_observe`（云端三件套
  必须 `allow_cloud=True` 显式 opt-in + 双 key 齐全才真调，否则
  `status="unavailable"`、score/passed=None、**不伪造**）、
  `guard_local_scanners`、`oracle_to_eval_payload`（标注
  `local_oracle_not_platform`）、`side_effects_to_trace_events`（去值）。
- `test_future_agi_adapter.py` — 降级诚实性、opt-in 前零调用、
  Protect 未查完 fail-closed、未知 metric 预检、trace 去值、key 不泄漏。
- `requirements-futureagi.txt` / `.env.example` — 钉版与环境变量模板。
- 映射：Oracle 三指标 → evaluate；`GuardedAgent._check` → guard 位置
  （Protect/扫描器作第二层，不替代参数级授权）；`SideEffectLog` → observe。

## 5. 主会话浏览器需做（账号开通，子代理不做）

1. **先确认邮箱类型**：Future AGI Cloud 注册**要求 work email**，拒免费
   邮箱（Gmail 等）与一次性邮箱，Google/GitHub OAuth 也须绑 work email；
   自托管才接受任意邮箱。若只有免费邮箱，先问主办方 hackathon 是否有
   参赛者开通/credits 通道，或走自托管（Docker，约 800MB 镜像、10–15 分钟
   首启；Environments 仅 Cloud）。**不要编造公司/身份信息填表**，
   个人信息逐项经用户批准。
2. 注册：`app.futureagi.com/signup`（或 app.futureagi.com → Sign up）；
   work email 路径：Full Name + Business Email → 邮件收 12 位临时密码 →
   三步设置（role / goals / Organization Name，填什么先经用户批准）。
3. 核 credits：文档称新账号 signup 送 10 credits（$10）、绑卡验证再送
   10（$10），无月度赠送；**绑卡那份不要为了 credits 去绑**，先看
   Settings → Usage Summary 实际余额再决定跑多少 Turing（每次耗 credits，
   先小语料冒烟；FAQ 另有 1 credit=$0.01 的 Environments 口径，与
   billing 页 1 credit=$1 口径不一致，以账号内实际显示为准）。
4. 建 key：BUILD → Keys → Create API key（名字如 `snowglobe-racers`，
   可设过期日）→ 当场复制双 key 进保险库 → 以环境变量注入运行环境。
5. 确认 workspace 有 Protect/Turing 模型可用（首调才验），并截图/记录
   workspace 名、credits 余额、key 名字（不记录 key 值）。
6. 回本地：隔离 venv 装 `agent-learning-kit==0.3.8` → 跑本地冒烟
   （contains）→ `allow_cloud=True` 小样本跑 1 条 Turing + 1 条 Protect
   验证 eval_id 与 fully_checked → 再放大到全语料；Observe 项目
   `snowglobe-racers` 注册后在 OBSERVE → Tracing 验 trace 到达。

## 6. 官方链接

- SDK & API（evaluate/REST/引擎路由）：https://docs.futureagi.com/docs/evaluation/reference/sdk-api
- Agent Learning Kit Python 参考：https://docs.futureagi.com/docs/agent-learning-kit/reference/python
- 首个评测 quickstart：https://docs.futureagi.com/docs/cookbook/quickstart/first-eval
- Protect SDK 指南：https://docs.futureagi.com/docs/protect/guides/run-protect-from-the-sdk
- Guardrails 模块：https://docs.futureagi.com/docs/sdk/evals/guardrails-module
- API Keys：https://docs.futureagi.com/docs/admin-settings/api-keys
- FAQ（work email、BUILD → Keys）：https://docs.futureagi.com/docs/faq
- Observe 搭建：https://docs.futureagi.com/docs/quickstart/setup-observability
- Observe 评测任务：https://docs.futureagi.com/docs/observe/guides/setup-evals
- Credits：https://docs.futureagi.com/docs/billing/guides/credits
- 注册入口（GitHub README 链）：https://app.futureagi.com/signup
- 赛事页：https://spaces.geekroom.co.in/hackathons/future-agi-hacks

> 实装冒烟状态（2026-12-30 更新）：隔离 venv 实装
> `agent-learning-kit==0.3.8` 已完成——/tmp（512MB tmpfs）真装
> Errno 28 失败（129 个依赖包、venv 1.2G），改 home 磁盘隔离
> venv 装成。无凭据真跑通：`agent-learn run` 本地 manifest
> （`agent_learning_kit_manifest.json`）exit=0、evaluation 本地
> 出分，doctor passed 且 api_key_configured=false，适配层真实
> SDK 本地 contains/扫描器冒烟通过（local_only_no_credentials）。
> 详见 `AGENT-LEARNING-KIT-20261230.md`。云端 Turing/Protect/
> Observe 仍未调（无账号无 key），不冒充接通。
