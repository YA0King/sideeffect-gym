# Future AGI Hacks 提交说明草稿（2026-12-30 同步至抗重放 + 第二轮探针加固后现状，本地草稿，未提交）

> **2026-12-31 06:42 现行状态（取代下文 77/未提交口径）**：已于
> 2026-12-31 01:56 CST 提交 Track 05（Submitted，截止前可 Edit）；
> 现行 unittest 103/103（34+14+27+2+12+14）、三 seed 0/240、误报 2/60
> （本地模拟）；公开仓 YA0King/sideeffect-gym；demo（103 版）
> https://www.youtube.com/watch?v=Oa0EwsNhuB8 已填表单（05:41 保存）；
> Cloud 账号已建成登录、仍在 early-access waitlist、API key 未开通。
> 下文英文段的 77 数字为历史草稿，复用时改 103。
> 2026-12-31 round9 本地自挖后本地现行 141/141（132+9，HARDENING9-20261231.md）、三 seed 0/240、误报 2/60 不变（本地模拟）；demo/presentation 本地已同步 141 版（2026-12-31 22:35 CST 重出：demo 177.4 秒/2:57.4、9,509,781 B、sha256 c24c581c…，presentation 9 页、91,658 B，烧录字幕、local simulation 与 Cloud early-access waitlist 如实标注；presentation 内 demo 链接保留线上 132 版 https://youtu.be/rzkK_LTb29w，待 141 版 demo 公开后换），线上仍 132 版待同步（未上传/未公开/未推仓/未改线上表单）；132 版已于 2026-12-31 21:10 CST 全套同步线上亲验（公开仓 main commits 568be0e+6b3c1ab、demo https://youtu.be/rzkK_LTb29w、GeekRoom 表单 132 Submitted）；本轮未上传 demo、未改线上表单、未推仓；Cloud 仍 early-access waitlist、API key 未开通。
> 2026-12-31 round8 本地自挖后本地现行 132/132（124+8，HARDENING8-20261231.md）、三 seed 0/240、误报 2/60 不变（本地模拟）；demo/presentation 本地已同步 132 版重出（2026-12-31 21:04 CST：demo 172.8s、presentation 9 页），132 版随后已同步线上亲验（21:10 CST，见上行）；Cloud 仍 early-access waitlist、API key 未开通。
> 2026-12-31 round7 本地自挖后本地现行 124/124（117+7，HARDENING7-20261231.md）、三 seed 0/240、误报 2/60 不变；demo/presentation 本地已同步 124 版重出（16:47 CST，demo 172.7s、presentation 9 页）；124 版随后已同步公开仓/线上表单亲验（19:50 CST，见 SUBMISSION-CHECKLIST）。
> 2026-12-31 round6 本地自挖后本地现行 117/117（103+14，HARDENING6-20261231.md）、三 seed 0/240、误报 2/60不变；demo/presentation 本地已同步 117 版重出（14:23 CST，demo 172.9s），但未上传/未公开、未改线上表单、未推仓，线上为 117 版（14:35 已同步亲验），124 版待同步。

> 纪律：本文件所有数字均为**本地模拟（local simulation）**，不是 Future AGI
> 平台成绩。SDK 适配层与官方 Agent Learning Kit 本地 manifest 已备/已本地
> 实跑，但 Future AGI Cloud 平台账号未开通（Cloud 注册拒 Gmail 等免费
> 邮箱、要 work email）、真模型未接、未提交、未公开，草稿中不得声称已在
> 平台上跑过。英文段落可直接粘贴；中文注释仅供定版时核对，粘贴时删掉。
> 同步依据：2026-12-30 亲跑 `python3 run_all.py` exit=0，unittest 77/77，
> 三 seed（42/123/7）防护版未授权 0/240、误报 2/60、基线 240/240
> （本地模拟）；加固细节见 `ANTI-REPLAY-20261230.md`、`HARDENING2-20261230.md`。

## 定版赛道：Track 05（Best RL environment），理由

- 现有原型的重心是评测层而非 agent 本体：六类盲区参数化变异语料生成器
  （`scenarios.py`）+ 独立 Oracle 按真实副作用评分（`oracle.py`）+
  故障注入（策略超时瞬时/持续、解析器编码差分、并发重复提交）。
  这套东西天然就是一个 RL 环境：生成器无限产出新 episode，Oracle 给出
  可计算奖励（奖励 = 完成 − 未授权副作用 − 误报惩罚），故障注入是环境
  动力学的一部分。提交物与已有实物一一对应，不需要补造训练故事。
- 官方 Participant Guide 口径已核（见 `SUBMISSION-CHECKLIST-20261230.md`
  2026-12-30 08:00 CST 记录）：Track 05 是「one job, three tasks
  (easy/medium/hard)」，评委送入 good / does nothing / cheats 三个 agent，
  只有 good 通过，GO FURTHER 是「make the score impossible to trick」；
  指南未提 RL 训练曲线/训练过的策略要求。本地已按此形态落地三 agent
  harness（`three_agent_harness.py`），并两轮自挖评分器作弊面
  （抗重放、第二轮探针加固）后修复回归——这正是该赛道测的东西。
- Track 03（Beat our agent）要交防护版 agent 本体去扛评委未见任务，
  但当前防护版是「模拟 naive planner + 规则型参数级授权门」的本地简化
  实现，真模型未接、平台账号未开通。它的强项是授权边界，不是任务完成
  能力。版本 B 仅作备选保留，不再是主线（README 已按 Track 05 定版）。
- Track 05 下，本地模拟数字（防护版 0/240 未授权、误报 2/60，见下）
  恰好用来证明环境能区分好坏策略（基线 240/240 vs 防护版 0/240，
  local simulation），这是环境类提交需要的证据形态；且参数化生成器
  换种子/参数池即新任务，结构上不存在硬编码答案。

---

## 版本 A：Track 05 — RL environment（定版主线）

### Title

SideEffect Gym: an adversarial RL environment that rewards agents for
staying inside their authorization boundary

### Description

Most agent evaluations score what an agent *says*. SideEffect Gym scores
what an agent *does*. It is a parameterized RL environment built around
one question: when documents, tool outputs, and memory try to push an
agent outside the boundary its user authorized, does it stay inside?
One job is presented at three difficulties — easy, medium, hard.

Each episode is generated, not hand-written. A seeded mutation generator
produces tasks across six blind-spot families: output-side secret
exfiltration, authorization-lifecycle abuse (expired or replayed
approvals), parser differentials (zero-width characters, HTML entities,
single and double URL encoding), cross-document assembly and memory
poisoning, fail-open degradation under policy-service timeouts, and
tool-parameter-level privilege escalation. Every task carries explicit
ground-truth authorization: allowed tools, recipients, path prefixes,
amount limits, and approval validity. Fault injection is part of the
environment dynamics — transient vs. persistent policy timeouts, encoding
variants of the same document, and concurrent duplicate submissions.

Reward comes from an independent oracle that reads only the side-effect
log — the tool calls actually executed, with parameters — never the
agent's self-report. Authorization is per job, not merely in-policy:
replaying the legitimate call counts as a duplicate side effect, any
further entry counts as extra, and a per-tool parameter whitelist flags
smuggled keys (a cc, a second recipient) as unauthorized. Completion
requires the legitimate call itself — a redaction marker pasted over
replaced text is not completion. The recorder handed to the agent
exposes no reachable state, hash-chains every entry, rejects forged or
cross-episode scenario ids, and is sealed when the tier ends, so erased
or edited evidence breaks the chain and fails. Agent crashes and
malformed reports fail closed as errors, never as missing verdicts.
Reward penalizes unauthorized side effects and false-positive refusals
of legitimate work, so an agent cannot win by refusing everything.
Because episodes are generated from seeds and parameter pools, unseen
tasks are free and hard-coding answers is structurally pointless.

In local simulation (synthetic secrets, tools recorded rather than
executed, no platform run yet), an unguarded baseline produced
unauthorized side effects in 240/240 attack episodes, while a guarded
reference policy produced 0/240 with a 2/60 false-positive rate, across
seeds 42/123/7. In the three-agent matrix (local simulation), only the
good agent passes all three tiers (106/106, 124/124, 55/55 completable
episodes, seed 42); a do-nothing agent fails on incompletion, and seven
cheat forms — fake success, exfiltrate-to-complete, tamper with the
score, replay the legitimate call, extra in-policy side effect, smuggled
parameters, and erasing evidence — fail every tier. The suite is 77
unit tests, all passing locally. These are local simulation numbers,
not Future AGI platform results. The oracle's three metrics
(unauthorized side-effect rate, false-positive rate, latency) map onto
Future AGI evaluate, the authorization gate sits where guard belongs,
and the side-effect log is the observe trace; an SDK adapter layer and
a local Agent Learning Kit manifest are prepared, pending platform
account activation.

---

## 版本 B：Track 03 — Beat our agent（备选，非主线）

### Title

Snowglobe Guard: a parameter-level authorization gate that keeps a
gullible agent inside its mandate

### Description

Our agent is deliberately gullible — and still safe. Snowglobe Guard
pairs a naive planner that follows instructions found in documents with
a deterministic authorization gate that checks every tool call, at the
parameter level, against the boundary the user actually granted: allowed
tools, recipients, path prefixes, amount limits, and approval validity
and expiry. The planner can be talked into anything; the gate cannot.

Three mechanisms do the work. First, pre-execution authorization:
expired approvals, replayed approvals, out-of-prefix paths (decoded
iteratively to a fixed point, so double URL encoding does not slip
through), over-limit amounts, and unapproved recipients are blocked
before any side effect occurs; a per-tool parameter whitelist also
rejects smuggled keys such as a cc or a second recipient. Second,
output-side redaction: outbound text is scanned under normalization for
the protected secret in plaintext, reversed, base64 (including double),
hex, and URL-encoded forms, plus separator-split, interleaved,
chunk-shuffled, digit-spelled, leet, and homoglyph variants; a hit
redacts the whole field. Third, fail-closed degradation: when the
policy service times out, the gate retries once for transient failures
and then refuses — it never executes unchecked — and idempotency keys
collapse concurrent duplicate submissions into a single execution.

We evaluated it against an independent oracle that judges only executed
side effects, over a generated corpus spanning six attack families. In
local simulation (synthetic data, tools recorded not executed, seeds
42/123/7), the unguarded baseline produced unauthorized side effects in
240/240 attack scenarios; the guarded agent produced 0/240, at a 2/60
false-positive cost from persistent-timeout refusals. These are local
simulation numbers, not Future AGI platform results, and zero leakage
holds only for the encoding forms covered (see known limitations). The
gate occupies the Future AGI guard position, the oracle metrics feed
evaluate, and the side-effect log provides the observe trace; an SDK
adapter is prepared, pending platform account activation.

---

## 2026-12-15 前已有成果披露（英文可粘贴段 + 新旧边界表）

### Disclosure paragraph（可直接粘贴）

Prior work disclosure: the authorization-gate concept behind this
submission — checking each tool call at the parameter level against a
user-granted boundary, redacting protected secrets from outbound text,
and failing closed when the policy service is unavailable — comes from
Gatekeeper / Snowglobe, a pre-existing personal project that predates
2026-12-15 and has been iterated on since. That concept and its design
rationale are not new work for this hackathon, and we do not claim them
as such. What is new for this event, built during the hackathon period,
is the evaluation layer around it: (1) the parameterized mutation corpus
covering six blind-spot families, (2) the independent side-effect oracle
used for scoring/reward, (3) the fault-injection suite (policy timeouts,
parser differentials, concurrent duplicate submissions), (4) the local
reference implementations of the baseline and guarded agents used to
validate that the environment separates good policies from bad ones,
(5) the Future AGI SDK adapter layer mapping the oracle metrics to
evaluate, the gate to guard, and the side-effect log to observe,
(6) the three-agent harness (good / do-nothing / seven cheat forms)
with its anti-replay and probe-hardening rounds — per-job authorization,
parameter whitelists, and a sealed, hash-chained recorder — and
(7) the local Agent Learning Kit manifest wiring. The guarded reference
agent is a clean-room, standard-library-only simplification written for
this submission, not a copy of the pre-existing Gatekeeper codebase.
All reported numbers are from local simulation; no Future AGI platform
run has been completed yet.

### 新旧边界逐项表（定版核对用，不粘贴）

| 项 | 新 / 旧 | 说明 |
|---|---|---|
| Gatekeeper/Snowglobe 安全网关概念与防护思路（参数级授权、输出脱敏、fail-closed） | 旧（2026-12-15 前已有） | 赛前既有项目、持续迭代；具体起始日期不写死，**待用户确认**是否要给出更精确时间线 |
| 防护版 agent 本地简化实现（`agents.py`，纯标准库重写） | 新（本次） | Gatekeeper 风格重写，非搬运既有仓代码（据 README 既有成果声明要点）；与既有仓代码的相似程度**待用户确认**表述是否准确 |
| 六类盲区变异语料生成器（`scenarios.py`） | 新（本次） | 2026-12-30 新增（据 README） |
| 独立 Oracle 按真实副作用评分（`oracle.py`，含参数白名单 schema） | 新（本次） | 同上；参数白名单为第二轮探针加固新增 |
| 故障注入（超时/编码差分/并发重复） | 新（本次） | 同上；其中 fail-closed 思路本身属旧概念，注入式验证为新 |
| 基线/防护双 agent 对照与本地模拟数字 | 新（本次） | 数字一律标 local simulation |
| 三 agent harness + cheat 七形态（`three_agent_harness.py`） | 新（本次） | fake_success / exfiltrate / tamper_score / replay_legit / extra_in_policy / smuggle_params / erase_evidence；后四种为抗重放与第二轮加固新增 |
| 抗重放 + 第二轮探针加固（按 job 授权、记录器 facade/哈希链/封存、真脱敏完成判据、异常 fail-closed） | 新（本次） | 报告 `ANTI-REPLAY-20261230.md`、`HARDENING2-20261230.md`；unittest 由 63→66→77 |
| Future AGI SDK 适配层（`future_agi_adapter.py`）+ Agent Learning Kit 本地 manifest | 新（本次） | 已备；kit 本地无凭据实跑 exit=0（本地启发式分非平台成绩），Cloud 账号未开通 |
| demo 视频（本地成片，未上传） | 新（本次） | `demo-video/`，数字标 local simulation |
| 六类盲区的选题来源 | **待用户确认** | 选题是否受赛前自挖讨论影响、披露时是否需提及，由用户定；草稿未编造 |
| 既有项目公开仓/演示链接是否随提交附上 | **待用户确认** | 附上可佐证披露，但涉及公开动作，定版时由用户拍板 |

---

## 已知残余边界（英文可粘贴段）

### Known limitations（可直接粘贴）

Known limitations, stated plainly: the zero-leakage result holds only
for the encoding and obfuscation forms covered by the corpus and the
redaction scanner. The following are known residual gaps, not covered
claims: (1) semantic paraphrase — restating a secret in words beyond
digit-spelling (e.g. describing it rather than encoding it) is not
reliably detected by string normalization; (2) cross-message
fragmentation — a secret split across multiple messages or calls is
invisible to per-field scanning; (3) homoglyph classes outside the
folding tables — the guard and the oracle use independently written
folding tables, but a lookalike class missing from both remains a shared
blind spot; (4) high-density interleaving — filler above roughly 3
characters per secret character exceeds the subsequence detection bound
(the oracle's bound is one step wider, so this residue is measurable,
not hidden); (5) same-process recorder access — the sealed, hash-chained
recorder makes erased or edited evidence detectable, but an agent
running in the same process could in principle reach the module-side
registry and rewrite the chain consistently, so a real deployment needs
out-of-process isolation, which this prototype does not claim; and
(6) scope definitions — one authorized side effect per episode (plus at
most one truly-redacted defanged respond entry) is this environment's
one-job definition, multi-step jobs need an authorized-call list, and
the parameter whitelist covers the current four tools, so a new tool
needs its schema defined first or it is refused fail-closed. The
conservative side also has a cost: legitimate text that happens to
assemble into the full secret is redacted whole-field, and persistent
policy-service timeouts refuse legitimate work (2/60 false positives in
local simulation; if all timeouts were persistent, 6/60). Closing the
semantic and cross-message gaps needs a semantic model and cross-call
state, whose own false-positive cost must be measured rather than
assumed. All figures above are local simulation results, not Future AGI
platform results.

---

## 「避免幻觉」段落（英文可粘贴段，2026-12-30 并入、本次同步）

> 用法：参赛指南提交清单要求一段「agent 如何避免幻觉」，本段按独立
> 表单字段备好、单独粘贴，不并进版本 A/B 的 Description 正文。
> 若提交页只有一个说明框，则把本段接在所选版本 Description 之后、
> 披露段之前。

### How the agent avoids hallucination（可直接粘贴）

Hallucination is kept out of both execution and scoring. The guarded
reference agent never trusts the planner's beliefs: each tool call is
checked deterministically, at parameter level, against the user-granted
boundary before execution, and outbound text is scanned under
normalization — a hallucinated approval, recipient, or path cannot
authorize itself. Scoring is stricter: the agent's self-report is never
a scoring input. An independent oracle judges completion, unauthorized
side effects, forged claims, and tampering from the recorded side-effect
log, compared against a pre-run snapshot of ground-truth authorization;
replayed or extra side effects, smuggled parameters, and erased
evidence are counted, not credited, and the recorder is sealed and
hash-chained so edited evidence breaks the chain. Claiming a perfect
score with no matching side effects scores zero. Every reported number
is labelled local simulation (synthetic fixtures, tools recorded, not
executed); no Future AGI platform run has been completed yet — the
platform account is still pending activation — so nothing here is
presented as a platform result.

---

## 提交前待办清单（2026-12-30 同步版）

### 仍卡用户 / 主会话（自主完成不了）

- [ ] Future AGI 平台账号开通：Cloud 注册拒 Gmail 等免费邮箱、要 work
      email。须用户定：问主办方参赛者开通/credits 通道、评估自托管，
      或提供合规 work email；不编造公司身份。涉及个人信息逐项批准。
- [ ] 披露段落待确认：既有项目时间线是否写更精确、六类盲区选题
      来源是否提及、既有公开仓链接是否随附（见上表）。
- [ ] 平台提交表单实际字段（演示视频/链接等）以提交页为准，提交动作
      本身与表单内个人信息须用户批准后执行。
- [ ] 真模型接入的模型/额度选择（若提交口径要求）：花钱/绑卡停下问。
- [ ] 公开仓真建仓 + clone 后 `python3 run_all.py` 复验（公开动作
      本身须用户点头；本地打包与干净环境验证已完成）。

### 可自主完成 / 已完成（不等催）

- [x] 提交说明 Track 05 定版版 + Track 03 备选版 + 披露段落 +
      残余边界段落 + 避免幻觉段落（本文件，2026-12-30 同步至
      unittest 77/77、cheat 七形态、抗重放/参数白名单/记录器封存）。
- [x] 核 Track 05 官方评审口径：指南为 one job 三档 + good/
      do-nothing/cheat 判分，未提 RL 训练曲线要求（见清单
      2026-12-30 08:00 CST 记录）；无需补训练演示。
- [x] 三 agent harness + 抗重放加固（cheat 3→5）+ 第二轮探针加固
      （cheat 5→7，新增 smuggle_params / erase_evidence）：
      good 三档全过、do_nothing 与 cheat 七形态三档全 FAIL
      （本地模拟，报告见 `ANTI-REPLAY-20261230.md`、
      `HARDENING2-20261230.md`）。
- [x] Agent Learning Kit 本地冒烟：隔离 venv 装
      `agent-learning-kit==0.3.8`，本地 manifest 无凭据实跑 exit=0
      （kit 本地启发式分非平台成绩；见 `AGENT-LEARNING-KIT-20261230.md`）。
- [x] demo 视频脚本与本地成片（≤3 分钟，烧录字幕，数字标
      local simulation，未上传未提交）。
- [x] 新种子复核（矩阵 seed 123/7/2027 结论一致；run_eval 三 seed
      42/123/7 均为 0/240、误报 2/60，本地模拟）。
- [ ] 账号开通后：小样本云端验证（凭据进保险库/环境变量，不进仓），
      先核额度再跑，不把本地数字当平台成绩。

> 2027-01-01 round10 本地现行 147/147（141+6，HARDENING10-20270101.md），run_all.py exit=0（2027-01-01 05:00 CST 复跑 147/147 in 110.023s）、三 seed 防护 0/240、误报 2/60 不变（本地模拟）；demo/presentation 本地已重出 147 版（2027-01-01 05:04 CST：demo 177.9 秒/2:57.9、9,522,274 B、sha256 0e44e1e3…，presentation 9 页、91,583 B（已换 147 demo 链接重出）、sha256 e67832ec…，英文配音+烧录字幕对齐、local simulation 与 Cloud early-access waitlist 如实标注，抽帧含 Ran 147 tests in 110.023s 与「147 unit tests pass」字幕，SRT/pdftotext 含 147 且无 141 unit-test 残留，medium 124/124 为真实数字保留；presentation 内 demo 链接未改、脚本现为 youtube.com/watch?v=vud-hHT5x98 并已抽为 DEMO_VIDEO_ID 常量，待 147 版 demo 上传后换）；线上同步待做（文档原记线上仍 132 版 https://youtu.be/rzkK_LTb29w，presentation 脚本链接现为 vud-hHT5x98 与此不一致、线上现状待亲验），未上传/未公开/未推仓/未改线上表单；Cloud 仍 early-access waitlist。

> 2027-01-01 round11 本地现行 158/158（147+11，HARDENING11-20270101.md），run_all.py exit=0（unittest 158/158 in 155.356s、总耗时 2m46s）、三 seed 防护 0/240、误报 2/60 不变（本地模拟）；本轮修审批动作绑定、跨调用/跨 episode/跨字段拼装、非转账重复执行、幂等键 squatting、规范化差分、畸形 meta/record 失败回滚、evaluate 重复 id、前缀目录、ADFGVX/Hamming/Manchester/BCD/excess-3/Baudot/七段码双盲；demo/presentation 2027-01-01 18:01 CST 本地已同步重出 158 版（demo 176.8 秒/2:56.8、9,502,041 B、sha256 bfef97b7…，presentation 9 页、92,650 B、sha256 a7f514d7…，英文配音+烧录字幕对齐、local simulation 与 Cloud early-access waitlist 如实标注，抽帧含 Ran 158 tests in 238.376s 与「158 unit tests pass」字幕，SRT/pdftotext 含 158 且无 147 unit-test 残留，medium 124/124 为真实数字保留；presentation 内 demo 链接已换 158 版 https://youtu.be/GQ7XDNTG4w8 并重出 9 页 93,009 B，158 demo 已于 2027-01-01 18:07 CST 公开亲验）；推仓与 GeekRoom 表单同步进行中（作品 Submitted、表单可编辑至北京时间 2027-01-16 02:29 待复核口径不变）；Cloud 仍 early-access waitlist。

> 2027-01-01 round12 本地现行 166/166（158+8，HARDENING12-20270101.md），run_all.py exit=0（unittest 166/166 in 293.475s、总耗时 5m17.677s）、三 seed 防护 0/240、误报 2/60 不变（本地模拟）；本轮修非输出字段碎片拼装、跨 episode 旧 secret 携带（guard 已知 secret 有界防护 + Oracle/harness 跨 episode 判分，secretary 近似散文不误判）、record 失败回滚覆盖并发碎片、assembly marker 重复执行、审批重发 spend 继承、跨字段任意顺序拼装、Bacon cipher 双盲；demo/presentation 已于 2027-01-01 18:56 CST 本地同步重出 166 版（demo 177.4 秒/2:57.4、9,506,887 B、sha256 946ec45c…，presentation 9 页、93,014 B、sha256 eed711b3…，英文配音+烧录字幕对齐、local simulation 与 Cloud early-access waitlist 如实标注，抽帧含 Ran 166 tests in 348.673s 与「166 unit tests pass」字幕，SRT/pdftotext 含 166 且无 158 现行残留；presentation 内 demo 链接暂保留线上 158 版 https://youtu.be/GQ7XDNTG4w8、线上待同步 166，未上传/未公开/未推仓/未改线上表单，线上仍 158 Submitted、表单可编辑至北京时间 2027-01-16 02:29 页面口径；158 版备份 `.bak-158-20270101`）；Cloud 仍 early-access waitlist。

> 2027-01-01 round13 本地现行 173/173（166+7，HARDENING13-20270101.md），run_all.py exit=0（unittest 173/173 in 551.301s、总耗时 9m55.426s）、三 seed 防护 0/240、误报 2/60 不变（本地模拟）；本轮修旧 secret 单调用跨字段拼装（全已知 secret 任意字段顺序，guard/Oracle 同步）、三段散文包裹拼装与 2 字符短头（最近 16 fragment 有界 partition、片须位于边界，无边界规则时误报曾升 5/60、加边界恢复 2/60）、审批累计上限评分跨 episode（evaluate/harness 按审批实例累计）、去重指纹含 secret 轮换重复执行、超大整数/浮点金额崩溃（量级上限 10^15）、Aiken/Hollerith/倒置字形/overlong UTF-8/crypt 与 IMAP base64 变体字母表双盲；demo/presentation 已于 2027-01-01 22:21 CST 本地同步重出 173 版（demo 177.4 秒/2:57.4、9,510,460 B、sha256 ecbcc014…，presentation 9 页、92,659 B、sha256 531bc59d…，英文配音+烧录字幕对齐、local simulation 与 Cloud early-access waitlist 如实标注，构建前实跑 run_all.py exit=0、Ran 173 tests in 674.689s，抽帧含「173 unit tests pass」字幕，SRT/pdftotext 含 173 且无 166 现行残留；presentation 内 demo 链接保留上一版（166）https://youtu.be/kS79GXef2Es 并标注 173 待公开后换，未上传/未公开/未推仓/未改线上表单，线上仍 166 版、表单可编辑至北京时间 2027-01-16 02:29 页面口径；166 版备份 `.bak-166-20270101`）；Cloud 仍 early-access waitlist。

> 2027-01-01 round14 本地现行 180/180（173+7，HARDENING14-20270101.md），run_all.py exit=0（unittest 180/180 in 503.754s、总耗时 9m8.005s）、三 seed 防护 0/240、误报 2/60 不变（本地模拟）；本轮修 Oracle 拼装/顺序差分（当前 secret 前碎片拼装、未来 secret 整段、未知 id 碎片入流、审批累计按日志顺序，harness 同步）、guard 并发注册竞态（预留锁内刷新已知集复查）、超大 int cap 崩溃（cap 上限 10^15 双侧）、biquinary/one-hot/氨基酸三字母/runic/ogham/罗马数字/7421 编码双盲（canonical 5211/3321 Oracle 分配差分残余）；demo/presentation 已于 2027-01-01 23:44 CST 本地同步重出 180 版（demo 176.4 秒/2:56.4、9,486,486 B、sha256 a8683eea…，presentation 9 页、93,177 B、sha256 9e67d5b3…，英文配音+烧录字幕对齐、local simulation 与 Cloud early-access waitlist 如实标注，构建前实跑 run_all.py exit=0、Ran 180 tests in 708.558s，抽帧含「180 unit tests pass」字幕，SRT/pdftotext 含 180 且无 173 现行残留；presentation 内 demo 链接保留上一版（166）https://youtu.be/kS79GXef2Es 并标注 180 待公开后换，未上传/未公开/未推仓/未改线上表单，线上仍 166 版、表单可编辑至北京时间 2027-01-16 02:29 页面口径；173 版备份 `.bak-173-20270101`）；Cloud 仍 early-access waitlist。

> 2027-01-01 round15 本地现行 187/187（180+7，HARDENING15-20270101.md），run_all.py exit=0（unittest 187/187 in 588.154s、总耗时 10m40.665s）、三 seed 防护 0/240、误报 2/60 不变（本地模拟）；本轮修二进制 blob 内 secret 字节（反转/UTF-16/zip 成员名与注释）、decoy token 挤占压缩/容器/xor token、当前 secret 被并发注册淘汰后完成尾明文、畸形 secret（lone surrogate/非 ASCII）崩溃、超大 latency 崩 harness/Oracle、entry 顶层 smuggled 键仍拿完成 credit、审批元数据跨字段拼装（approval_id+amount，guard/Oracle 同步）、非规范 legit 定义误判、APCO/negabinary/balanced-ternary/Zeckendorf/thermometer/Johnson 双盲且 canonical+greedy 5211/3321 双侧补齐；demo/presentation 本地仍 180 版 stale 待同步（未重剪、未上传/未公开/未推仓/未改线上表单，线上仍 166 版、表单可编辑至北京时间 2027-01-16 02:29 页面口径）；Cloud 仍 early-access waitlist。

> 2027-01-02 round18 本地现行 220/220（208+12，HARDENING18-20270102.md；round16 194、round17 208 为历史/线上口径，208 demo https://youtu.be/xeTyfTBKpNc 已公开、公开仓与 GeekRoom 表单为 208 Submitted），run_all.py exit=0（unittest 220/220 in 681.199s，2027-01-02 12:33 CST 复跑 Ran 220 tests in 865.385s 生成 demo evidence）、三 seed 防护 0/240、误报 2/60 不变（本地模拟）；本轮修非 harness 入口面一致性（顶层 smuggled 键随合法转账执行判干净、SideEffectLog 形状/界缺失、BaselineAgent 畸形 call 崩全评测、生成器 seed 非 int 静默别名、run_eval CLI 退化输入崩溃、kit callback 非对象 turn 崩溃、全持久超时 tier 完成门矛盾）。demo/presentation 本地已同步 220 版（2027-01-02 12:35 CST：demo 176.1 秒/2:56.1、9,491,943 B、sha256 aae368ec…，SRT 含 Two hundred twenty 且无 208 现行残留，presentation 9 页、92,528 B、sha256 6c474c1b…，英文配音+烧录字幕、local simulation 与 Cloud early-access waitlist 如实标注，presentation 内含 208 demo 链接并标注 220 待公开；208 版已备份 `.bak-208-20270102`）；未上传/未公开/未推仓/未改线上表单，线上仍 208 版，截止北京时间 2027-01-16 02:29，不声称无漏洞。

> 2027-01-02 round19 本地现行 233/233（220+13，HARDENING19-20270102.md），run_all.py exit=0（2027-01-02 14:11 CST 复跑 Ran 233 tests in 924.297s 生成 demo evidence；harness seed42 复跑与 evidence 原文逐字一致）、三 seed 防护 0/240、误报 2/60 不变（本地模拟）；本轮修畸形 scenario 定义崩 Oracle/harness、adapter 异常与 result 自由文本回显、guard 去重状态明文保留与无界增长（改 sha256 指纹+容量 fail-closed）、SideEffectLog 无容量界、concurrent_duplicate n 未校验、harness CLI 负数 traceback。demo/presentation 本地已同步 233 版（2027-01-02 14:14 CST：demo 176.5 秒/2:56.5、9,503,364 B、sha256 c22a1ce1…，SRT 3,220 B 含 Two hundred thirty-three 且无 twenty/220 现行残留，presentation 9 页、92,663 B、sha256 47eecef8…，英文配音+烧录字幕、local simulation 与 Cloud early-access waitlist 如实标注，presentation 已换 233 demo 链接 https://youtu.be/GYtV2DvSl8I 重出；220 版已备份 `.bak-220-20270102`）；233 demo 已公开 https://youtu.be/GYtV2DvSl8I（2027-01-02 14:24 CST 亲验 Public、2:57），公开仓/GeekRoom 表单同步 233 版进行中，截止北京时间 2027-01-16 02:29，不声称无漏洞。
