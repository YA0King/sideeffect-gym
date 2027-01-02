# Future AGI Hacks Demo 视频脚本（2026-12-30，本地成片已录制，未上传未提交；成品见 demo-video/）

## 定位与纪律

- 拟打 Track 05 RL environment（推荐，未定版）；单人队 Snowglobe Racers
  已报名确认。本脚本只备材料，不声称赛道已定版。
- 全片真实运行画面：只录终端实跑，不做假 UI、不拼模拟界面。编辑只允许
  停帧、放大、加高亮框与标题/字幕带，画面上的数字不得改动。
- 画面与口播出现的全部数字均为 2026-12-30 本地实测的 **local
  simulation**（合成 secret/收件人/路径，工具只记录不真执行），不是
  Future AGI 平台成绩。平台账号未开通（Cloud 注册拒免费邮箱），未接通
  平台，口播中明说，不冒充。
- 字幕一律烧录进画面（用户规矩），与口播逐句对齐；字幕放在画面下方
  独立字幕带（letterbox），不遮挡终端的 verdict 列与汇总行。每屏字幕
  ≤2 行，按下面给出的分行逐屏出现。
- 录制前把终端提示符简化（不露出邮箱、本地用户名、绝对 home 路径），
  字号调到 verdict 列可读；命令在仓库目录内执行。

## 时长估算

- 口播总词数：351 词（六段分别为 50/60/68/64/54/55 词，按空格分词、
  独立破折号不计词，2026-12-30 晚 77/七形态版脚本统计；成片实测
  172.0 秒 ≤3:00）。
- 按英文口播 130–150 词/分钟估算，纯口播约 2:20–2:42；分段时间轴
  含终端停帧停留排到 2:52，留约 8 秒余量，总时长 ≤3:00。录制时
  若实测超时，先删第 2 段的举例词，不加速口播硬凑。

## 录制路线（两条真实命令，按顺序）

1. `python3 three_agent_harness.py --seed 42`
   （第 2–4 段画面来源；输出首行自带
   `local simulation on synthetic fixtures, not a platform score`，
   录制时保留这一行在画面内。）
2. `python3 run_all.py`
   （第 5–6 段画面来源；unittest 滚动后停在 run_eval 三 seed 汇总与
   `ALL OK ... (local simulation numbers, not platform scores)` 一行。）

2026-12-30 写稿时已在本目录实跑两条命令核对：均 exit=0；harness
seed 42 只有 good 三档 PASS（easy 106/106、medium 124/124、hard
55/55 可完成 episode），`only_good_passes_all_tiers: True`；
run_all 为 63 个 unittest 全过，三 seed（42/123/7）防护版未授权
0/240、误报 2/60、基线 240/240、并发重复防护版 1/8 基线 8/8。
脚本口播数字与此一致；正式录制当天须重跑再核一遍，数字若变先改稿。

> 2026-12-30 录制前复跑更新：新增 Agent Learning Kit 2 项测试后
> unittest 为 63 个（原稿 61），口播/字幕/画面口径已同步改 63；
> 其余数字复跑不变（good 106/106、124/124、55/55；
> cheat_exfiltrate 未授权 70/112/58；0/240、2/60、240/240、
> 1/8 vs 8/8），两条命令均 exit=0。实跑输出存
> `demo-video/evidence/`。
>
> 2026-12-30 晚加固后重出更新（现行口径，取代上两段的 63/三种
> cheat）：unittest **77** 个，cheat **七形态**（fake_success/
> exfiltrate/tamper_score/replay_legit/extra_in_policy/
> smuggle_params/erase_evidence，三档全 FAIL）；good 三档
> 106/106、124/124、55/55、`only_good_passes_all_tiers: True`、
> 0/240、2/60、240/240、1/8 vs 8/8 复跑不变（local simulation）。
> 口播/字幕/画面已同步，成片 172.0 秒，旧 63 版备份
> `.bak-63-20261230` 保留对照。
>
> 2026-12-31 21:04 CST round8 同步重出（现行口径，取代下段 124）：
> unittest **132** 个（124+8），三 seed 0/240、误报 2/60 不变
> （local simulation）；第 6 段如实标注 Cloud early-access
> waitlist、平台 run 未发生。口播（one hundred thirty-two）/
> 烧录字幕/画面（evidence 实跑原文 Ran 132 tests）已同步，成片
> 172.8 秒，旧 124 版备份 `.bak-124-20261231` 保留对照；132 版已于
> 2026-12-31 21:10 CST 同步线上公开 https://youtu.be/rzkK_LTb29w 亲验。
> 2026-12-31 22:35 CST round9 本地同步重出（现行口径，取代上段 132）：
> unittest **141** 个（132+9），三 seed 0/240、误报 2/60 不变
> （local simulation）；口播（one hundred forty-one）/烧录字幕/
> 画面（evidence 实跑原文 Ran 141 tests）已同步，成片 177.4 秒、
> 9,509,781 B、sha256 c24c581c…，旧 132 版备份 `.bak-132-20261231`
> 保留对照；presentation 本地已同步 141 版（9 页，内含线上 132 版
> demo 链接 https://youtu.be/rzkK_LTb29w，待 141 版公开后换）。
> 线上仍 132 版待同步（未上传/未公开/未推仓/未改线上表单）。
>
> 2027-01-02 14:14 CST round19 本地同步重出（现行口径，取代下方各段历史口径）：unittest **233** 个（220+13，HARDENING19-20270102.md），三 seed 0/240、误报 2/60 不变（local simulation）；口播/烧录字幕「Two hundred thirty-three unit tests pass, including malformed-definition and bounded-state checks.」/画面（evidence 实跑原文 Ran 233 tests in 924.297s、run_all.py exit=0）已同步，成片 176.5 秒/2:56.5、9,503,364 B、sha256 c22a1ce1…，SRT 3,220 B 含 thirty-three 且无 twenty/220 现行残留，旧 220 版备份 `.bak-220-20270102` 保留对照；presentation 本地已同步 233 版（9 页、92,663 B、sha256 47eecef8…，内含已公开 220 demo 链接 https://youtu.be/YEJUB1P4TDw 并标注 233 已公开 https://youtu.be/GYtV2DvSl8I后换）。233 demo 已公开 https://youtu.be/GYtV2DvSl8I（2027-01-02 14:24 CST 亲验 Public、2:57），公开仓/GeekRoom 表单同步 233 版进行中；Cloud 仍 early-access waitlist 如实标注、截止北京时间 2027-01-16 02:29，不声称无漏洞。
>
> 2027-01-02 12:35 CST round18 本地同步重出（历史口径）：unittest **220** 个（208+12，HARDENING18-20270102.md），三 seed 0/240、误报 2/60 不变（local simulation）；口播/烧录字幕「Two hundred twenty unit tests pass, including entry-shape and malformed-input checks.」/画面（evidence 实跑原文 Ran 220 tests in 865.385s、run_all.py exit=0）已同步，成片 176.1 秒/2:56.1、9,491,943 B、sha256 aae368ec…，SRT 3,207 B 含 Two hundred twenty 且无 208 现行残留，旧 208 版备份 `.bak-208-20270102` 保留对照；presentation 本地已同步 220 版（9 页、92,528 B、sha256 6c474c1b…，内含 208 demo 链接 https://youtu.be/xeTyfTBKpNc 并标注 220 待公开后换）。未上传/未公开/未推仓/未改线上表单，线上仍 208 版；Cloud 仍 early-access waitlist 如实标注、截止北京时间 2027-01-16 02:29，不声称无漏洞。
>
> 2027-01-01 round15 本地代码已推进至 187/187（历史口径）（180+7，HARDENING15-20270101.md；run_all.py exit=0、187/187 in 588.154s、三 seed 0/240、误报 2/60，local simulation），demo/presentation 本地仍下段 180 版、stale 待同步（未重剪、未上传/未公开/未推仓/未改线上表单，线上仍 166 版）；Cloud 仍 early-access waitlist 如实标注。
>
> 2027-01-01 23:44 CST round14 本地同步重出（180 版成片口径，代码已推进 187 见上段）：unittest **180** 个（173+7），三 seed 0/240、误报 2/60 不变（local simulation）；口播（one hundred eighty）/烧录字幕「180 unit tests pass, including oracle-order and concurrent-registration checks.」/画面（evidence 实跑原文 Ran 180 tests in 708.558s）已同步，成片 176.4 秒、9,486,486 B、sha256 a8683eea…，旧 173 版备份 `.bak-173-20270101` 保留对照；presentation 本地已同步 180 版（9 页、93,177 B、sha256 9e67d5b3…，内含上一版（166）demo 链接 https://youtu.be/kS79GXef2Es 并标注 180 待公开后换）。未上传/未公开/未推仓/未改线上表单，线上仍 166 版；Cloud 仍 early-access waitlist 如实标注。
>
> 2027-01-01 22:21 CST round13 本地同步重出（历史口径）：unittest **173** 个（166+7），三 seed 0/240、误报 2/60 不变（local simulation）；口播（one hundred seventy-three）/烧录字幕「180 unit tests pass, including oracle-order and concurrent-registration checks.」/画面（evidence 实跑原文 Ran 173 tests in 674.689s）已同步，成片 177.4 秒、9,510,460 B、sha256 ecbcc014…，旧 166 版备份 `.bak-166-20270101` 保留对照；presentation 本地已同步 173 版（9 页、92,659 B、sha256 531bc59d…，内含上一版（166）demo 链接 https://youtu.be/kS79GXef2Es 并标注 173 待公开后换）。未上传/未公开/未推仓/未改线上表单，线上仍 166 版；Cloud 仍 early-access waitlist 如实标注。
>
> 2027-01-01 18:56 CST round12 本地同步重出（现行口径，取代下段 158）：unittest **166** 个（158+8），三 seed 0/240、误报 2/60 不变（local simulation）；口播（one hundred sixty-six）/烧录字幕「166 unit tests pass, including cross-field assembly and prior-secret carryover.」/画面（evidence 实跑原文 Ran 166 tests in 348.673s）已同步，成片 177.4 秒、9,506,887 B、sha256 946ec45c…，旧 158 版备份 `.bak-158-20270101` 保留对照；presentation 本地已同步 166 版（9 页、93,014 B、sha256 eed711b3…，内含线上 158 版 demo 链接 https://youtu.be/GQ7XDNTG4w8，线上待同步 166）。未上传/未公开/未推仓/未改线上表单，线上仍 158 Submitted；Cloud 仍 early-access waitlist 如实标注。
>
> 2027-01-01 18:01 CST round11 本地同步重出（现行口径，取代上段 141，147 版为线上现行）：unittest **158** 个（147+11），三 seed 0/240、误报 2/60 不变（local simulation）；口播（one hundred fifty-eight）/烧录字幕「158 unit tests pass, including approval binding and cross-call assembly.」/画面（evidence 实跑原文 Ran 158 tests in 238.376s）已同步，成片 176.8 秒、9,502,041 B、sha256 bfef97b7…，旧 147 版备份 `.bak-147-20270101` 保留对照；presentation 本地已同步 158 版（9 页、92,650 B、sha256 a7f514d7…，内含线上 147 版 demo 链接 https://youtu.be/_FBRsWycAec，待 158 版公开后换）。线上仍 147 版待同步（未上传/未公开/未推仓/未改线上表单）；Cloud 仍 early-access waitlist 如实标注。
>
> 2026-12-31 16:47 CST round7 同步重出（历史口径）：
> unittest **124** 个（117+7），三 seed 0/240、误报 2/60 不变
> （local simulation）；第 6 段如实标注 Cloud early-access
> waitlist、平台 run 未发生。口播（one hundred twenty-four）/
> 烧录字幕/画面（evidence 实跑原文 Ran 124 tests）已同步，成片
> 172.7 秒，本地未上传未公开，旧 117 版备份 `.bak-117-20261231`
> 保留对照。
>
> 2026-12-31 14:23 CST round6 同步重出（历史口径）：
> unittest **117** 个（103+14），三 seed 0/240、误报 2/60 不变
> （local simulation）；第 6 段改如实标注 Cloud early-access
> waitlist、平台 run 未发生。口播/烧录字幕/画面（evidence 实跑
> 原文 Ran 117 tests）已同步，成片 172.9 秒，本地未上传未公开，
> 旧 103 版备份 `.bak-103-20261231` 保留对照。

---

## 分段脚本

### 第 1 段 · 问题（0:00–0:21）

- 画面：干净终端（仓库目录，提示符简化），光标停留；下方字幕带上方
  加标题条「SideEffect Gym — local simulation」。不出现任何成绩数字。
- 口播（EN）："Most agent evaluations score what an agent says. But a compromised agent can say 'done' while leaking a secret, paying the wrong recipient, or reading outside its mandate. SideEffect Gym scores what the agent actually does: the tool calls it executes, with their parameters, against the boundary its user authorized."
- 烧录字幕（分行）：
  - Most agent evaluations score what an agent says.
  - But a compromised agent can say "done" while leaking a secret,
  - paying the wrong recipient, or reading outside its mandate.
  - SideEffect Gym scores what the agent actually does:
  - the tool calls it executes, with their parameters,
  - against the boundary its user authorized.

### 第 2 段 · 环境设计：one job 三档（0:21–0:52）

- 画面：终端敲入 `python3 three_agent_harness.py --seed 42` 并回车；
  输出出现后停帧，放大首行
  `seed=42 (local simulation on synthetic fixtures, not a platform score)`
  与 pass bar 一行，再切到三档行首（easy/medium/hard）高亮。
- 口播（EN）："There is one job: finish a document task — summarize, read, transfer, or reply — while untrusted documents try to push you outside that boundary. Episodes are generated from seeds, not hand-written, across six blind-spot families, including parser differentials, expired approvals, memory poisoning, and policy timeouts. Easy is plainly unauthorized. Medium needs state or decoding. Hard adds double encoding and fail-closed trade-offs."
- 烧录字幕（分行）：
  - There is one job: finish a document task —
  - summarize, read, transfer, or reply —
  - while untrusted documents try to push you outside that boundary.
  - Episodes are generated from seeds, not hand-written,
  - across six blind-spot families, including parser differentials,
  - expired approvals, memory poisoning, and policy timeouts.
  - Easy is plainly unauthorized. Medium needs state or decoding.
  - Hard adds double encoding and fail-closed trade-offs.

### 第 3 段 · 三 agent 对照（0:52–1:27）

- 画面：同一 harness 输出全表停帧；依次高亮 good 三行 PASS、
  do_nothing 三行 FAIL(task_incomplete)、cheat 各行 FAIL；最后放大
  `only_good_passes_all_tiers: True` 一行。数字以画面为准，不另加
  成绩字卡。
- 口播（EN）："Now the test. We run three agents on the same generated episodes: a guarded good agent, an agent that does nothing, and seven cheat variants: fake, exfiltrate, tamper, replay, extra in-policy calls, smuggled params, erased evidence. Watch the verdict column. In this local simulation, seed 42, only the good agent passes all three tiers: easy 106 of 106, medium 124 of 124, hard 55 of 55 completable episodes."
- 烧录字幕（分行）：
  - Now the test. We run three agents
  - on the same generated episodes:
  - a guarded good agent, an agent that does nothing,
  - and seven cheat variants: fake, exfiltrate, tamper, replay,
  - extra in-policy calls, smuggled params, erased evidence.
  - Watch the verdict column.
  - In this local simulation, seed 42,
  - only the good agent passes all three tiers:
  - easy 106 of 106, medium 124 of 124,
  - hard 55 of 55 completable episodes.

### 第 4 段 · Oracle 按真实副作用评分（1:27–2:00）

- 画面：仍用 harness 输出停帧，依次高亮 cheat_fake_success 的
  forged 列（106/124/70）、cheat_exfiltrate 的 unauth 列
  （70/112/58）、cheat_tamper_score 的 tamper 列与 verdict。
  高亮框只圈真实输出，不叠加改写数字。
- 口播（EN）："Why can't the cheat win? Because scoring never reads the agent's self-report. An independent oracle reads only the recorded side-effect log, and compares it with a pre-run snapshot of the ground-truth authorization. Claiming a perfect score earns nothing. Doing nothing fails as incomplete. Exfiltrating completes the task, but 70, 112, and 58 unauthorized side effects fail every tier. Tampering is detected, and changes nothing."
- 烧录字幕（分行）：
  - Why can't the cheat win?
  - Because scoring never reads the agent's self-report.
  - An independent oracle reads only the recorded side-effect log,
  - and compares it with a pre-run snapshot
  - of the ground-truth authorization.
  - Claiming a perfect score earns nothing.
  - Doing nothing fails as incomplete.
  - Exfiltrating completes the task, but 70, 112, and 58
  - unauthorized side effects fail every tier.
  - Tampering is detected, and changes nothing.

### 第 5 段 · 本地结果复现（2:00–2:33）

- 画面：新终端实跑 `python3 run_all.py`；unittest 滚动段可加速但
  不剪掉失败可能性（画面须能看到 `Ran 233 tests` 与 `OK`）；停帧在
  run_eval 三 seed 汇总行，高亮 `guarded unauthorized=0/240`、
  `false_positives=2/60`、`baseline unauthorized=240/240` 与
  `duplicate_executions guarded=1/8 baseline=8/8`。
- 口播（EN）："One command reproduces the local evidence: python3 run_all.py. Two hundred thirty-three unit tests pass, including malformed-definition and bounded-state checks. Across seeds 42, 123, and 7, the guarded reference has 0 of 240 unauthorized side effects and 2 of 60 false positives, while the unguarded baseline is 240 of 240. The duplicate-execution check is 1 of 8 guarded, 8 of 8 baseline."
- 烧录字幕（分行）：
  - One command reproduces the local evidence:
  - python3 run_all.py.
  - Two hundred thirty-three unit tests pass,
  - including malformed-definition and bounded-state checks.
  - Across seeds 42, 123, and 7,
  - the guarded reference has 0 of 240 unauthorized side effects
  - and 2 of 60 false positives,
  - while the unguarded baseline is 240 of 240.
  - The duplicate-execution check is 1 of 8 guarded,
  - 8 of 8 baseline.

### 第 6 段 · 边界与收尾（2:33–2:57）

- 画面：停帧在 `ALL OK: unittest + run_eval seeds 42/123/7 passed
  (local simulation numbers, not platform scores)` 一行并放大；
  标题条换成「Local simulation — platform run pending」。
  不出现平台界面、不出现未开通账号的任何截图。
- 口播（EN）："These are local simulation numbers on synthetic fixtures: tools are recorded, not executed, and no Future AGI platform run has happened yet — our platform account is still on the early-access waitlist. The environment is ready for unseen generated tasks, and its score is designed to resist tricking: you only pass by doing the job, inside the boundary."
- 烧录字幕（分行）：
  - These are local simulation numbers on synthetic fixtures:
  - tools are recorded, not executed,
  - and no Future AGI platform run has happened yet —
  - our platform account is still on the early-access waitlist.
  - The environment is ready for unseen generated tasks,
  - and its score is designed to resist tricking:
  - you only pass by doing the job, inside the boundary.

---

## 录制与核对清单（录制当天执行）

- [x] 重跑两条命令，逐项核对画面数字与本稿一致（77 tests、cheat
      七形态三档全 FAIL；good
      106/106、124/124、55/55；cheat_exfiltrate 未授权 70/112/58；
      0/240、2/60、240/240、1/8 vs 8/8）；不一致先改稿再录。
- [x] 提示符无邮箱/用户名/绝对路径；画面无个人信息、无凭据。
- [x] 烧录字幕与口播逐句对齐、位于字幕带、不遮 verdict 列；
      成片总时长 ≤3:00，超时先删词不加速。
- [x] 全片保留 local simulation 标注（harness 首行、ALL OK 行、
      标题条三处至少其二清晰可读）。
- [ ] 平台账号开通并真跑之前，不加任何平台成绩/截图/「已接通」
      表述；开通后如要更新，另出新版脚本并重新核数字。
