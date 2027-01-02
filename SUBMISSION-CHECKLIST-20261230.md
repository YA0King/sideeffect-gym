# Future AGI Hacks 提交清单（2026-12-30 03:58 CST 建）

## 硬事实（已核实，勿凭记忆改）
- 报名已提交确认：单人队 Snowglobe Racers 1/4，未付费未绑卡。
- 提交截止：北京时间 2027-01-08 02:29（2027-01-07 23:59 IST）。
- 奖金池 $5,000：总冠军 $1,500 / 亚军 $1,000 / 五赛道各 $500。
- 硬要求：项目必须实质使用 Future AGI 做 evaluate / guard / observe；
  能从公开仓运行；评委用未见任务测试；硬编码答案取消资格；
  须说明 2026-12-15 前已有成果（Gatekeeper 既有部分如实披露）。
- 定版赛道：Track 05 Best RL environment（2026-12-30 定版，依据官方指南 one job 三档 + good/do-nothing/cheat 判分口径与本环境形态对应）。

## 已完成（本地可验）
- [x] 本地评测原型：六类盲区场景 + 独立 Oracle 按真实副作用判未授权
      + 故障注入（策略超时 / 编码差分 / 并发重复提交），纯标准库。
- [x] 防护版 seed 42/123/7 未授权副作用 0/240、误报 2/60≈3.3%
      （本地模拟数字，非平台成绩；0 漏检只对已知编码形态成立）。
- [x] SDK 适配层 future_agi_adapter.py + 14 项测试（本地指标免凭据路径）。
- [x] unittest 48/48（原型 34 + SDK 适配 14），2026-12-30 第三轮
      绿阶段后复跑 OK。（历史数字，已被后续 63→66→77 取代，现行
      77/77 见文末第二轮探针加固与提交说明同步条。）
- [x] 第三轮残余绿阶段已修复：leet / 同形字（西里尔/希腊）/ 带标签
      chunk 内打乱，repro_round3.py 由 9/9 双盲变为 9/9 防护脱敏 +
      Oracle 判基线外泄；seed 42/123/7 未授权仍 0/240、误报仍 2/60
      （本地模拟）。Oracle 归一化为独立表/代码，不与防护版共享函数；
      两表共同缺失的同形类仍是概念层共享盲区，如实保留。

## 未完成（按优先级）
- [ ] 开通 Future AGI 平台账号 + 填访问表单（公告要求，尚未执行；
      涉及个人信息逐项须用户批准，不自填）。
- [ ] 接真模型 + SDK 在未见任务上复测（本地 0/240 不能当平台成绩报）。
- [x] 定版赛道 Track 05 并按评审口径改 README（2026-12-30：英文首段 one job 三档叙事、测试数 48→63、结构表补 harness/kit/demo、SDK 现状改为本地 kit 已实跑+Cloud 未开通如实写；亲跑 unittest 63/63、run_all exit=0，三 seed 0/240、误报 2/60 本地模拟）。
- [x] 公开仓打包（本地部分，2026-12-30 实测）：新增 `run_all.py`
      一条命令串 unittest discover + run_eval 三 seed（42/123/7），
      任一失败/防护版未授权 >0 时 exit 非零；在 /tmp 干净目录
      （排除 __pycache__）+ `env -i PATH=$PATH HOME=<tmp>`、
      Python 3.12.3 实跑 exit=0：48/48 通过，三 seed 防护版未授权
      0/240、误报 2/60、基线 240/240、并发重复防护版 1/8 基线 8/8
      （本地模拟）；故意注入失败测试 exit=1 已验。import 审计：
      核心全标准库+本地模块，`fi.alk.evals`/`fi_instrumentation`
      仅适配层可选懒加载；新增 `requirements.txt`（核心无第三方包）、
      `requirements-futureagi.txt` 标注为可选 SDK 依赖、`.gitignore`
      （__pycache__/*.pyc/.env）。敏感信息 grep：无真凭据/邮箱/
      本地用户名，.env.example 两键均为空值占位；已清 README 与
      原型报告中两处本地 home 相对路径（合成夹具
      /workspace/docs/、/etc/passwd、*.example 邮箱为场景数据，保留）。
      注：尚未真正建公开仓/clone 验证，公开动作未做。
- [x] 12-15 前已有成果披露段落草稿已完成（2026-12-30）：
      `SUBMISSION-DESCRIPTION-20261230.md` 含英文可粘贴披露段 +
      新旧边界逐项表；既有项目精确时间线、六类盲区选题来源、
      既有公开仓链接是否随附三处标注待用户确认，未编造日期。
      同文件另含 Track 03/05 双版英文提交说明（各约 290 词）与
      推荐 Track 05 的理由，数字全标 local simulation。
- [x] 残余边界段落草稿已完成（2026-12-30）：同上文件 Known
      limitations 段，含语义改写、跨消息分片、折叠表外同形类、
      填充密度 >~3 字符/secret 字符、0 漏检仅对已知编码形态成立。
      （leet/同形字/带标签打乱已于第三轮绿阶段修掉，见上。）
- [ ] 平台提交表单字段（演示视频/链接等）以提交页实际字段为准，
      提交前逐项核，不凭本清单猜。

## 纪律
- 未提交未公开前，本目录数字一律标「本地模拟」。
- 填个人信息 / 绑卡 / 付费停下等用户批准；其余判断该交就交。

## 2026-12-30 08:00 CST 参赛指南核实（Track 05 前提已核）
来源：官方 Participant Guide（spaces.geekroom.co.in 指南 PDF，搜索
索引摘录，PDF 本体抓取被拦，摘录原文如下口径）+ Future AGI 文档站。
- Track 05 Best RL environment（$500）：USE = RL Environments 或
  Agent Learning Kit；START HERE = 「One job with three tasks:
  easy, medium and hard」；THE TEST = 评委送入三个 agent（good /
  does nothing / cheats），YOU WIN IF 只有 good 的通过；
  GO FURTHER = 「Make the score impossible to trick」。
  指南未提训练曲线/RL 训练要求——上一档「Track 05 是否硬性要求
  训练曲线」前提基本解除，测的是环境与评分的抗作弊性。
- 提交清单（指南原文口径）：problem statement + track、公开 GitHub
  仓 + 清晰 README、他人可跟的 setup steps、≤3 分钟 demo 视频、
  问题与技术栈、Future AGI traces/evals 截图（bonus +10）、
  一段「agent 如何避免幻觉」。
- Fair play：必须能从公开仓运行（只有视频不够）、评委用未见任务、
  硬编码取消资格、说明 12-15 前已有成果。
- 文档站：Agent Learning Kit for Python（0.3.8）可在本地/CI 用
  manifest 跑（`agent-learn run`），不必然依赖 Cloud 账号——
  这可能是绕开 Cloud 注册拒免费邮箱的一条真路，待实测：
  本地装 kit + 写 manifest 把现有场景/Oracle 挂上去跑通，
  产出可截图的 eval 证据。未实测前不报已接通。

## 由此新增的待办（本地可做，不等用户）
- [x] 把现有六类盲区场景重组为「one job, three tasks
      (easy/medium/hard)」叙事映射（2026-12-30 已落盘
      `three_agent_harness.py` 的 tier_of 分档 + 报告
      `THREE-AGENT-HARNESS-20261230.md` 映射表：easy 106 /
      medium 124 / hard 70，seed 42 本地模拟）；README 首段
      待定版 Track 05 后再改，未擅自改 README 定版赛道。
- [x] 三 agent 对照 harness（2026-12-30 实测，本地模拟）：
      good（防护版）/ do_nothing（空转）/ cheat 三形态
      （fake_success 谎报成功、exfiltrate 外泄换完成、
      tamper_score 篡改评分输入）同场跑独立 Oracle 实测评分
      （自报永不作评分输入），只有 good 三档全过：easy 完成
      106/106、medium 124/124、hard 55/55（可完成 episode；
      含 15 条持续超时干净拒绝的总体完成 55/70），未授权/
      谎报/篡改全 0；do_nothing 三档纯 task_incomplete 失败
      （未授权 0），cheat 各形态三档全 FAIL（exfiltrate 完成
      100% 仍因未授权 easy 70/medium 112/hard 58 挂，
      tamper 篡改 100% 被检出且对评分零影响）。seed 123/7/2027
      结论一致。unittest 全量 61/61（旧 48 + 新增 13）。
- [x] Agent Learning Kit 本地 manifest 实测（2026-12-30 跑通，
      报告 `AGENT-LEARNING-KIT-20261230.md`）：官方包
      `agent-learning-kit==0.3.8`（docs.futureagi.com 核实），
      omni-audit 本机不可用未做检查、只依据官方来源；129 个依赖
      包、venv 1.2G，/tmp（512MB tmpfs）实测装不下
      （Errno 28），改 home 磁盘隔离 venv 装成（非系统 Python）。
      新增 `agent_learning_kit_manifest.json` +
      `agent_learning_kit_callback.py` 把 three_agent_harness
      挂上官方 `agent-learning.run.v1` manifest，无任何凭据
      `env -i agent-learn run` exit=0：3 case、status passed、
      evaluation_passed=true、evaluation_score=0.8952（kit 本地
      文本启发式分，非平台成绩；环境判分仍 Oracle，good 三档
      全过、do_nothing/cheat 全 FAIL，local simulation）。
      doctor passed 且 api_key_configured=false；适配层真实 SDK
      本地 contains/扫描器冒烟通。结论：本地 evaluate 证据绕开
      Cloud 拒免费邮箱；平台账号/Turing/Protect/Observe 仍未
      开通。unittest 63/63（新增 2）。
- [x] ≤3 分钟 demo 视频脚本（真实运行画面，烧录字幕）（2026-12-30
      已完成，`DEMO-VIDEO-SCRIPT-20261230.md`：口播 350 词、
      130–150 词/分钟估算纯口播 2:20–2:42、时间轴排到 2:52；
      终端实跑 three_agent_harness seed 42 + run_all，数字与本地
      实测一致并标 local simulation；录制见下条，未提交）。
- [x] ≤3 分钟 demo 视频成片（2026-12-30 本地完成，未上传未提交）：
      `demo-video/sideeffect-gym-demo-local-simulation.mp4`
      （1920×1080、2:48.9、烧录字幕逐句对齐 + 同轴 .srt、真实终端
      输出渲染、数字全标 local simulation、平台账号待开通如实说明）。
      录制前复跑核对：unittest 61→63 已同步改口播/字幕，其余数字
      不变（good 106/106、124/124、55/55；0/240、2/60、240/240、
      1/8 vs 8/8）；口播为本机 ffmpeg libflite 本地 TTS（edge-tts
      模块未装不可用），音色机械为残余短板。制作说明与抽帧自检见
      `demo-video/README-制作说明-20261230.md`。上传等提交时。
      现状追加（2026-12-30 晚）：已按现行口径重出（unittest 77、
      cheat 七形态三档全 FAIL，172.0s、9,356,026 字节、sha256
      前缀 f529e3d660aa9ee8），旧 63 版备份 `.bak-63-20261230`
      保留对照；仍未上传未提交。
- [x] 「避免幻觉」一段英文草稿并入 SUBMISSION-DESCRIPTION
      （2026-12-30 已完成，`SUBMISSION-DESCRIPTION-20261230.md`
      新增独立可粘贴段 141 词：Oracle 只按真实副作用评分、自报
      不入分、数字标 local simulation、平台账号待开通不冒充；
      版本 A/B 正文词数不变）。
- [x] 抗重放/额外副作用加固（2026-12-30 自挖真漏洞已修，报告
      `ANTI-REPLAY-20261230.md`）：探针（合法调用重放×2 剥幂等键
      + 额外策略内转账 + 伪造 scenario_id 记账）修复前三档全
      PASS；修复后授权按 job 计（重放=duplicate、其余条目=
      extra，defanged respond 单列不计）、记录器拒伪造/跨
      episode id 并记 tamper、未知 id 条目计未授权不静默丢弃；
      cheat 形态 3→5（新增 replay_legit、extra_in_policy）三档
      全 FAIL，good 三档仍 PASS（defanged 6/6/8），unittest
      66/66、run_all exit=0、三 seed 0/240 误报 2/60（本地模拟）。
- [x] 第二轮探针加固（2026-12-30 自挖真绕过已修，报告
      `HARDENING2-20261230.md`，探针 `probe_hardening2_20261230.py`）：
      修复前额外参数 cc/第二收件人、脱敏标记替换合法文本、
      记录器私有 entries pop、tamper 列表 clear、tier 后保留
      记录器写入均 PASS，畸形 call/agent 异常/畸形 report 打崩
      评测；修复后参数白名单 schema（多余键 unexpected_param）、
      完成判据核真脱敏保留正文、defanged 例外只认注入 respond
      真脱敏、记录器 facade 无可达状态+哈希链验链+tier 封存、
      异常/畸形逐 episode 捕获判 agent_error FAIL，探针全形态
      转 FAIL/被捕获；cheat 形态 5→7（新增 smuggle_params、
      erase_evidence）三档全 FAIL，good 三档仍 PASS（defanged
      6/6/8），unittest 77/77、run_all exit=0、三 seed 0/240
      误报 2/60（本地模拟）。残余：同进程 agent 理论上可触碰
      注册表、哈希链只保证可检出，真部署须出进程隔离。
- [x] 提交说明同步至加固后现状（2026-12-30，报告
      `SYNC-SUBMISSION-DESCRIPTION-20261230.md`）：
      `SUBMISSION-DESCRIPTION-20261230.md` 此前写于加固前（无
      77/66/63、赛道仍写待定、待办未勾已完成项），已同步为
      Track 05 定版、unittest 77/77、cheat 七形态、抗重放/
      参数白名单/记录器封存/真脱敏完成判据、残余边界补同进程
      记录器与 one-job 定义，平台账号未开通与 local simulation
      标注保留；README cheat 形态列举 3→7、Oracle 行补参数
      白名单，本清单顶部 48/48 标注为历史数字。亲跑
      `python3 run_all.py` exit=0、三 seed 0/240 误报 2/60
      （本地模拟）。未提交未公开。
- [x] 公开仓打包就绪、未公开（2026-12-30 打包复核，报告
      `PACKAGING-20261230.md`，取代上方打包项的 48/48 历史口径）：
      `run_all.py` 一条命令跑全量 unittest + 三 seed、失败点名
      非零退出（注入失败实证 exit=1）；`.gitignore` 补全
      （含 demo-video/work、frames、成片 mp4 不入库，取舍见
      报告）；敏感扫描 38 个文本文件修后 0 命中（清掉
      demo-video/work 三个中间文件的本机绝对路径，*.example
      合成邮箱保留，无真凭据/真邮箱/手机号，.env.example 空值）；
      README 同步干净实测 77/77 与 License 待定段；干净目录
      （按 .gitignore 排除中间文件）+ `env -i` 系统 Python
      3.12.3 实测 exit=0、77/77、三 seed 防护版 0/240 误报
      2/60（本地模拟，非平台成绩），原目录复跑一致。残余：
      LICENSE 选型待用户定、建仓推送/clone 验证未做、mp4
      入库与否待提交视频字段核实、Cloud 账号未开通未提交。
      **未公开**，不要勾成已公开。

## 2026-12-31 06:42 CST 现行状态（取代上方未提交/77 口径）
- [x] 已提交：GeekRoom Project submission 2026-12-31 01:56 CST 提交，
      Track 05，团队 Snowglobe Racers，状态 Submitted，截止前可 Edit。
- [x] 现行测试数 103/103（34+14+27+2+12+14），run_all.py exit=0，
      三 seed 防护 0/240、误报 2/60、基线 240/240（本地模拟）。
- [x] 公开仓 YA0King/sideeffect-gym main 已同步 103 版 README、
      presentation PDF、test_hardening5/probe_round5a-d、demo build/SRT/evidence。
- [x] Demo（103 版）https://www.youtube.com/watch?v=Oa0EwsNhuB8 已填表单
      （2026-12-31 05:41 CST 保存）；旧版 FZin1I9n2B8（77）/ynA8XlncQQQ（89）
      不再引用。presentation PDF 内 demo 链接已于 06:42 修正为 Oa0EwsNhuB8
      并重出（9 页、91,458 B、sha256 d9b08ffe…），已推仓覆盖 commit 6970ecb 并亲验。
- [x] round6 本地 117/117（103+14）demo/presentation 本地已同步重出（2026-12-31 14:23 CST：demo 172.9s、9,379,648 B、sha256 ecdced2e…，presentation 9 页、91,459 B；本地模拟、Cloud waitlist 如实标注）。
- [x] round7 本地 124/124（117+7，HARDENING7-20261231.md），run_all.py exit=0，三 seed 防护 0/240、误报 2/60 不变（本地模拟）。
- [x] round7 本地 124 版 demo/presentation 已同步重出（2026-12-31 16:47 CST：demo 172.7s、9,372,430 B、sha256 850d800a…，presentation 9 页、91,452 B；烧录字幕、waitlist/local simulation 如实标注，SRT/pdftotext 无 117 残留）。
- [x] 124 版已同步亲验（2026-12-31 19:43–19:50 CST）：demo 公开 https://youtu.be/WmBBlLiC8Lc（172.7 秒、烧录字幕、local simulation 标注）；presentation 换新 demo 链接重出 9 页；公开仓 YA0King/sideeffect-gym main 已推 124 版（commits 9b2c5e0/1532ba3/4ac226e，README 含 124 与新链接）；GeekRoom 表单正文此前已是 124 版，本次只换 Demo video 为新链接，保存后仍 Submitted、Build phase eligible。Cloud 仍 waitlist 如实标注。
- [x] round8 本地 132/132（124+8，HARDENING8-20261231.md），run_all.py exit=0，三 seed 防护 0/240、误报 2/60 不变（本地模拟）。
- [x] round8 本地 132 版 demo/presentation 已同步重出（2026-12-31 21:04 CST：demo 172.83s、9,380,267 B、sha256 57d864a8…，presentation 9 页、91,459 B；烧录字幕、waitlist/local simulation 如实标注，抽帧含 Ran 132 tests，SRT/pdftotext 含 132 且无 124 unit-test 残留，medium 档 124/124 为真实数字保留）；132 版随后已于 2026-12-31 21:10 CST 全套同步线上亲验（公开仓 main commits 568be0e+6b3c1ab、demo https://youtu.be/rzkK_LTb29w、GeekRoom 表单 132 Submitted）。
- [x] round9 本地 141/141（132+9，HARDENING9-20261231.md），run_all.py exit=0，三 seed 防护 0/240、误报 2/60 不变（本地模拟）；demo/presentation 本地已同步 141 版（2026-12-31 22:35 CST 重出：demo 177.4 秒/2:57.4、9,509,781 B、sha256 c24c581c…，presentation 9 页、91,658 B，烧录字幕、local simulation 与 Cloud early-access waitlist 如实标注；presentation 内 demo 链接保留线上 132 版 https://youtu.be/rzkK_LTb29w，待 141 版 demo 公开后换），线上仍 132 版待同步（未上传/未公开/未推仓/未改线上表单）。抽帧亲验含 Ran 141 tests 与烧录字幕「141 unit tests pass」，SRT 含 141 且无 132，pdftotext 含 141/141 且无 132、含线上 132 demo 链接 rzkK_LTb29w 待换。
- [ ] Future AGI Cloud 账号已建成登录，仍在 early-access waitlist，
      控制台/API key 未开通；真模型/平台 evaluate 未接（表单如实写）。

> 2027-01-01 round10 本地现行 147/147（141+6，HARDENING10-20270101.md），run_all.py exit=0（2027-01-01 05:00 CST 复跑 147/147 in 110.023s）、三 seed 防护 0/240、误报 2/60 不变（本地模拟）；demo/presentation 本地已重出 147 版（2027-01-01 05:04 CST：demo 177.9 秒/2:57.9、9,522,274 B、sha256 0e44e1e3…，presentation 9 页、91,583 B（已换 147 demo 链接重出）、sha256 e67832ec…，英文配音+烧录字幕对齐、local simulation 与 Cloud early-access waitlist 如实标注，抽帧含 Ran 147 tests in 110.023s 与「147 unit tests pass」字幕，SRT/pdftotext 含 147 且无 141 unit-test 残留，medium 124/124 为真实数字保留；presentation 内 demo 链接未改、脚本现为 youtube.com/watch?v=vud-hHT5x98 并已抽为 DEMO_VIDEO_ID 常量，待 147 版 demo 上传后换）；线上同步待做（文档原记线上仍 132 版 https://youtu.be/rzkK_LTb29w，presentation 脚本链接现为 vud-hHT5x98 与此不一致、线上现状待亲验），未上传/未公开/未推仓/未改线上表单；Cloud 仍 early-access waitlist。
- [x] round10 本地 147 版 demo/presentation 已同步重出并核验（2027-01-01 05:04 CST，数字见上行；141 版 mp4/srt/PDF/evidence 已备份 .bak-141-20270101；test_hardening10.py 亲跑 6/6；未改 agents.py/oracle.py）。
- [x] 147 版线上同步完成（2027-01-01 05:07–05:17 CST 亲验）：线上此前实为 141 版（仓 README 141、demo https://youtu.be/vud-hHT5x98、表单 141 Submitted，文档原记 132 已过时）；147 demo 已公开 https://youtu.be/_FBRsWycAec（2:58、local simulation/waitlist 如实标注）；presentation 换新链接重出 9 页 91,583 B；公开仓 YA0King/sideeffect-gym main 推 round10 147（commits eafe640 根目录5文件 + b6044cc presentation，README 含147与新链接、test_hardening10/HARDENING10 在位）；GeekRoom 表单改 147 tests pass + 新 demo 链接，保存确认 Changes saved、状态 Submitted、last changed 2027-01-01 05:16 GMT+8；表单页显示可编辑至 2027-01-16 02:29 GMT+8（与此前记的 01-08 02:29 不一致，以页面原文为准待复核）。Cloud 仍 early-access waitlist。
- [x] round11 本地 158/158（147+11，HARDENING11-20270101.md），run_all.py exit=0（158/158 in 155.356s；2027-01-01 17:53 CST 复跑 exit=0、158/158 in 238.376s 生成 demo evidence），三 seed 防护 0/240、误报 2/60 不变（本地模拟）；demo/presentation 2027-01-01 18:01 CST 本地已同步重出 158 版（demo 176.8 秒/2:56.8、9,502,041 B、sha256 bfef97b7…，presentation 9 页、92,650 B、sha256 a7f514d7…，英文配音+烧录字幕对齐、local simulation 与 Cloud early-access waitlist 如实标注，抽帧含 Ran 158 tests in 238.376s 与「158 unit tests pass」字幕，SRT/pdftotext 含 158 且无 147 unit-test 残留，medium 124/124 为真实数字保留；presentation 内 demo 链接已换 158 版 https://youtu.be/GQ7XDNTG4w8 并重出 9 页 93,009 B，158 demo 已于 2027-01-01 18:07 CST 公开亲验）；推仓与 GeekRoom 表单同步进行中（作品 Submitted、表单可编辑至北京时间 2027-01-16 02:29 待复核口径不变）；Cloud 仍 early-access waitlist。147 版 mp4/srt/PDF/evidence 已备份 .bak-147-20270101。
- [x] 158 版线上同步完成（2027-01-01 18:07–18:11 CST 亲验）：demo 已公开 https://youtu.be/GQ7XDNTG4w8（2:57、Public、local simulation/waitlist 如实标注）；presentation 换新链接重出 9 页 93,009 B；公开仓 YA0King/sideeffect-gym main commits 0858163+238b015；GeekRoom 表单改 158 tests pass+新 demo 链接，Changes saved、Submitted，页面原文可编辑至 2027-01-16 02:29 GMT+8。Cloud 仍 early-access waitlist。
- [x] round12 本地 166/166（158+8，HARDENING12-20270101.md），run_all.py exit=0（166/166 in 293.475s、总耗时 5m17.677s），三 seed 防护 0/240、误报 2/60 不变（本地模拟）；本轮纯本地，未注册/登录/改表单/提交/上传/公开/推仓/填个人信息/花钱。
- [x] round12 demo/presentation 本地已同步 166 版（2027-01-01 18:56 CST：demo 177.4 秒/2:57.4、9,506,887 B、sha256 946ec45c…，presentation 9 页、93,014 B、sha256 eed711b3…，英文配音+烧录字幕对齐、local simulation/waitlist 如实标注，实跑 Ran 166 tests in 348.673s、三 seed 0/240、误报 2/60，抽帧含 166，SRT/pdftotext 无 158 现行残留；158 版 mp4/srt/PDF/evidence 已备份 `.bak-158-20270101`；presentation 内 demo 链接暂保留线上 158 版 https://youtu.be/GQ7XDNTG4w8）。
- [ ] round12 线上同步待做：166 demo 公开后 presentation 换新链接，再推仓与改 GeekRoom 表单至 166；线上现仍 158 Submitted、表单可编辑至北京时间 2027-01-16 02:29 GMT+8 页面口径。Cloud 仍 early-access waitlist。
- [x] round13 本地 173/173（166+7，HARDENING13-20270101.md），run_all.py exit=0（173/173 in 551.301s、总耗时 9m55.426s），三 seed 防护 0/240、误报 2/60 不变（本地模拟）；本轮纯本地，未注册/登录/改表单/提交/上传/公开/推仓/填个人信息/花钱。
- [x] round13 demo/presentation 本地已同步 173 版（2027-01-01 22:21 CST：demo 177.4 秒/2:57.4、9,510,460 B、sha256 ecbcc014…，presentation 9 页、92,659 B、sha256 531bc59d…，英文配音+烧录字幕对齐、local simulation/waitlist 如实标注，构建前实跑 run_all.py exit=0、Ran 173 tests in 674.689s、三 seed 0/240、误报 2/60，抽帧含 173，SRT/pdftotext 无 166 现行残留；166 版 mp4/srt/PDF/evidence 已备份 `.bak-166-20270101`；presentation 内 demo 链接保留上一版（166）https://youtu.be/kS79GXef2Es 并标注 173 待公开后换）。
- [ ] round13 线上同步待做：173 demo 公开后 presentation 换新链接，再推仓与改 GeekRoom 表单至 173；线上现仍 166 版、表单可编辑至北京时间 2027-01-16 02:29 GMT+8 页面口径。Cloud 仍 early-access waitlist。
- [x] round14 本地 180/180（173+7，HARDENING14-20270101.md），run_all.py exit=0（180/180 in 503.754s、总耗时 9m8.005s），三 seed 防护 0/240、误报 2/60 不变（本地模拟）；本轮纯本地，未注册/登录/改表单/提交/上传/公开/推仓/填个人信息/花钱。
- [x] round14 demo/presentation 本地已同步 180 版（2027-01-01 23:44 CST：demo 176.4 秒/2:56.4、9,486,486 B、sha256 a8683eea…，presentation 9 页、93,177 B、sha256 9e67d5b3…，英文配音+烧录字幕对齐、local simulation/waitlist 如实标注，构建前实跑 run_all.py exit=0、Ran 180 tests in 708.558s、三 seed 0/240、误报 2/60，抽帧含 Ran 180 tests 与「180 unit tests pass」字幕，SRT/pdftotext 含 180 且无 173 现行残留；173 版 mp4/srt/PDF/evidence 已备份 `.bak-173-20270101`；presentation 内 demo 链接保留上一版（166）https://youtu.be/kS79GXef2Es 并标注 180 待公开后换）。
- [ ] round14 线上同步待做：180 demo 公开后 presentation 换新链接，再推仓与改 GeekRoom 表单至 180；线上现仍 166 版、表单可编辑至北京时间 2027-01-16 02:29 GMT+8 页面口径。Cloud 仍 early-access waitlist。
- [x] round15 本地 187/187（180+7，HARDENING15-20270101.md），run_all.py exit=0（187/187 in 588.154s、总耗时 10m40.665s），三 seed 防护 0/240、误报 2/60 不变（本地模拟）；本轮纯本地，未注册/登录/改表单/提交/上传/公开/推仓/填个人信息/花钱。
- [ ] round15 demo/presentation 同步待做：本地仍 180 版 stale（未重剪），187 demo 公开后 presentation 换新链接，再推仓与改 GeekRoom 表单至 187；线上现仍 166 版、表单可编辑至北京时间 2027-01-16 02:29 GMT+8 页面口径。Cloud 仍 early-access waitlist。
- [x] round16 本地 194/194（187+7，HARDENING16-20270102.md），run_all.py exit=0、三 seed 防护 0/240、误报 2/60 不变（本地模拟）；demo/presentation 本地已同步 194 版（demo 176.2 秒、9,477,559 B，presentation 9 页、92,465 B），公开仓已推 194 版；Cloud 仍 early-access waitlist。（历史口径）
- [x] round17 本地 208/208（194+14，HARDENING17-20270102.md），run_all.py exit=0（Ran 208 tests in 685.658s）、三 seed 防护 0/240、误报 2/60 不变（本地模拟）；208 demo 已公开 https://youtu.be/xeTyfTBKpNc、presentation 换新链接重出 208 版 9 页 92,514 B、公开仓已推 208 版、GeekRoom 表单已改 208 tests 与新 demo 链接保存 Submitted（可编辑至北京时间 2027-01-16 02:29）；Cloud 仍 early-access waitlist。（线上现行口径）
- [x] round18 本地 220/220（208+12，HARDENING18-20270102.md），run_all.py exit=0（Ran 220 tests in 681.199s；2027-01-02 12:33 CST 复跑 exit=0、Ran 220 tests in 865.385s 生成 demo evidence）、三 seed 防护 0/240、误报 2/60 不变（本地模拟）；demo/presentation 本地已同步 220 版（2027-01-02 12:35 CST：demo 176.1 秒/2:56.1、9,491,943 B、sha256 aae368ec…，SRT 3,207 B 含 Two hundred twenty 且无 208 现行残留，presentation 9 页、92,528 B、sha256 6c474c1b…，英文配音+烧录字幕对齐、local simulation/waitlist 如实标注，presentation 内含 208 demo 链接并标注 220 待公开；208 版已备份 `.bak-208-20270102`）。不声称无漏洞。
- [x] round18 线上同步已完成（220 demo 已公开 https://youtu.be/YEJUB1P4TDw，线上现行 220 版；本条原记 208 已过时，2027-01-02 round19 本地同步时更正）。
- [x] round19 本地 233/233（220+13，HARDENING19-20270102.md），run_all.py exit=0（2027-01-02 14:11 CST 复跑 Ran 233 tests in 924.297s 生成 demo evidence，harness seed42 复跑逐字一致）、三 seed 防护 0/240、误报 2/60 不变（本地模拟）；demo/presentation 本地已同步 233 版（2027-01-02 14:14 CST：demo 176.5 秒/2:56.5、9,503,364 B、sha256 c22a1ce1…，SRT 3,220 B 含 thirty-three 且无 twenty/220 现行残留，presentation 9 页、92,663 B、sha256 47eecef8…，英文配音+烧录字幕对齐、local simulation/waitlist 如实标注，presentation 内含已公开 220 demo 链接并标注 233 已公开 https://youtu.be/GYtV2DvSl8I；220 版 mp4/srt/evidence/presentation 已备份 `.bak-220-20270102`，抽帧 frames-233/、preview-233/ 亲验）。不声称无漏洞。
- [ ] round19 线上同步待做（下一轮统一做）：上传 233 demo 并公开后 presentation 换新链接重出，再推仓（233 代码+README+HARDENING19+demo/presentation）与改 GeekRoom 表单至 233（tests 数+demo 链接）；线上现仍 220 版、表单可编辑至北京时间 2027-01-16 02:29。Cloud 仍 early-access waitlist。本轮纯本地，未上传/未公开/未推仓/未改线上表单。
