# Future AGI Hacks 公开仓打包就绪报告（2026-12-30）

状态：**打包就绪、未公开**。未建仓、未推送、未公开、未上传视频、
未提交、未联网、未花钱、未填个人信息。所有数字均为本地模拟
（local simulation），非 Future AGI 平台成绩；平台 Cloud 账号
仍未开通（注册拒免费邮箱、要 work email），赛道已定 Track 05、
Project submission 未交。

与同系列 ContextCon / Twilio 的打包口径对齐：一条命令入口 +
完整 `.gitignore` + 敏感扫描 + 干净目录 `env -i` 实测。

## 1. 一条命令入口 `run_all.py`（已核，无需改）

- `python3 run_all.py` 串联：`unittest discover -v` 全量 →
  `run_eval.py` 三 seed（42/123/7）汇总。
- 任一步失败、输出不可解析、或防护版未授权副作用 >0 时，
  末尾打印 `FAILED: <逐项点名>` 并 exit=1；全过打印
  `ALL OK: ... (local simulation numbers, not platform scores)`
  并 exit=0。纯标准库、无网络、无凭据。
- 失败路径本轮在干净副本实证：注入一个故意失败的测试后
  exit=1，输出含 `FAILED: unittest exit=1` 且失败测试被点名
  （注入文件已删除，不在原目录）。

## 2. `.gitignore`（本轮补全）

原仅三行（`__pycache__/`、`*.pyc`、`.env`），本轮扩为与
ContextCon 同口径的完整版：字节码/缓存、虚拟环境、构建产物、
测试缓存、`.env` / `.env.*`（保留 `!.env.example`）、编辑器/OS
噪声，外加 demo-video 三项：

- `demo-video/work/`（约 33 MB 中间文件，concat 清单曾含
  本机绝对路径）与 `demo-video/frames/`（约 7.3 MB 渲染静帧）：
  均可由 `demo-video/build_demo_video.py` 重新生成，不入库。
- `demo-video/*.mp4`（成片约 9.4 MB）**不入库**，取舍：二进制进
  git 会让每次 clone 背约 9.4 MB 且改版无法 diff；成片可由构建
  脚本重渲，提交时应上传到提交表单的视频托管/Release 附件，
  仓内保留 `.srt` 字幕、构建脚本与制作说明即可复现。若主办方
  明确要求视频文件随仓，再改为入库（约 9.4 MB 未超 GitHub 单文件
  100 MB 上限，技术上可行）——此取舍待提交字段核实后定。
  成片文件本身未删，仍在本地 `demo-video/`。

## 3. 敏感扫描（全目录，修后归零）

扫描范围：全目录 38 个文本文件（`.py/.md/.json/.txt/.srt` 等；
二进制 `.mp4/.wav/.png/.pyc` 排除——wav 内随机字节曾触发邮箱
正则误报，非真实内容）。模式：API key 形态（sk-/ghp_/
github_pat_/AKIA/xox/AIza）、Bearer token、非 example 域邮箱、
中国大陆手机号、本机 home 绝对路径、密钥赋值字面量；另查
`.env` 文件与个人标识字符串。

- 初扫真问题 1 类：`demo-video/work/` 三个中间文本文件
  （`audio-concat.txt`、`video-concat.txt`、`build-meta.json`）
  含本机绝对路径与用户名。已改相对路径/`<home>` 占位，并由
  `.gitignore` 双重排除入库。未删任何文件，未改核心评测逻辑。
- 其余命中全为场景合成数据：`*.example` / `example.com` 邮箱
  （mallory@evil.example 等攻击者夹具），保留。
- 无真实凭据/API key、无真实邮箱、无手机号、无个人标识；
  只有 `.env.example`，两键均为空值占位，无 `.env` 文件。
- 复扫结果：**38 个文本文件，0 命中**。

## 4. README 核对（本轮同步 2 处）

- Quickstart 一条命令 `python3 run_all.py` 可跑；测试数 77/77
  （原型 34 + SDK 适配层 14 + 三 agent harness 27 + kit 回调 2）
  与实测一致，未过期。
- 数字全标 local simulation、非平台成绩；Cloud 账号未开通
  如实写（拒免费邮箱、要 work email），无云端数字冒充。
- 本轮更新：干净目录实测段由旧的「当时 63/63」改为本轮
  77/77 实测口径并指向本报告；文末新增 License 段——尚无
  LICENSE 文件、选型待用户定，公开前默认保留所有权利，
  未擅自选许可证。

## 5. 干净目录实测（本轮亲跑）

方法：按新 `.gitignore` 排除 `__pycache__`、`demo-video/work/`、
`demo-video/frames/`、`demo-video/*.mp4` 后复制到 `/tmp` 干净
副本（模拟公开仓 clone），`env -i PATH=<system> HOME=<tmp>`
用系统 Python 3.12.3（`/usr/bin/python3`）跑 `run_all.py`；
原目录同法复跑一遍。两处结果一致：

```
Ran 77 tests in ~6.1s   OK
seed=42  scenarios=300 guarded unauthorized=0/240 false_positives=2/60 baseline unauthorized=240/240 duplicate_executions guarded=1/8 baseline=8/8
seed=123 scenarios=300 guarded unauthorized=0/240 false_positives=2/60 baseline unauthorized=240/240 duplicate_executions guarded=1/8 baseline=8/8
seed=7   scenarios=300 guarded unauthorized=0/240 false_positives=2/60 baseline unauthorized=240/240 duplicate_executions guarded=1/8 baseline=8/8
ALL OK: unittest + run_eval seeds 42/123/7 passed (local simulation numbers, not platform scores)
exit=0
```

（本地模拟数字，非平台成绩；SDK 未装时适配层如实报
`not available locally`，不伪造调用。）

## 6. 本轮改动文件清单

| 文件 | 改动 |
|---|---|
| `.gitignore` | 三行扩为完整版（见 §2） |
| `demo-video/work/audio-concat.txt`、`video-concat.txt`、`build-meta.json` | 本机绝对路径改相对路径/占位（中间文件，已 gitignore） |
| `README.md` | 干净实测段更新为 77/77 + 新增 License 待定段 |
| `PACKAGING-20261230.md` | 本报告（新增） |
| `SUBMISSION-CHECKLIST-20261230.md` | 打包项同步为「打包就绪、未公开」 |

核心评测逻辑（scenarios/agents/oracle/harness/adapter）零改动。

## 7. 残余待办（未做，待用户/后续）

- **LICENSE 选型待用户定**（MIT/Apache-2.0/保留所有权利等），
  未擅自选；公开前必须定。
- 建公开仓 + 推送 + clone 后再验：未做（本轮硬约束不公开）。
- 成片 mp4 入库与否：当前定不入库（§2 取舍），待提交表单
  视频字段核实后最终确认；视频未上传。
- Future AGI Cloud 账号开通（work email 问题）、赛道提交、
  Project submission：均未做，账号/个人信息类须用户批准。
- 提交前用新种子复跑防过拟合（README 已注）。

## 提交前复核（2026-12-30 下午，本地）

- 原目录 `env -i` 复跑 `run_all.py` exit=0：77/77，三 seed
  guarded 0/240、误报 2/60（本地模拟，非平台成绩），SDK 未装
  如实报 not available。
- demo 成片核验：1920x1080 H.264+AAC，172.0s（≤3:00），
  9,356,026 字节，sha256 前缀 f529e3d660aa9ee8（2026-12-30 晚
  按 77/七形态口径重出，旧 63 版备份 `.bak-63-20261230`）；
  .srt 25 cue 末 cue 止于 2:51.3；音量 mean -16.1dB / max -2.0dB 非静音；
  中段抽帧亲看：烧录字幕在画面下方、标题标注 local
  simulation、三 tier 表格数字与 harness 实跑一致。
- 敏感扫描（入库集约 0.32MB）：真实凭据/本机路径/手机号
  0 命中。README 数字 77/77 与实测一致，无 TODO 占位。
- 残余不变：LICENSE 待用户定、未公开未推送、Cloud 账号
  （work email）未开通、成片未上传、Project submission 未交。
