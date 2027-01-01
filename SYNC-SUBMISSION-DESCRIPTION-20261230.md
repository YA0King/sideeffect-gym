# 提交说明同步报告（2026-12-30，本地，未提交未公开）

## 实跑证据（改前、改后各亲跑一次，结论一致）

```
cd ~/workspace/future-agi-hacks-20261230 && python3 run_all.py
Ran 77 tests ... OK
seed=42/123/7 scenarios=300 guarded unauthorized=0/240 false_positives=2/60
  baseline unauthorized=240/240 duplicate_executions guarded=1/8 baseline=8/8
ALL OK ... (local simulation numbers, not platform scores)
EXIT=0
```

改后复跑同为 unittest 77/77、三 seed 0/240、误报 2/60、exit=0。
全部为本地模拟，非平台成绩；平台账号未开通，未提交、未公开、未上传。

## 发现的不一致（改前）

`SUBMISSION-DESCRIPTION-20261230.md` 写于抗重放/第二轮加固之前：
grep 不到 77/66/63；无三 agent harness 三档、无 cheat 形态
（现七种）、无抗重放（按 job 授权/duplicate/extra）、无参数
白名单、无记录器 facade/哈希链/封存、无真脱敏完成判据；
赛道仍写「推荐 Track 05、定版前须核训练曲线、待拍板」，与
清单（指南已核、Track 05 定版）及 README 不符；待办里指南核实、
kit 本地冒烟、demo、新种子复核等已完成项仍未勾；残余边界缺
同进程记录器、one-job 定义、新工具 schema 三条。

## 改动清单

- `SUBMISSION-DESCRIPTION-20261230.md`（主改）：
  - 头部纪律段补同步依据（77/77、三 seed、exit=0，本地模拟）；
    账号未开通、真模型未接、未提交未公开如实保留。
  - 赛道改为 Track 05 定版（引指南 one job 三档口径、未提训练
    曲线），版本 B 降为备选非主线。
  - 版本 A Description 补：三档叙事、按 job 授权（重放=duplicate、
    其余=extra）、参数白名单、真脱敏完成判据、记录器无可达状态+
    哈希链+拒伪造 id+tier 封存、异常/畸形 fail-closed、good 三档
    106/106·124/124·55/55（seed 42 可完成 episode）、cheat 七形态
    全名、77 unit tests；数字全标 local simulation。
  - 版本 B 补参数白名单一句；披露段新增 (6) 三 agent harness 与
    抗重放/探针加固、(7) kit manifest；新旧边界表补 harness、
    加固、kit、demo 四行（unittest 63→66→77 仅作历史沿革标注）。
  - Known limitations 新增 (5) 同进程记录器残余（须出进程隔离）、
    (6) one-job 定义与四工具 schema 范围；原四条残余保留。
  - 避免幻觉段补重放/额外副作用、参数走私、擦证据计入与记录器
    封存哈希链。
  - 待办清单更新：已完成项勾选（指南核实、harness+两轮加固、
    kit 冒烟、demo、新种子），未完成只剩账号开通、披露三处待
    用户确认、提交表单/提交动作批准、真模型额度、公开仓建仓。
  - 未加任何真实个人信息/邮箱/手机号（grep 扫描 clean）；
    历史报告 `ANTI-REPLAY-20261230.md`、`HARDENING2-20261230.md` 未改。
- `README.md`（最小修正）：首段 cheat 列举由三例扩为七形态全名；
  结构表 `oracle.py` 行补参数白名单 schema。其余数字（77、63 历史
  标注、0/240、2/60）原本一致，未动。
- `SUBMISSION-CHECKLIST-20261230.md`（最小修正）：顶部 48/48 标注
  为已被 63→66→77 取代的历史数字；文末追加本次同步条目。清单内
  61/63/66 等均为带日期的历史沿革记录，保留原样。

## grep 核对（改后）

- 新数字已落盘：提交说明含 77/77、77 unit tests、seven cheat forms、
  smuggle/erase、whitelist、sealed/hash-chained、106/106 等；
  `local simulation` 标注 13 处。
- 旧过期表述无残留：289/287 词数、推荐赛道、定版前须核、cheat 三
  形态等 grep 无命中。63/66 仅出现在「63→66→77 历史沿革」语境。

## 残余卡点

- Future AGI Cloud 账号未开通（注册拒免费邮箱、要 work email），
  云端 evaluate/guard/observe 真接入与平台成绩仍为零，不冒充。
- 披露三处待用户确认（既有项目时间线、六类盲区选题来源、既有
  公开仓链接是否随附）；公开仓未建、clone 复验未做（公开动作
  须用户点头）；提交表单字段与提交动作待批准后执行。
- 技术残余如实保留：语义改写、跨消息分片、折叠表外同形类、
  高密度填充、同进程记录器可达注册表（真部署须出进程隔离）、
  one-job 单授权副作用定义、四工具参数 schema 范围。
