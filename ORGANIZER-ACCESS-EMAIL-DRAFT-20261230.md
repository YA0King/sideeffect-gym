# Future AGI Hacks 主办方访问通道邮件草稿（2026-12-30，未发送）

> 状态：**草稿，未发送。** 发送前须用户批准收件人、正文与署名中的个人信息。
> 收件人候选：`team@geekroom.co.in`——第三方索引称其为赛事页公布的
> operator contact，但 2026-12-30 抓取的官网正文未出现该邮箱，
> **发送前须在云端浏览器打开赛事页页脚/联系区亲验**，核不到就改走
> 赛事页/Spaces dashboard 内的联系或公告通道，不凭第三方索引直接发。
> 赛事页：https://spaces.geekroom.co.in/hackathons/future-agi-hacks

## Subject

Future AGI Hacks (Track 05, team Snowglobe Racers): participant access to Future AGI Cloud without a work email?

## Body (English, ready to paste after approval)

Hello Geek Room × Future AGI team,

I am a registered participant in Future AGI Hacks (solo team:
**Snowglobe Racers**), building for **Track 05 — Best RL environment**.
My project already runs locally with the official Agent Learning Kit
(`agent-learning-kit==0.3.8`, local manifest, no credentials), and I
would like to also produce Future AGI Cloud traces/evals evidence
before the submission deadline (7 January 2027, 11:59 PM IST).

I am blocked at Cloud signup: `app.futureagi.com/signup` requires a
work/business email and rejects free-mail domains such as Gmail, and
the Google/GitHub sign-in options also require a linked work email.
I registered for the hackathon with a Gmail address and I do not have
a company work email; I do not want to invent a company identity just
to pass the form.

Could you please advise on the intended participant path?

1. Is there a hackathon participant access form, invite link, or
   allowlist process that lets registered participants open a Future
   AGI Cloud workspace with the email they registered with?
2. Are participant credits provided for Turing/Protect/Observe usage
   during the hackathon, and if so, how are they claimed? (I do not
   plan to add a payment card.)
3. If Cloud access is not available to participants without a work
   email, is a local Agent Learning Kit run (manifest + local evals)
   sufficient evidence of Future AGI use for Track 05, and would
   self-hosting Future AGI be an acceptable alternative for
   traces/evals screenshots?
4. Is there anything else I should fill in (for example an access
   request form mentioned in announcements) to get provisioned?

Happy to provide my registration details for verification. Thank you
for your help — I want to make sure the Future AGI integration in my
submission is done the way the organizers intend.

Best regards,
[Name as registered — confirm before sending]
Team Snowglobe Racers (solo), Track 05
[Registered email — confirm before sending]

## 发送前核对（不进正文）

- [x] 收件邮箱已核实（2026-12-30 17:43 CST）：赛事页正文未出现邮箱，
  但 Geek Room 官网 geekroom.co.in/hackathon-organizer 明文公布
  `team@geekroom.co.in` 为联系邮箱。
- [ ] 用户批准：收件人、署名姓名、注册邮箱是否写入正文。
- [ ] 不附任何凭据、手机号；注册细节对方索要时再逐项批准提供。
- [ ] 发送后记录时间与收件人，等回复期间本地线继续（公开仓、提交
      说明、demo 已就绪，不因等回复停摆）。

## 浏览器步骤（主会话云端浏览器执行，子代理不操作）

1. 打开赛事页 https://spaces.geekroom.co.in/hackathons/future-agi-hacks ，
   登录已报名账号，核对：队伍 Snowglobe Racers 报名状态、dashboard
   内有无公告/访问表单（access form）/联系入口、页脚联系邮箱是否
   为 `team@geekroom.co.in`。截图或记录原文，不凭记忆。
2. 若 dashboard 有访问表单：先把每个字段（尤其个人信息项）列给
   用户逐项批准，再填写提交；无表单则按上草稿发邮件（批准后）。
3. 若主办方给出参赛者开通路径（邀请链接/allowlist/credits 码）：
   按其指引注册 `app.futureagi.com/signup`，三步设置
   （role / goals / Organization Name）填什么先经用户批准，
   不编造公司身份；不绑卡换 credits。
4. 登录后核 credits：Settings → Usage Summary 看实际余额
   （文档口径不一致，以账号内显示为准），记录 workspace 名与余额。
5. 建 key：BUILD → Keys → Create API key（名如 `snowglobe-racers`，
   可设过期日）→ 双 key 当场复制进保险库/环境变量，不进仓库、
   不进聊天复述。
6. 回本地验证：隔离 venv `agent-learning-kit==0.3.8`，
   `allow_cloud=True` 小样本先跑 1 条 Turing + 1 条 Protect，
   核 `eval_id` 与 fully_checked（passed 且 uncompleted_rules 为空），
   再放大；Observe 项目注册后在 OBSERVE → Tracing 验 trace 到达，
   截图作 traces/evals 证据（bonus +10）。
7. 若主办方确认本地 kit 足够/自托管可接受：把回复原文存档，
   提交说明按回复口径改，不再声称待开通；自托管走 Docker 前
   先核本机资源（镜像约 800MB、首启 10–15 分钟，Environments
   仅 Cloud）。
