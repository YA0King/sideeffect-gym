# Future AGI + Gemini 卡点解决报告（2026-12-31）

## Future AGI：不靠主办方回复的提交路径
- Cloud 注册拒免费邮箱、主办方邮件 2026-12-30 20:05 已发未回复。
- **本地 kit 路径已实证**：官方 agent-learning-kit==0.3.8 本地 manifest 无凭据跑通 exit=0（AGENT-LEARNING-KIT-20261230.md），这是 evaluate 证据；guard=授权门、observe=副作用日志，README/提交说明如实标注 local simulation、Cloud 未开通，不冒充平台成绩。
- **自托管评估**：Future AGI 开源 Apache-2.0 可自托管（github.com/future-agi/future-agi），需 Docker Compose v2.24+、2 vCPU/4GB、镜像约800MB、首启迁移10-15分钟。本机无 Docker、内存7.8GiB当前可用约1.4GiB，装不了；GitHub Actions 公开仓可跑 Docker 自托管做截图 bonus，但需 judge 模型 key（自有/免费端点），投入大、bonus 仅+10。结论：提交不依赖自托管，先交本地 kit 版；有余力再用 Actions 自托管补截图。
- **公开仓**：MIT LICENSE 已加、README 同步、本地 git commit a4173d1、38文件、run_all 77/77 exit=0亲跑。GitHub 连接器 create_repository 返回 403 Resource not accessible by integration（App 未授权建仓），须父代理云端浏览器建 YA0King/sideeffect-gym 公开仓并上传38文件（或网页建仓后连接器 push）。
- **Demo**：demo-video/sideeffect-gym-demo-local-simulation.mp4 9.0MB、172s、sha256 f529e3d6…，不入库，提交表单上传或 YouTube 上传后填链接，须父代理浏览器。
- **提交表单**：spaces.geekroom.co.in dashboard Project submission，Track05、标题/描述/披露/幻觉段在 SUBMISSION-DESCRIPTION-20261230.md 可粘贴，姓名 YINGYAO KUANG、邮箱 xvguanghan520@gmail.com 已批准。须父代理云端浏览器填交，截止北京时间2027-01-08 02:29。

## Gemini 替代免费模型（供 PLE 等）
- Gemini 免费层级受限已确认、反馈已发勾邮箱跟进，等回信，不绑卡。
- PLE 规则：提交只收 google-cloud 声明模型，免费替代只能本地验证、不能冒充提交 artifacts。
- 路线排序（free-api-keys-research.md 2026-11-22实测 + 2026-12更新）：
  1. Pollinations 零key零注册，openai-fast 实测 tool calls 通，只够冒烟。
  2. Groq 免费注册不绑卡，gpt-oss-120b；注意2026-12中旬额度砍到10 RPM/100 RPD/200k TPD（旧1000 RPD作废），只够子集冒烟、跑不完29题全量。
  3. HF Inference Providers（已有 Xving 账号）/ NVIDIA NIM（已有账号）/ SambaNova / Z.AI GLM Flash 作备胎，均需注册领key（个人信息批准门）。
  4. OpenRouter free 50/天只够冒烟。
- 结论：免费替代解决本地冒烟/子集方向验证，解决不了 PLE 全量合规 artifacts（需能真跑声明模型的付费key或评测端注入）；不要用免费模型冒充 google-cloud 提交。

## 状态更新（2026-12-31 02:47 CST）
- 提交已完成（01:56 Submitted、02:17 补 demo 链、02:28 补 presentation 链），上文“须父代理浏览器填交”已过时，勿重复提交。
- Cloud 账号：组织设置填 Other/Individual、用途 Exploring 后，页面跳 waitlist，显示账号已在 early-access list、名额就绪邮件通知；dashboard 访问仍被挡。勿再反复试登录/重发密码，等 waitlist 邮件或主办方回复（20:05 询问邮件截至 02:47 仍无回复，Gmail 复核）。
- Live link 仍空（无在线演示），其余提交三件套齐。
