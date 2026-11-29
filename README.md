# 人工智能导论教学系统 v1.5 · 后端（Render）

单进程 Python 服务：托管静态页 + `/api/db` 读写 + AI 代理 + 作品附件上传/下载。

## 部署（Render Blueprint，推荐）

1. 把本目录 4 个文件（`server.py`、`requirements.txt`、`render.yaml`、`README.md`）上传到 GitHub 仓库根目录；
2. Render → New + → **Blueprint** → 选该仓库 → Apply；
3. 部署完在 Environment 里补两条：
   - `CORS_ORIGINS = https://app.bead-studio.fun`（换成你的前端域名，不要带结尾斜杠）
   - 可选：`AI_API_KEY / AI_BASE_URL / AI_MODEL`（不填也能跑，之后在教师端「平台配置与管理 → AI 大模型」里填）
4. 打开后端 `/healthz` 看到 `ok` 即成功。

## 数据

- 免费档没有持久磁盘：每次重启/休眠唤醒都会回到镜像状态。课前可用教师端「导入数据包」，下课前用「导出整包」保存一份。
- 付费档（Starter $7/月 + 1GB 磁盘）把 `DATA_DIR` 设为 `/var/data`，`data.db` 与 `works/_shots` 都会落盘。

## 首次使用

打开 `https://<后端域名>/teacher.html`，口令 `ai2026`（登录后到「平台配置与管理」改）；
教师端「学生名单管理」里能看到 6 位课堂口令，学生登录要用它。

## 说明

- 依赖只有可选的 `edge-tts`（语音播报走微软神经音色）；不装会自动退回浏览器本机音色。
- 项目只用一个 SQLite 文件存整库 JSON，20~60 人的课完全够用。
