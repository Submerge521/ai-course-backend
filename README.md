# AI 课程教学系统 — 后端（Render）

这是一个零框架的 Python 服务：`http.server` 托管 API，`sqlite3` 存数据，作品附件落磁盘。

## 部署
1. 新建 GitHub 仓库，把本目录 3 个文件传到仓库根目录（`server.py`、`requirements.txt`、`render.yaml`）。
2. Render → New → Blueprint → 选该仓库 → 自动按 `render.yaml` 建服务（Starter + 1GB 磁盘）。
3. Environment 里加：
   - `CORS_ORIGINS` = `https://你的前端.netlify.app`
4. 部署完成后访问 `https://<服务名>.onrender.com/healthz`，返回 `ok` 即正常。

## 首次使用
- 教师端需要前端页面：`https://你的前端.netlify.app/teacher.html?api=https://<服务名>.onrender.com`
- 默认口令 `ai2026`，登录后在「学生名单管理」页看课堂口令、导入名单。
- 本地已有数据：在本地教师端导出 `ai-course-data.zip`，再到云端同一位置导入。

详见仓库外层的 `docs/公网部署手册.md`。
