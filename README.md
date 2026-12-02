# 人工智能导论 · 教学系统（后端）

本仓库是「人工智能导论 · 学-练-评-诊」教学系统的后端服务，纯 Python 标准库实现，
自带 SQLite 数据库与静态资源托管，可一键部署到 Render。

## 部署

1. Render → New → Blueprint，选择本仓库（`render.yaml` 已写好配置）
2. 部署完成后在 Environment 里填 `CORS_ORIGINS`（前端 Netlify 域名），例如 `https://app.example.com`
3. 首次访问 `/healthz` 应返回 `ok`

## AI 能力（可选）

- 大模型：教师端「平台配置与管理 → AI 大模型」填 API Key（写入 `ai_config.json`），
  或直接设置环境变量 `AI_API_KEY` / `AI_BASE_URL` / `AI_MODEL`
- 语音：`requirements.txt` 已包含 `edge-tts`，构建时会自动安装（微软免费神经音色）

## 数据

- 免费档文件系统是临时的，重启会丢新数据 → 用教师端「导出数据包」备份，或升级 Starter 挂持久磁盘
- 已有班级数据可用教师端「导入数据包」恢复

## 接口

- `GET /healthz` 健康检查
- `GET /api/db` 按令牌分档返回（匿名=名单 / 学生=本人视图 / 教师=全量）
- `POST /api/db` 增量合并写库
- `GET /api/admin/export`、`POST /api/admin/restore` 整包导出/导入
