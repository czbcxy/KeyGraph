# KeyGraph（灵钥）— Open-Core 零知识身份关系图谱 & AI 凭证网关

> **定位**：AI Agent 时代的下一代个人密码与身份关系管理引擎（零第三方依赖 · 双层零知识加密 · 标准 MCP Server · Chrome 零明文盲填 · 多端 E2EE 盲同步）

## 📚 完整文档导航
- 📘 **[详细技术文档（TECHNICAL_GUIDE.md）](docs/TECHNICAL_GUIDE.md)** — 架构总览、双层密码学原理、图谱数据模型、全部 HTTP API 与 6 个标准 MCP 工具规范
- 🚀 **[完整部署文档（DEPLOYMENT.md）](docs/DEPLOYMENT.md)** — 本机启动、局域网电脑+手机联动、公网 VPS 盲同步中继（systemd + Nginx HTTPS）、插件安装与备份迁移
- 📖 **[用户使用手册（USER_GUIDE.md）](docs/USER_GUIDE.md)** — 从 0 初始化、星图与影响面扫描、随口记与 CSV 建图、2FA 动态码、零明文盲填、挂载 AI (MCP) 与 FAQ

## ⚡ 30 秒快速启动
```bash
# 1. 运行 14 项端到端安全、MCP 与 E2EE 同步测试
npm test

# 2. 启动本地零知识盲同步中继（端口 4188，可选）
npm run relay

# 3. 启动本地星图主控台（打开 http://127.0.0.1:4177，手机伴侣 /mobile）
npm start
```
