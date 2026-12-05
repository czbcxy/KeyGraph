# 灵钥 KeyGraph — 本地零知识身份关系图谱 & AI 凭证网关

> **定位**：AI Agent 时代的下一代个人密码与身份关系管理引擎  
> 本地 AES-256-GCM 双密钥零知识加密 · 简洁 Lite / 专业 Pro 双模式 · 类比 macOS 聚焦搜索的全局快捷键呼出 · 浏览器直连同步 · 原生语音 + AI 拆解录入 · 标准 MCP Server

---

## 📦 直接下载安装（`dist/` 目录预构建包）

仓库的 [`dist/`](dist/) 目录已内置打包好的安装包，克隆或下载仓库后可直接取用：

| 平台 / 产物 | 文件路径 | 说明 |
|---|---|---|
| **macOS 独立完整版（推荐，Apple Silicon）** | [`dist/KeyGraph-0.1.0-macOS-arm64-standalone.dmg`](dist/KeyGraph-0.1.0-macOS-arm64-standalone.dmg) | 内置 Node.js v22 运行时，**零依赖开箱即用**（含 Touch ID、原生语音识别、全局快捷键与菜单栏常驻） |
| **macOS 轻量版（Apple Silicon）** | [`dist/KeyGraph-0.1.0-macOS-arm64-lite.dmg`](dist/KeyGraph-0.1.0-macOS-arm64-lite.dmg) | 体积仅约 1.5 MB，适合本机已安装 Node.js >= 20 的开发者 |
| **Chrome / Edge / Arc / Brave 浏览器扩展** | [`dist/keygraph-chrome-extension-v0.1.0.zip`](dist/keygraph-chrome-extension-v0.1.0.zip) | 登录改密自动收集 & 零明文网页自动填充（亦可在客户端内点击「一键安装浏览器插件」直接引导加载） |
| **Windows 客户端（Electron）** | GitHub Actions / `npm run dist:win` | 支持 Windows Hello 生物识别（DPAPI）、系统托盘、`Ctrl+Shift+Space` 悬浮搜索与本机 Chrome/Edge/Brave 同步 |
| **Android 安装包** | [`dist/KeyGraph-0.1.0-Android.apk`](dist/KeyGraph-0.1.0-Android.apk) | 移动端近场同步伴侣（单主密码 + 指纹直入、局域网自动发现、AI 配置同步与 LWW CRDT 合并） |
| **iOS 测试包（未签名）** | [`dist/KeyGraph-0.1.0-iOS-unsigned.ipa`](dist/KeyGraph-0.1.0-iOS-unsigned.ipa) | iOS 伴侣端构建产物（Swift + CryptoKit，需自签或 Xcode 部署） |

> 💡 **macOS 首次打开提示**：若通过未签名包首次运行，右键 `.app` 选择「打开」或执行 `xattr -cr /Applications/KeyGraph.app` 即可。

---

## ✨ 核心功能亮点

### 1. 简洁 Lite ↔ 专业 Pro 双模式一键切换
- **默认简洁版（Lite）**：只保留「搜索」与「导入」两大高频功能，告别冗余界面；输入即搜完整账号/网站/域名，支持 `↑↓` 选行、`Enter` 直复制密码。
- **专业版（Pro）**：支持域名归类（自动聚合主域名与二级域名）、账号归类（一键查看某个手机号/邮箱关联的全部站点）、交互式关系图谱、安全健康度体检、批量清理、屏蔽名单与近场端到端同步。

### 2. 全局快捷键悬浮呼出（类比 macOS Spotlight）
- 即使主窗口已关闭退居顶部菜单栏，在任意软件中按下快捷键即可弹出屏幕中央悬浮面板（默认搜索 `⌥ Space`、导入 `⌥ I`），支持 `Esc` 关闭、回车一键复制。
- 可在 **「功能中心 → 全局快捷键」** 中点击自定义录入任意组合键，并具备 **应用内重复 + macOS 系统保留键 + Carbon 系统占用** 三层实时冲突检测。

### 3. 顶部菜单栏 / 系统托盘常驻 & 生物识别解锁
- **macOS**：关闭主窗口、按 `⌘Q` 或在 Dock 点击「退出」后自动退居顶部菜单栏小钥匙，支持 **Touch ID** 指纹解锁。
- **Windows**：基于 Electron 实现系统托盘常驻、`Ctrl+Shift+Space` 全局悬浮搜索窗，并支持 **Windows Hello（DPAPI）** 生物识别解锁（金库默认存于 `%APPDATA%\KeyGraph\vault.kg.json`）。

### 4. 四位一体极速导入：直连浏览器 / 插件 / 语音 / AI 解析
- **一键同步浏览器密码（macOS & Windows）**：macOS 通过系统钥匙串、Windows 通过 DPAPI 直接解密本机 Chrome / Edge / Arc / Brave 密码并去重入库；内置已删除墓碑与内网/测试端口垃圾拦截，清理后不会再被重复拉回。
- **一键安装浏览器插件**：自动识别本机已安装浏览器，跳转扩展管理页并高亮选中插件目录。
- **随口记 + AI 拆解（桌面端与手机端同步可用）**：支持配置 DeepSeek / OpenAI / 通义千问 / 本地 Ollama 对口语碎片精准拆解（`aiConfigEnc` 加密存储并在手机配对同步时自动下发给手机端复用）。
- **CSV 拖放**：支持拖放浏览器导出的 `.csv` 文件松手即导。

### 5. AI Agent 安全接入（MCP 协议）
- 在 **「AI 接入接口 (MCP)」** 一键复制 JSON 配置，发给 Cursor / Claude / Windsurf / Antigravity 等 AI Agent 即可完成互通。
- 采用 `graphKey` + `secretKey` 双层 AES-256-GCM 分离加密，默认仅向 AI 暴露脱敏关系图谱与安全体检，绝不泄露明文密码。

---

## 📸 界面预览（`assets/`）

| 快捷呼出悬浮搜索 | 账号关系图谱（影响面聚焦） |
| :---: | :---: |
| ![快捷呼出](assets/微信图片_20261204112231_94_165.png) | ![关联视图](assets/微信图片_20261204112231_88_165.png) |

| 添加与导入（同步 / 语音 / 插件） | 账号归类反查（152 个关联站点） |
| :---: | :---: |
| ![添加与导入](assets/微信图片_20261204112231_92_165.png) | ![账号归类](assets/微信图片_20261204112231_89_165.png) |

| 功能中心与全局快捷键 | AI 接入接口 (MCP) |
| :---: | :---: |
| ![功能中心](assets/微信图片_20261204112231_90_165.png) | ![MCP 配置](assets/微信图片_20261204112231_91_165.png) |

---

## 📚 完整文档导航
- 📖 **[用户使用手册（docs/USER_GUIDE.md）](docs/USER_GUIDE.md)** — 初始化、Lite/Pro 切换、全局快捷键、浏览器直连同步、语音与 AI 配置、MCP 接入与 FAQ
- 📘 **[详细技术文档（docs/TECHNICAL_GUIDE.md）](docs/TECHNICAL_GUIDE.md)** — 架构总览、双层密码学原理、图谱数据模型、HTTP API 与 MCP 工具规范
- 🚀 **[完整部署文档（docs/DEPLOYMENT.md）](docs/DEPLOYMENT.md)** — 源码启动、桌面端打包（`macos/build-mac-dmg.sh`）、局域网手机联动与公网中继部署

---

## ⚡ 源码运行与开发打包

```bash
# 1. 运行全部 22 项端到端测试（删除 + 黑名单 + Touch ID + 浏览器同步 + E2EE）
npm test

# 2. 启动本地服务（Web 控制台 http://127.0.0.1:4177，手机端 /mobile）
npm start

# 3. 启动本地零知识盲同步中继（端口 4188，可选）
npm run relay

# 4. 重新编译并打包 macOS Lite + Standalone 双版本 DMG
npm run dist:mac:native

# 5. 在 Windows 上打包安装版与便携版 .exe（或推送 Tag 由 GitHub Actions 自动构建）
npm install --no-save electron electron-builder
npm run dist:win
```
