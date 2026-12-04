# KeyGraph（灵钥）完整部署文档

本文档覆盖 **本机个人部署**、**局域网电脑+手机联动部署** 以及 **公网 VPS 零知识盲同步中继（Blind Sync Relay）生产部署**。

---

## 1. 环境准备

- **操作系统**：macOS / Linux / Windows
- **Node.js**：`>= 20.0.0`（推荐 Node 22 LTS）
- **依赖安装**：**无需 `npm install`**（100% 零第三方依赖，克隆即跑）

验证环境与自动化测试：
```bash
cd keygraph
node -v        # 确认 >= v20.0.0
npm test       # 应输出：ALL 14 KEYGRAPH PHASE 3 E2E SECURITY, MCP & E2EE SYNC TESTS PASSED!
```

---

## 2. 场景一：本机日常使用部署（Mac / Win）

### 2.1 启动主控台与本地盲同步中继
```bash
# 终端 1：启动零知识盲同步中继（可选，默认 127.0.0.1:4188）
npm run relay

# 终端 2：启动本地主控台（默认 127.0.0.1:4177）
npm start
```
启动后访问：
- 桌面星图主控台：`http://127.0.0.1:4177`
- 移动伴侣预览页：`http://127.0.0.1:4177/mobile`

### 2.2 环境变量说明

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `KEYGRAPH_HOST` | `127.0.0.1` | 监听地址。仅本机使用保持 `127.0.0.1`；局域网手机访问改为 `0.0.0.0` |
| `KEYGRAPH_PORT` | `4177` | 本地主控台端口 |
| `KEYGRAPH_VAULT_PATH` | `./data/vault.kg.json` | 加密金库文件存放路径（可指向自定义备份目录） |
| `KEYGRAPH_RELAY_URL` | `http://127.0.0.1:4188` | 端到端盲同步中继服务器地址 |
| `KEYGRAPH_RELAY_PORT` | `4188` | 盲同步中继服务监听端口 |
| `KEYGRAPH_RELAY_STORE` | `./data/relay-store.json` | 盲同步中继密文持久化路径 |

---

## 3. 场景二：局域网电脑 + 手机双端联动部署

让同一 Wi-Fi 下的 iPhone / Android 手机直接访问你的移动伴侣（随口语音记 + 查 2FA + 远程审批桌面 AI）：

```bash
# 1. 查看电脑局域网 IP（macOS 示例）
ipconfig getifaddr en0   # 例如返回 192.168.1.25

# 2. 监听局域网地址启动主控台
KEYGRAPH_HOST=0.0.0.0 KEYGRAPH_PORT=4177 npm start
```

在手机 Safari / Chrome 中打开：
```text
http://192.168.1.25:4177/mobile
```
- **iOS 推荐**：点 Safari 底部「分享」→「添加到主屏幕」，即可像原生 App 一样一键呼出！
- **安全提示**：仅在可信家庭/个人 Wi-Fi 下开启 `KEYGRAPH_HOST=0.0.0.0`；公共 Wi-Fi 下请切回默认 `127.0.0.1`。

---

## 4. 场景三：公网 VPS 部署零知识盲同步中继（多端跨网同步）

> **安全说明**：公网 VPS **只部署 `src/sync/relay-server.js`**（绝对不要把主控台 `server.js` 裸奔暴露到公网！）。中继服务器仅存储 AES-256-GCM 密文块，即便服务器被攻破也无法解密任何账号或密码。

### 4.1 在 Linux 服务器上用 systemd 托管中继服务
将 `keygraph/` 上传至服务器 `/opt/keygraph`，创建 `/etc/systemd/system/keygraph-relay.service`：

```ini
[Unit]
Description=KeyGraph Zero-Knowledge Blind Sync Relay
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/keygraph
Environment=KEYGRAPH_RELAY_PORT=4188
Environment=KEYGRAPH_RELAY_STORE=/var/lib/keygraph/relay-store.json
ExecStart=/usr/bin/node /opt/keygraph/src/sync/relay-server.js
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

启用并启动：
```bash
sudo mkdir -p /var/lib/keygraph
sudo systemctl daemon-reload
sudo systemctl enable --now keygraph-relay
curl http://127.0.0.1:4188/relay/health
```

### 4.2 配置 Nginx HTTPS 反向代理
```nginx
server {
    listen 443 ssl http2;
    server_name sync.yourdomain.com;

    ssl_certificate     /etc/letsencrypt/live/sync.yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/sync.yourdomain.com/privkey.pem;

    location /relay/ {
        proxy_pass http://127.0.0.1:4188/relay/;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        client_max_body_size 10m;
    }
}
```

### 4.3 本地设备连接公网中继
在每台电脑启动主控台时指定同一个中继地址即可实现跨网端到端加密同步：
```bash
KEYGRAPH_RELAY_URL=https://sync.yourdomain.com npm start
```

---

## 5. 浏览器盲填插件安装部署

插件位于 `keygraph/extension/`（Manifest V3，兼容 Chrome / Arc / Edge / Brave）：

1. **最简方式**：打开主控台 `http://127.0.0.1:4177` → 点顶部绿色 **「🧩 一键装插件」** → 点 **「⚡ 一键打开插件文件夹并复制路径」**。
2. 在浏览器地址栏打开 `chrome://extensions` → 开启右上角 **「开发者模式」**。
3. 把弹出的 `extension` 文件夹直接拖进扩展页面（或点「加载已解压的扩展程序」选择该目录）即可完成。

---

## 6. 多平台原生应用打包指南（macOS / Windows / Linux / 移动端 / Docker）

| 平台 | 构建方式 | 产物 |
| :--- | :--- | :--- |
| **macOS 原生双版本 (arm64)** | `npm run dist:mac:native`（Swift + WKWebView + Touch ID + Carbon 全局快捷键） | `dist/KeyGraph-0.1.0-macOS-arm64-standalone.dmg`（零依赖完整版）、`dist/KeyGraph-0.1.0-macOS-arm64-lite.dmg`（轻量版） |
| **Chrome / Arc / Edge 插件** | `npm run dist:ext` | `dist/keygraph-chrome-extension-v0.1.0.zip` |
| **Windows / Linux / Intel Mac** | 推送 Git Tag `v0.1.0` 触发 `.github/workflows/build-all.yml`（或在有外网环境下运行 `npm run dist:win` / `dist:linux` / `dist:mac`） | `.exe` (NSIS) / 便携 `.zip` / `.AppImage` / `.deb` / `.dmg` |
| **iOS / Android 移动端** | 已内置 `capacitor.config.json`：`npx cap add ios && npx cap add android && npx cap sync` | Xcode `.ipa` / Android Studio `.apk` |
| **公网盲同步中继 (Docker)** | `docker compose up -d`（使用根目录 `Dockerfile` + `docker-compose.yml`） | 容器化 `keygraph-relay`（端口 4188） |

---

## 7. 备份与数据迁移
- 只需要备份 2 样东西即可在任何新设备上 100% 恢复整张身份图谱：
  1. 加密金库文件 `data/vault.kg.json`（全密文，可放心存入 iCloud / 网盘 / Git 私有库）；
  2. 你的 **主密码** + **128-bit 恢复密钥（Secret Key）**。
