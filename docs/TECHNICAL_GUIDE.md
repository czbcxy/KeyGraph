# KeyGraph（灵钥）详细技术文档

> **版本**：v0.1.0（Phase 1–3 Open-Core 完整版）  
> **运行环境**：Node.js `>= 20.0.0`（零第三方依赖，100% 标准库实现）  
> **开源协议**：MIT

---

## 1. 项目定位与核心设计原则

**KeyGraph（灵钥）** 是面向 AI Agent 时代的 **个人数字身份关系图谱 + 零明文凭证网关**，解决两大核心痛点：

1. **网状身份依赖管理**：以属性图（Nodes + Edges）替代传统扁平密码表，清晰表达 Apple ID、iCloud、手机号、邮箱、微信、GitHub、各类云账号之间的绑定、OAuth 登录、代扣与找回依赖。
2. **AI 零明文凭证代理**：通过双层加密与本地凭证代理（Local Credential Broker + MCP），让 AI Agent 能够查询脱敏关系、提交待确认草稿、代理执行带密钥命令及申请浏览器盲填，**但明文密码与 API Key 全程不进入大模型上下文**。

---

## 2. 目录结构说明

```text
keygraph/
├── package.json                 # 启动脚本：start / relay / mcp / test
├── README.md                    # 项目总览与快速入口
├── docs/
│   ├── TECHNICAL_GUIDE.md       # 本文件：详细技术与接口文档
│   ├── DEPLOYMENT.md            # 本地 / 局域网 / 公网云中继部署文档
│   └── USER_GUIDE.md            # 完整用户使用手册
├── src/
│   ├── server.js                # 本地主控台 HTTP 服务（默认 127.0.0.1:4177）
│   ├── mcp-server.js            # 标准 MCP Server（stdio JSON-RPC 2.0）
│   ├── core/
│   │   ├── crypto.js            # 双层零知识加密内核（scrypt + AES-256-GCM）
│   │   ├── vault.js             # 身份图谱引擎、影响面扫描、安全体检、CSV导入、自然语言解析
│   │   ├── broker.js            # 零明文凭证代理（环境变量脱敏执行 + 浏览器盲填审批队列）
│   │   ├── totp.js              # 纯原生 RFC 6238 TOTP 动态口令生成器
│   │   └── sync.js              # 客户端 CRDT 端到端加密同步引擎
│   └── sync/
│       └── relay-server.js      # 零知识盲同步中继服务器（默认 127.0.0.1:4188）
├── public/
│   ├── index.html               # 桌面端可视化身份星图主控台
│   └── mobile.html              # 移动端伴侣 PWA（语音随口记 + 2FA + 远程审批）
├── extension/                   # Chrome / Arc / Edge 零明文盲填插件（Manifest V3）
│   ├── manifest.json
│   ├── background.js
│   ├── content.js
│   ├── popup.html
│   └── popup.js
├── test/
│   └── e2e.test.js              # 22 项全链路安全、MCP 与 E2EE 同步自动化测试
└── data/                        # 运行时自动生成（全密文存储，严禁提交到公开仓库）
    ├── vault.kg.json            # 本地加密金库文件
    └── relay-store.json         # 盲同步中继密文存储文件
```

---

## 3. 安全与密码学架构

### 3.1 双层密钥派生（`src/core/crypto.js`）
- **输入**：`Master Password`（用户主密码） + `Secret Key`（本地随机生成的 128-bit 恢复密钥，格式 `KG-XXXX-...`）+ 随机 128-bit `salt`。
- **KDF**：`crypto.scryptSync(combined, salt, 32, { N: 16384, r: 8, p: 1 })` 派生 256-bit **KEK**。
- **双层数据密钥封装**：
  - `GraphKey`（256-bit）：专门加密节点/边的**图谱元数据层**（标题、域名、脱敏标识如 `138****8899`、登录方式、关系连线、密码复用 HMAC 指纹）。解锁后允许 AI 只读查询。
  - `SecretKey`（256-bit）：专门加密**机密载荷层**（明文密码、API Key、TOTP Seed、恢复码）。**永不暴露给大模型**，仅在本地人工查看或 Broker 审批后瞬时解密。
- **认证加密**：所有密文均采用 **AES-256-GCM**（随机 96-bit IV + 128-bit AuthTag），防止任何密文篡改。

### 3.2 四道防泄露防线
1. **磁盘零明文**：`vault.kg.json` 与 `relay-store.json` 中不存在任何明文密码、API Key 或节点标题。
2. **终端防窃取脱敏（`exec_with_env`）**：子进程环境变量注入的明文在返回给 AI 前，会经 `redactOutput()` 强制扫描 `stdout` 与 `stderr`，任何匹配的密钥子串均替换为 `[REDACTED_BY_KEYGRAPH]`。
3. **防钓鱼域名白名单（`browser_fill`）**：`isDomainAllowed(targetUrl, registeredDomain)` 严格校验精确域名或子域名匹配（例如允许 `gist.github.com` 匹配 `github.com`，拦截 `evil-github.com`）。
4. **一次性阅后即焚盲填票据**：人工批准登录申请后签发的票据仅 **30 秒有效**，被浏览器插件消费一次后立即销毁，禁止重放。

---

## 4. 数据模型规范

### 4.1 节点类型（7 类）
`identity`（手机号/邮箱/Apple ID/微信）、`account`（网站/云服务）、`secret`（API Key/SSH）、`payment`（银行卡/订阅）、`mfa`（2FA/恢复码）、`device`（设备）、`agent`（AI 客户端）。

### 4.2 关系边类型（6 类）
- `BINDS_PHONE`：绑定手机
- `BINDS_EMAIL`：绑定/找回邮箱
- `OAUTH_LOGIN_VIA`：第三方一键登录（如用 Apple ID / 微信 / GitHub 登）
- `BILLING_BY`：代扣/支付关联
- `SUB_ACCOUNT_OF`：归属主账号
- `PROTECTED_BY`：2FA/恢复保护

---

## 5. 本地 HTTP API 一览（`src/server.js`）

| 方法与路径 | 说明 | 需要解锁 |
| :--- | :--- | :---: |
| `GET /` / `GET /mobile` | 桌面星图主控台 / 手机伴侣 PWA | 否 |
| `GET /api/status` | 获取金库状态、本地路径、扩展路径与 MCP 启动命令 | 否 |
| `POST /api/vault/init` | 初始化金库（返回 `secretKey`，可选 `seedDemo`） | 否 |
| `POST /api/vault/unlock` | 使用 `masterPassword` + `secretKey` 解锁金库 | 否 |
| `POST /api/vault/lock` | 立即清空内存密钥并锁定金库 | 否 |
| `GET /api/graph` | 获取脱敏图谱、安全体检、待确认草稿、待审批盲填与审计日志 | 是 |
| `POST /api/nodes` / `DELETE /api/nodes/:id` | 新增 / 逻辑删除节点 | 是 |
| `POST /api/edges` | 新增关系边 | 是 |
| `GET /api/blast/:id` | BFS 换号/换邮箱影响面扫描 | 是 |
| `POST /api/reveal/:id` | 人工解密查看机密（自动写入审计日志） | 是 |
| `GET /api/totp/:id` | 生成当前 6 位 RFC 6238 动态码及剩余秒数 | 是 |
| `POST /api/drafts` / `POST /api/drafts/:id` | 提交自然语言草稿 / 人工批准或丢弃草稿 | 是 |
| `POST /api/bridge/request` | 发起浏览器盲填申请（执行域名防钓鱼校验） | 是 |
| `POST /api/bridge/resolve/:id` | 人工批准/拒绝盲填申请（批准后签发 30s 一次性票据） | 是 |
| `POST /api/bridge/consume` | Chrome 插件按当前激活标签页真实 Origin 消费一次性票据 | 是 |
| `POST /api/import/csv` | 导入 Chrome/Safari/1Password CSV 并自动聚类邮箱建图 | 是 |
| `POST /api/sync` | 与零知识盲同步中继执行 LWW CRDT 双向加密同步 | 是 |
| `POST /api/extension/open-folder` | 在系统文件管理器打开插件目录并复制路径 | 否 |
| `GET /api/extension/download` | 动态打包下载 `keygraph-chrome-extension.zip` | 否 |

---

## 6. 标准 MCP 工具规范（`src/mcp-server.js`）

协议版本：`2024-11-05`（stdio JSON-RPC 2.0），共暴露 **6 个标准工具**：

| 工具名 | 安全等级 | 功能 |
| :--- | :---: | :--- |
| `graph_query` | L0 只读 | 关键词检索脱敏身份关系图谱（0 明文） |
| `graph_blast_radius` | L0 只读 | 扫描指定节点失效/换绑时的全部关联影响面 |
| `security_audit` | L0 只读 | 执行密码复用、未绑手机、未开 2FA 健康体检 |
| `propose_record` | L1 草稿 | 解析自然语言并写入待确认草稿箱（需人工点确认入库） |
| `exec_with_env` | L2 代理 | 环境变量瞬时注入 + 命令执行 + `stdout/stderr` 强制脱敏 |
| `browser_fill` | L2 盲填 | 校验目标域名白名单并发起人工盲填审批 |

---

## 7. 自动化测试验证

运行 `npm test` 将执行 [test/e2e.test.js](file:///Users/chengzhengbo/Documents/idea/archive/playwork/keygraph/test/e2e.test.js) 中的全部 **22 项端到端测试**：
- 双层加密建库 & 磁盘零明文审计
- 锁定/错误密码拒绝/正确解锁
- L0 图谱查询零明文验证
- 换号影响面 BFS 扫描
- 密码复用 & 安全体检
- 自然语言随口记自动连线 & 草稿审批
- `exec_with_env` 密钥注入与 `echo $API_KEY` 强制脱敏
- MCP Server stdio JSON-RPC 2.0 握手与 6 工具调用
- RFC 6238 TOTP 6 位动态码生成
- 浏览器盲填防钓鱼域名拦截与一次性票据防重放
- CSV 存量导入与同邮箱自动聚类建图
- 双设备离线 CRDT 双向加密同步 & 中继服务端 0 明文审计
