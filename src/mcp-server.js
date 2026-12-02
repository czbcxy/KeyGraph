#!/usr/bin/env node
// KeyGraph（灵钥）· 标准 MCP Server（Model Context Protocol over stdio JSON-RPC 2.0）
// 可直接挂载到 Antigravity / Claude Desktop / Cursor / OpenClaw 等任何 MCP 客户端！
// 环境变量：
//   KEYGRAPH_VAULT_PATH       金库文件路径（默认 ./data/vault.kg.json）
//   KEYGRAPH_MASTER_PASSWORD  主密码（仅用于本地守护进程解锁）
//   KEYGRAPH_SECRET_KEY       本地恢复密钥（KG-XXXX-...）
const path = require('path');
const readline = require('readline');
const { KeyGraphVault } = require('./core/vault');
const { execWithEnv, isDomainAllowed } = require('./core/broker');

const vaultPath = process.env.KEYGRAPH_VAULT_PATH || path.join(__dirname, '..', 'data', 'vault.kg.json');
const vault = new KeyGraphVault(vaultPath);

function ensureUnlocked() {
  if (vault.isUnlocked()) return true;
  const mp = process.env.KEYGRAPH_MASTER_PASSWORD;
  const sk = process.env.KEYGRAPH_SECRET_KEY;
  if (mp && sk && vault.exists()) {
    vault.unlock(mp, sk);
    return true;
  }
  return false;
}

const TOOLS = [
  {
    name: 'graph_query',
    description: '【L0 零明文只读】按关键词检索个人身份关系图谱（账号、Apple ID、邮箱、手机号、登录方式与关联关系），绝不返回任何明文密码。',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: '搜索关键词，如 "Apple ID"、"搜狐"、"Cloudflare"、"138"，留空返回全量脱敏图谱' },
      },
    },
  },
  {
    name: 'graph_blast_radius',
    description: '【L0 影响面分析】输入某个手机号、邮箱或主账号节点 ID，一键扫描所有依赖它的关联网站与服务（换号/换邮箱必备）。',
    inputSchema: {
      type: 'object',
      properties: {
        nodeId: { type: 'string', description: '节点 ID（可先通过 graph_query 获取）' },
      },
      required: ['nodeId'],
    },
  },
  {
    name: 'security_audit',
    description: '【L0 安全体检】扫描个人身份图谱中的密码复用风险、未绑定手机账号与未开启 2FA 的账号，给出健康评分。',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'propose_record',
    description: '【L1 写草稿】将用户口述的新账号/关联关系解析并提交到待确认草稿箱，由用户在 KeyGraph 界面人工确认后落库。',
    inputSchema: {
      type: 'object',
      properties: {
        note: { type: 'string', description: '用户自然语言描述，如“我刚用搜狐邮箱注册了新小游戏，没绑手机”' },
        agentName: { type: 'string', description: '发起请求的 AI 名称' },
      },
      required: ['note'],
    },
  },
  {
    name: 'exec_with_env',
    description: '【L2 零明文代理执行】由本地金库将指定密钥节点注入子进程环境变量并执行命令，所有终端输出强制脱敏，明文绝不进入大模型上下文。',
    inputSchema: {
      type: 'object',
      properties: {
        command: { type: 'string', description: '要执行的本地命令（通过环境变量名引用密钥）' },
        secretNodeIds: { type: 'array', items: { type: 'string' }, description: '需要注入的 secret/account 节点 ID 列表' },
        agentName: { type: 'string', description: '发起请求的 AI 名称' },
      },
      required: ['command', 'secretNodeIds'],
    },
  },
  {
    name: 'browser_fill',
    description: '【L2 零明文浏览器盲填申请】校验目标 URL 与节点注册域名白名单一致后，向本地主控台发起人工审批；用户批准后由 Chrome 插件直接写入网页表单（含 2FA），明文永不回传 AI。',
    inputSchema: {
      type: 'object',
      properties: {
        nodeId: { type: 'string', description: '要登录的账号节点 ID' },
        targetUrl: { type: 'string', description: '当前浏览器要填充的目标网址' },
        agentName: { type: 'string', description: '发起请求的 AI 名称' },
      },
      required: ['nodeId', 'targetUrl'],
    },
  },
];

function sendJson(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}

function handleCallTool(name, args) {
  if (!ensureUnlocked()) {
    return {
      isError: true,
      content: [{ type: 'text', text: 'KeyGraph 金库当前处于锁定状态。请先启动主控台初始化金库，或在 MCP 环境变量中配置 KEYGRAPH_MASTER_PASSWORD 与 KEYGRAPH_SECRET_KEY。' }],
    };
  }

  try {
    let result;
    if (name === 'graph_query') {
      result = vault.queryGraph(args && args.query);
      vault.appendAudit({ agentId: 'mcp_client', action: 'graph_query', domainOrCmd: (args && args.query) || '*', decision: 'approved_l0' });
    } else if (name === 'graph_blast_radius') {
      result = vault.blastRadius(args && args.nodeId);
      vault.appendAudit({ agentId: 'mcp_client', action: 'graph_blast_radius', targetNodeId: args && args.nodeId, decision: 'approved_l0' });
    } else if (name === 'security_audit') {
      result = vault.securityAudit();
      vault.appendAudit({ agentId: 'mcp_client', action: 'security_audit', decision: 'approved_l0' });
    } else if (name === 'propose_record') {
      result = vault.proposeDraft((args && args.agentName) || 'mcp_client', args && args.note);
    } else if (name === 'exec_with_env') {
      result = execWithEnv(vault, {
        agentId: (args && args.agentName) || 'mcp_client',
        command: args && args.command,
        secretNodeIds: args && args.secretNodeIds,
      });
    } else if (name === 'browser_fill') {
      const node = vault.getGraph().nodes.find((n) => n.id === (args && args.nodeId));
      if (!node) throw new Error('NODE_NOT_FOUND');
      if (!isDomainAllowed(args.targetUrl, node.domain)) {
        vault.appendAudit({ agentId: (args && args.agentName) || 'mcp_client', action: 'browser_fill_blocked', targetNodeId: node.id, domainOrCmd: args.targetUrl, decision: 'denied_phishing' });
        throw new Error(`防钓鱼拦截：${args.targetUrl} 与注册域名 ${node.domain} 不匹配`);
      }
      vault.appendAudit({ agentId: (args && args.agentName) || 'mcp_client', action: 'browser_fill_mcp_verified', targetNodeId: node.id, domainOrCmd: args.targetUrl, decision: 'pending_human' });
      result = {
        ok: true,
        status: 'domain_verified_awaiting_human_approval',
        allowedDomain: node.domain,
        message: '已通过域名防钓鱼校验。请提示用户在本地 KeyGraph 主控台点批准，由 Chrome 扩展零明文填入。',
      };
    } else {
      return { isError: true, content: [{ type: 'text', text: `Unknown tool: ${name}` }] };
    }
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  } catch (err) {
    return { isError: true, content: [{ type: 'text', text: `Error: ${err.message}` }] };
  }
}

const rl = readline.createInterface({ input: process.stdin, terminal: false });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch (e) {
    return;
  }

  const { id, method, params } = req;
  if (method === 'initialize') {
    sendJson({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'keygraph-mcp', version: '0.1.0' },
      },
    });
  } else if (method === 'notifications/initialized') {
    // no-op
  } else if (method === 'tools/list') {
    sendJson({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
  } else if (method === 'tools/call') {
    const res = handleCallTool(params && params.name, (params && params.arguments) || {});
    sendJson({ jsonrpc: '2.0', id, result: res });
  } else if (id !== undefined) {
    sendJson({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } });
  }
});
