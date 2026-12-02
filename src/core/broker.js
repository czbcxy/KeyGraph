// KeyGraph（灵钥）· 零明文凭证代理（Local Credential Broker）
// 1. execWithEnv: 环境变量瞬时注入 + stdout/stderr 强制脱敏（防 echo $API_KEY 窃取）
// 2. BrowserFillQueue: 防钓鱼域名强校验 + 人工审批 + 30 秒一次性盲填令牌（阅后即焚，明文永不回传 AI）
const crypto = require('crypto');
const { execSync } = require('child_process');
const { generateTOTP } = require('./totp');

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function redactOutput(text, secretsToScrub) {
  let out = String(text || '');
  for (const s of secretsToScrub) {
    if (!s || s.length < 4) continue;
    out = out.replace(new RegExp(escapeRegExp(s), 'g'), '[REDACTED_BY_KEYGRAPH]');
  }
  return out;
}

// 严格域名匹配防钓鱼校验（例：允许 dash.cloudflare.com 匹配 cloudflare.com，严禁 evil-cloudflare.com）
function isDomainAllowed(targetUrl, registeredDomain) {
  const reg = String(registeredDomain || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
  if (!reg) return false;
  let host = '';
  try {
    host = new URL(targetUrl.startsWith('http') ? targetUrl : `https://${targetUrl}`).hostname.toLowerCase();
  } catch (e) {
    return false;
  }
  return host === reg || host.endsWith(`.${reg}`);
}

class BrowserFillBroker {
  constructor() {
    this.requests = new Map(); // id -> { id, agentId, nodeId, title, targetUrl, allowedDomain, status, createdAt, expiresAt }
    this.tickets = new Map();  // ticketId -> { ticketId, requestId, nodeId, allowedDomain, expiresAt, consumed }
  }

  _gc() {
    const now = Date.now();
    for (const [id, r] of this.requests.entries()) {
      if (r.status === 'pending' && now > r.expiresAt) r.status = 'expired';
      if (now - r.createdAt > 10 * 60 * 1000) this.requests.delete(id);
    }
    for (const [tid, t] of this.tickets.entries()) {
      if (t.consumed || now > t.expiresAt) this.tickets.delete(tid);
    }
  }

  requestFill(vault, { agentId, nodeId, targetUrl }) {
    this._gc();
    if (!vault || !vault.isUnlocked()) throw new Error('VAULT_LOCKED');
    const { nodes } = vault.getGraph();
    const node = nodes.find((n) => n.id === nodeId);
    if (!node) throw new Error('NODE_NOT_FOUND');
    if (!node.domain) throw new Error('NODE_HAS_NO_DOMAIN_WHITELIST');
    if (!isDomainAllowed(targetUrl, node.domain)) {
      vault.appendAudit({
        agentId: agentId || 'mcp_agent',
        action: 'browser_fill_blocked',
        targetNodeId: nodeId,
        domainOrCmd: `PHISHING_MISMATCH: ${targetUrl} != ${node.domain}`,
        decision: 'denied_phishing',
      });
      throw new Error(`DOMAIN_MISMATCH: 目标域名与注册白名单 (${node.domain}) 不一致，已拦截防钓鱼！`);
    }

    const id = `fill_${crypto.randomBytes(5).toString('hex')}`;
    const req = {
      id,
      agentId: agentId || 'mcp_agent',
      nodeId,
      title: node.title,
      targetUrl,
      allowedDomain: node.domain,
      status: 'pending',
      createdAt: Date.now(),
      expiresAt: Date.now() + 90 * 1000,
    };
    this.requests.set(id, req);
    vault.appendAudit({
      agentId: req.agentId,
      action: 'browser_fill_request',
      targetNodeId: nodeId,
      domainOrCmd: targetUrl,
      decision: 'pending_human',
    });
    return req;
  }

  listPending() {
    this._gc();
    return Array.from(this.requests.values()).filter((r) => r.status === 'pending');
  }

  resolveRequest(vault, requestId, approve) {
    this._gc();
    const req = this.requests.get(requestId);
    if (!req || req.status !== 'pending') throw new Error('FILL_REQUEST_NOT_FOUND_OR_EXPIRED');
    req.status = approve ? 'approved' : 'denied';
    vault.appendAudit({
      agentId: req.agentId,
      action: 'browser_fill_approve',
      targetNodeId: req.nodeId,
      domainOrCmd: req.targetUrl,
      decision: approve ? 'approved_human' : 'denied',
    });

    if (!approve) return { approved: false };
    const ticketId = `tkt_${crypto.randomBytes(8).toString('hex')}`;
    const ticket = {
      ticketId,
      requestId: req.id,
      nodeId: req.nodeId,
      allowedDomain: req.allowedDomain,
      expiresAt: Date.now() + 30 * 1000, // 仅 30 秒有效，阅后即焚
      consumed: false,
    };
    this.tickets.set(ticketId, ticket);
    return { approved: true, ticketId, allowedDomain: req.allowedDomain, ttlSec: 30 };
  }

  // 供 Chrome 插件在校验当前页面真实 Origin 后消费（一次性阅后即焚）
  consumeTicketForOrigin(vault, originUrl) {
    this._gc();
    if (!vault || !vault.isUnlocked()) throw new Error('VAULT_LOCKED');
    for (const ticket of this.tickets.values()) {
      if (ticket.consumed || Date.now() > ticket.expiresAt) continue;
      if (!isDomainAllowed(originUrl, ticket.allowedDomain)) continue;

      ticket.consumed = true; // 立刻销毁，防止重放
      const secret = vault.revealSecretForBroker(ticket.nodeId, {
        agentId: 'chrome_extension',
        action: 'browser_fill_consume',
        domainOrCmd: originUrl,
        decision: 'approved_ticket_consumed',
      });
      if (!secret) return null;
      const totp = secret.totpSeed ? generateTOTP(secret.totpSeed) : null;
      return {
        ticketId: ticket.ticketId,
        username: secret.username || '',
        password: secret.password || '',
        totpCode: totp ? totp.code : '',
      };
    }
    return null;
  }
}

function execWithEnv(vault, { agentId, command, secretNodeIds, cwd, timeoutMs }) {
  if (!vault || !vault.isUnlocked()) {
    throw new Error('VAULT_LOCKED');
  }
  const cmd = String(command || '').trim();
  if (!cmd) throw new Error('EMPTY_COMMAND');

  const ids = Array.isArray(secretNodeIds) ? secretNodeIds : [];
  const { nodes } = vault.getGraph();
  const nodeMap = new Map(nodes.map((n) => [n.id, n]));

  const injectedEnv = Object.assign({}, process.env);
  const secretsToScrub = [];
  const injectedVarNames = [];

  for (const nid of ids) {
    const meta = nodeMap.get(nid);
    if (!meta) throw new Error(`NODE_NOT_FOUND:${nid}`);
    const sec = vault.revealSecretForBroker(nid, {
      agentId: agentId || 'mcp_agent',
      action: 'exec_with_env',
      domainOrCmd: cmd.slice(0, 80),
      decision: 'approved_policy',
    });
    if (!sec) continue;

    const varBase = (meta.envVar || meta.title.replace(/[^a-zA-Z0-9]/g, '_').toUpperCase() || 'KEYGRAPH_SECRET');
    if (sec.apiKey) {
      injectedEnv[varBase] = sec.apiKey;
      injectedVarNames.push(varBase);
      secretsToScrub.push(sec.apiKey);
    }
    if (sec.password) {
      const pwVar = meta.envVar ? `${varBase}_PASSWORD` : `${varBase}_PASS`;
      injectedEnv[pwVar] = sec.password;
      injectedVarNames.push(pwVar);
      secretsToScrub.push(sec.password);
    }
    if (sec.username) {
      injectedEnv[`${varBase}_USER`] = sec.username;
    }
  }

  let stdout = '';
  let stderr = '';
  let exitCode = 0;

  try {
    stdout = execSync(cmd, {
      cwd: cwd || process.cwd(),
      env: injectedEnv,
      timeout: Math.min(30000, Number(timeoutMs) || 10000),
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  } catch (err) {
    exitCode = typeof err.status === 'number' ? err.status : 1;
    stdout = err.stdout ? String(err.stdout) : '';
    stderr = err.stderr ? String(err.stderr) : String(err.message || err);
  }

  return {
    ok: exitCode === 0,
    exitCode,
    injectedVars: injectedVarNames,
    stdout: redactOutput(stdout, secretsToScrub),
    stderr: redactOutput(stderr, secretsToScrub),
    securityNote: '所有注入机密已由 KeyGraph Local Broker 强制扫描脱敏，明文不会暴露至大模型上下文。',
  };
}

module.exports = { execWithEnv, redactOutput, isDomainAllowed, BrowserFillBroker };
