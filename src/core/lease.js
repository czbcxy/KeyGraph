// KeyGraph（灵钥）· 外部 AI 凭证借用租约管理器（自定义有效时长 + 最大可用次数 + 一键收回）
const crypto = require('crypto');

class AiLeaseManager {
  constructor() {
    this.leases = new Map(); // id -> lease
  }

  _gc() {
    const now = Date.now();
    for (const lease of this.leases.values()) {
      if (lease.status === 'active') {
        if (now > lease.expiresAt) lease.status = 'expired';
        else if (lease.remainingUses <= 0) lease.status = 'exhausted';
      }
    }
  }

  // 创建一条限时、限次的外部 AI 授权租约
  createLease(vault, { agentName, nodeIds, durationMinutes, maxUses, scope }) {
    this._gc();
    const mins = Math.max(1, Math.min(1440 * 7, Math.floor(Number(durationMinutes) || 15)));
    const uses = Math.max(1, Math.min(100, Math.floor(Number(maxUses) || 3)));
    const allowedScope = ['graph_only', 'blind_fill', 'secret_lease'].includes(scope) ? scope : 'blind_fill';
    const token = `kgl_${crypto.randomBytes(12).toString('hex')}`;
    const id = `lse_${crypto.randomBytes(5).toString('hex')}`;
    const now = Date.now();

    const lease = {
      id,
      token,
      agentName: String(agentName || '外部 AI').trim(),
      nodeIds: Array.isArray(nodeIds) ? nodeIds : [], // 空数组表示全部节点
      scope: allowedScope,
      durationMinutes: mins,
      maxUses: uses,
      remainingUses: uses,
      createdAt: now,
      expiresAt: now + mins * 60 * 1000,
      status: 'active',
    };
    this.leases.set(id, lease);

    if (vault && vault.isUnlocked()) {
      vault.appendAudit({
        agentId: lease.agentName,
        action: 'grant_ai_lease',
        domainOrCmd: `${allowedScope} · ${mins}分钟 / ${uses}次`,
        decision: 'approved_human',
      });
      vault._persist();
    }
    return lease;
  }

  listLeases() {
    this._gc();
    const now = Date.now();
    return Array.from(this.leases.values())
      .sort((a, b) => b.createdAt - a.createdAt)
      .map((l) => Object.assign({}, l, {
        remainingMinutes: Math.max(0, Math.ceil((l.expiresAt - now) / 60000)),
      }));
  }

  revokeLease(vault, leaseId) {
    const l = this.leases.get(leaseId);
    if (!l) return false;
    l.status = 'revoked';
    l.remainingUses = 0;
    if (vault && vault.isUnlocked()) {
      vault.appendAudit({ agentId: l.agentName, action: 'revoke_ai_lease', domainOrCmd: l.id, decision: 'revoked_human' });
      vault._persist();
    }
    return true;
  }

  // 外部 AI 凭租约 Token 消费一次访问（严格校验：未吊销 + 未过期 + 剩余次数 > 0 + 节点在白名单内）
  consumeLease(vault, { leaseToken, nodeId, requestedScope }) {
    this._gc();
    if (!vault || !vault.isUnlocked()) throw new Error('VAULT_LOCKED');
    const lease = Array.from(this.leases.values()).find((l) => l.token === leaseToken);
    if (!lease) throw new Error('LEASE_NOT_FOUND');
    if (lease.status === 'revoked') throw new Error('LEASE_REVOKED');
    if (lease.status === 'expired' || Date.now() > lease.expiresAt) {
      lease.status = 'expired';
      throw new Error('LEASE_EXPIRED');
    }
    if (lease.remainingUses <= 0) {
      lease.status = 'exhausted';
      throw new Error('LEASE_USES_EXHAUSTED');
    }
    if (lease.nodeIds.length > 0 && nodeId && !lease.nodeIds.includes(nodeId)) {
      throw new Error('NODE_NOT_IN_LEASE_SCOPE');
    }
    if (requestedScope === 'secret_lease' && lease.scope !== 'secret_lease') {
      throw new Error('LEASE_SCOPE_DENIED: 当前授权仅允许脱敏查询或盲填，禁止读取明文');
    }

    lease.remainingUses--;
    if (lease.remainingUses <= 0) lease.status = 'exhausted';

    let payload = null;
    if (requestedScope === 'secret_lease' && nodeId) {
      payload = vault.revealSecretForBroker(nodeId, {
        agentId: `${lease.agentName}(lease:${lease.id})`,
        action: 'consume_secret_lease',
        domainOrCmd: `剩余 ${lease.remainingUses}/${lease.maxUses} 次`,
        decision: 'approved_lease',
      });
    } else {
      const { nodes } = vault.getGraph();
      payload = nodeId ? nodes.find((n) => n.id === nodeId) : nodes;
      vault.appendAudit({
        agentId: `${lease.agentName}(lease:${lease.id})`,
        action: 'consume_graph_lease',
        targetNodeId: nodeId || null,
        domainOrCmd: `剩余 ${lease.remainingUses}/${lease.maxUses} 次`,
        decision: 'approved_lease',
      });
    }
    vault._persist();

    return {
      ok: true,
      leaseId: lease.id,
      scope: lease.scope,
      remainingUses: lease.remainingUses,
      expiresAt: lease.expiresAt,
      data: payload,
    };
  }
}

module.exports = { AiLeaseManager };
