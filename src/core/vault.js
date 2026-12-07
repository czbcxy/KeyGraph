// KeyGraph（灵钥）· 身份关系图谱引擎 + 本地加密金库存取 + 自然语言草稿解析
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const {
  generateSecretKey,
  encryptAESGCM,
  decryptAESGCM,
  createKeyEnvelope,
  wrapKeysEnvelope,
  unlockKeyEnvelope,
  passwordFingerprint,
} = require('./crypto');
const { resolveSiteTitle, lookupFriendlySiteName, isRawOrGenericTitle } = require('./site-names');

const NODE_KINDS = ['identity', 'account', 'secret', 'payment', 'mfa', 'device', 'agent'];
const EDGE_RELATIONS = [
  'BINDS_PHONE',
  'BINDS_EMAIL',
  'OAUTH_LOGIN_VIA',
  'BILLING_BY',
  'SUB_ACCOUNT_OF',
  'PROTECTED_BY',
];

const RELATION_LABELS = {
  BINDS_PHONE: '绑定手机',
  BINDS_EMAIL: '绑定/找回邮箱',
  OAUTH_LOGIN_VIA: '第三方一键登录',
  BILLING_BY: '代扣/支付关联',
  SUB_ACCOUNT_OF: '归属主账号',
  PROTECTED_BY: '2FA/恢复保护',
};

function newId(prefix) {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function maskIdentifier(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (/^1\d{10}$/.test(s)) return `${s.slice(0, 3)}****${s.slice(-4)}`;
  if (s.includes('@')) {
    const [u, d] = s.split('@');
    const head = u.length <= 2 ? u[0] : u.slice(0, 2);
    return `${head}***@${d}`;
  }
  if (s.length > 8) return `${s.slice(0, 3)}***${s.slice(-3)}`;
  return s;
}

function normalizeBlockPattern(raw) {
  if (!raw) return '';
  let s = String(raw).trim().toLowerCase();
  if (!s) return '';
  s = s.replace(/^[a-z]+:\/\//i, '').replace(/^www\./i, '');
  const slashIdx = s.indexOf('/');
  if (slashIdx > 0) s = s.slice(0, slashIdx);
  const qIdx = s.indexOf('?');
  if (qIdx > 0) s = s.slice(0, qIdx);
  return s.trim();
}

function tryDecrypt(key, enc, fallback = null) {
  if (!enc) return fallback;
  try {
    return decryptAESGCM(key, enc);
  } catch (e) {
    return fallback;
  }
}

class KeyGraphVault {
  constructor(vaultPath) {
    this.vaultPath = vaultPath;
    this.keys = null; // { graphKey, secretKey }
    this.recoveryKey = ''; // 解锁态内存保留恢复码，仅用于本地近场配对向手机下发恢复码
    this.masterPassword = ''; // 解锁态内存保留主密码，仅用于在三端同步对齐密钥后重封本地信封
    this.raw = null;  // 磁盘 JSON（全密文存储）
  }

  exists() {
    return fs.existsSync(this.vaultPath);
  }

  isUnlocked() {
    return !!this.keys && !!this.raw;
  }

  initVault(masterPassword, customSecretKey) {
    const secretKey = customSecretKey !== undefined ? String(customSecretKey) : generateSecretKey();
    const { envelope, keys } = createKeyEnvelope(masterPassword, secretKey);
    this.keys = keys;
    this.masterPassword = String(masterPassword || '');
    this.recoveryKey = String(secretKey || '').trim().toUpperCase();
    this.raw = {
      schemaVersion: 1,
      createdAt: Date.now(),
      updatedAt: Date.now(),
      envelope,
      nodes: [],
      edges: [],
      drafts: [],
      auditLogs: [],
    };
    this._persist();
    return { secretKey };
  }

  unlock(masterPassword, secretKey) {
    if (!this.exists()) throw new Error('VAULT_NOT_FOUND');
    const raw = JSON.parse(fs.readFileSync(this.vaultPath, 'utf8'));
    try {
      const keys = unlockKeyEnvelope(raw.envelope, masterPassword, secretKey);
      this.raw = raw;
      this.keys = keys;
      this.masterPassword = String(masterPassword || '');
      this.recoveryKey = String(secretKey || '').trim().toUpperCase();
      this.enrichExistingSiteTitles();
      return true;
    } catch (e) {
      throw new Error('INVALID_CREDENTIALS');
    }
  }

  lock() {
    this.keys = null;
    this.masterPassword = '';
    this.recoveryKey = '';
  }

  adoptVaultKeys(newGraphKey, newSecretKey) {
    this._requireUnlocked();
    if (!Buffer.isBuffer(newGraphKey) || !Buffer.isBuffer(newSecretKey)) return false;
    if (this.keys.graphKey.equals(newGraphKey) && this.keys.secretKey.equals(newSecretKey)) return false;
    for (const rec of (this.raw.nodes || [])) {
      if (rec.graphMetaEnc) {
        const meta = tryDecrypt(this.keys.graphKey, rec.graphMetaEnc);
        if (meta) rec.graphMetaEnc = encryptAESGCM(newGraphKey, meta);
      }
      if (rec.secretBlobEnc) {
        const sec = tryDecrypt(this.keys.secretKey, rec.secretBlobEnc);
        if (sec) rec.secretBlobEnc = encryptAESGCM(newSecretKey, sec);
      }
    }
    for (const e of (this.raw.edges || [])) {
      if (e.metaEnc) {
        const meta = tryDecrypt(this.keys.graphKey, e.metaEnc);
        if (meta) e.metaEnc = encryptAESGCM(newGraphKey, meta);
      }
    }
    this.keys = { graphKey: newGraphKey, secretKey: newSecretKey };
    if (this.masterPassword) {
      this.raw.envelope = wrapKeysEnvelope(this.masterPassword, this.recoveryKey || '', newGraphKey, newSecretKey);
    }
    this._persist();
    return true;
  }

  // 自动将历史裸域名记录（如 www.bilibili.com / www.amazon.cn）补全为易懂的中文网站名
  enrichExistingSiteTitles() {
    if (!this.isUnlocked()) return 0;
    let updated = 0;
    for (const rec of this.raw.nodes || []) {
      if (rec.deleted) continue;
      try {
        const meta = decryptAESGCM(this.keys.graphKey, rec.graphMetaEnc);
        if (!isRawOrGenericTitle(meta.title, meta.domain)) continue;
        const friendly = lookupFriendlySiteName(meta.domain || meta.title);
        if (friendly && friendly !== meta.title) {
          meta.title = friendly;
          rec.graphMetaEnc = encryptAESGCM(this.keys.graphKey, meta);
          updated++;
        }
      } catch (e) {}
    }
    if (updated > 0) this._persist();
    return updated;
  }

  _requireUnlocked() {
    if (!this.isUnlocked()) throw new Error('VAULT_LOCKED');
  }

  _persist() {
    fs.mkdirSync(path.dirname(this.vaultPath), { recursive: true });
    this.raw.updatedAt = Date.now();
    fs.writeFileSync(this.vaultPath, JSON.stringify(this.raw, null, 2), 'utf8');
  }

  // ==================== 节点与边 CRUD ====================

  addNode({ kind, title, subType, identifierHint, domain, loginMethod, envVar, tags, notes, hasPhone, has2FA, secret, allowBlocked, source, sourceDetail }) {
    this._requireUnlocked();
    if (!allowBlocked && this.isDomainBlocked(domain, title)) {
      throw new Error('该网址已在屏蔽名单中，已自动拦截不予加入');
    }
    const safeKind = NODE_KINDS.includes(kind) ? kind : 'account';
    const id = newId(safeKind.slice(0, 3));

    const pwHash = secret && secret.password ? passwordFingerprint(this.keys.graphKey, secret.password) : '';
    const resolvedTitle = safeKind === 'account' || domain
      ? resolveSiteTitle(domain || title, title)
      : String(title || '未命名节点').trim();
    const graphMeta = {
      title: resolvedTitle,
      subType: String(subType || '').trim(),
      identifierHint: maskIdentifier(identifierHint || (secret && secret.username) || ''),
      domain: String(domain || '').trim().toLowerCase(),
      loginMethod: String(loginMethod || 'password').trim(),
      envVar: String(envVar || '').trim(),
      tags: Array.isArray(tags) ? tags.map(String) : [],
      notes: String(notes || '').trim(),
      hasPhone: !!hasPhone,
      has2FA: !!has2FA,
      source: String(source || 'manual'),
      sourceDetail: String(sourceDetail || ''),
      lastSource: String(source || 'manual'),
      lastSourceDetail: String(sourceDetail || ''),
      lastSourceAt: Date.now(),
      pwHash,
      hasTotp: !!(secret && secret.totpSeed),
      hasSecret: !!(secret && (secret.password || secret.apiKey || secret.recoveryCodes || secret.totpSeed)),
    };

    const record = {
      id,
      kind: safeKind,
      graphMetaEnc: encryptAESGCM(this.keys.graphKey, graphMeta),
      secretBlobEnc: secret ? encryptAESGCM(this.keys.secretKey, secret) : null,
      createdAt: Date.now(),
      updatedAt: Date.now(),
      deleted: false,
    };

    this.raw.nodes.push(record);
    this._persist();
    return Object.assign({ id, kind: safeKind }, graphMeta);
  }

  _ensureIdentityForAccount(accountNodeId, rawUser) {
    const u = String(rawUser || '').trim();
    if (!u || u.includes('***')) return;
    const isEmail = u.includes('@');
    const isPhone = /^1\d{10}$/.test(u);
    if (!isEmail && !isPhone) return;

    const uLow = u.toLowerCase();
    const maskedLow = maskIdentifier(u).toLowerCase();
    let identityId = null;

    for (const rec of this.raw.nodes) {
      if (rec.deleted || rec.kind !== 'identity') continue;
      const meta = tryDecrypt(this.keys.graphKey, rec.graphMetaEnc);
      if (!meta) continue;
      let secUser = '';
      if (rec.secretBlobEnc) {
        const sec = tryDecrypt(this.keys.secretKey, rec.secretBlobEnc);
        secUser = String((sec && sec.username) || '').trim().toLowerCase();
      }
      const hintLow = String(meta.identifierHint || '').trim().toLowerCase();
      if (secUser === uLow || hintLow === uLow || hintLow === maskedLow) {
        identityId = rec.id;
        break;
      }
    }

    if (!identityId) {
      const title = isPhone ? `手机号 (${u.slice(-4)})` : `邮箱 (${u.split('@')[1]})`;
      const created = this.addNode({
        kind: 'identity',
        subType: isPhone ? 'phone' : 'email',
        title,
        identifierHint: u,
        tags: ['自动归类'],
        notes: '收录账号时自动归类',
        hasPhone: isPhone,
        secret: { username: u },
      });
      identityId = created.id;
    }

    const existsEdge = this.raw.edges.some((e) => !e.deleted && ((e.srcId === accountNodeId && e.dstId === identityId) || (e.srcId === identityId && e.dstId === accountNodeId)));
    if (!existsEdge) {
      this.addEdge({
        srcId: accountNodeId,
        dstId: identityId,
        relation: isPhone ? 'BINDS_PHONE' : 'BINDS_EMAIL',
        note: '收录自动归类',
      });
    }
  }

  batchCategorize(nodeIds, category) {
    this._requireUnlocked();
    const ids = new Set(Array.isArray(nodeIds) ? nodeIds : []);
    let count = 0;
    for (const rec of this.raw.nodes) {
      if (rec.deleted || !ids.has(rec.id)) continue;
      const meta = decryptAESGCM(this.keys.graphKey, rec.graphMetaEnc);
      meta.category = String(category || 'other');
      rec.graphMetaEnc = encryptAESGCM(this.keys.graphKey, meta);
      rec.updatedAt = Date.now();
      count++;
    }
    this.appendAudit({ agentId: 'ai_cleaner', action: 'batch_categorize', domainOrCmd: `${count}条 -> ${category}`, decision: 'approved_human' });
    this._persist();
    return { updated: count, category };
  }

  batchDelete(nodeIds) {
    this._requireUnlocked();
    const ids = new Set(Array.isArray(nodeIds) ? nodeIds : []);
    const deletedIds = [];
    for (const rec of this.raw.nodes) {
      if (rec.deleted || !ids.has(rec.id)) continue;
      rec.deleted = true;
      rec.updatedAt = Date.now();
      deletedIds.push(rec.id);
    }
    for (const e of this.raw.edges) {
      if (!e.deleted && (ids.has(e.srcId) || ids.has(e.dstId))) {
        e.deleted = true;
        e.updatedAt = Date.now();
      }
    }
    this.appendAudit({ agentId: 'ai_cleaner', action: 'batch_clean_delete', domainOrCmd: `清理 ${deletedIds.length} 条记录`, decision: 'approved_human' });
    this._persist();
    return { deletedCount: deletedIds.length, deletedIds };
  }

  batchRestore(nodeIds) {
    this._requireUnlocked();
    const ids = new Set(Array.isArray(nodeIds) ? nodeIds : []);
    let restored = 0;
    for (const rec of this.raw.nodes) {
      if (rec.deleted && ids.has(rec.id)) {
        rec.deleted = false;
        rec.updatedAt = Date.now();
        restored++;
      }
    }
    const aliveIds = new Set(this.raw.nodes.filter((n) => !n.deleted).map((n) => n.id));
    for (const e of this.raw.edges) {
      if (e.deleted && aliveIds.has(e.srcId) && aliveIds.has(e.dstId) && (ids.has(e.srcId) || ids.has(e.dstId))) {
        e.deleted = false;
        e.updatedAt = Date.now();
      }
    }
    this.appendAudit({ agentId: 'ai_cleaner', action: 'batch_clean_undo', domainOrCmd: `撤销恢复 ${restored} 条`, decision: 'approved_human' });
    this._persist();
    return { restored };
  }

  // 智能增量合并：多次输入同一账号的碎片信息时自动补全字段、合并机密、追加备注不覆盖旧值
  mergeNode(nodeId, { identifierHint, domain, loginMethod, hasPhone, has2FA, notesAppend, secretPatch, source, sourceDetail }) {
    this._requireUnlocked();
    const rec = this.raw.nodes.find((x) => x.id === nodeId && !x.deleted);
    if (!rec) throw new Error('NODE_NOT_FOUND');

    const meta = decryptAESGCM(this.keys.graphKey, rec.graphMetaEnc);
    const oldSecret = rec.secretBlobEnc ? decryptAESGCM(this.keys.secretKey, rec.secretBlobEnc) : {};

    if (identifierHint && !meta.identifierHint) meta.identifierHint = maskIdentifier(identifierHint);
    if (domain && !meta.domain) meta.domain = String(domain).trim().toLowerCase();
    if (isRawOrGenericTitle(meta.title, meta.domain)) {
      const better = resolveSiteTitle(meta.domain || meta.title, meta.title);
      if (better && better !== meta.title) meta.title = better;
    }
    if (source) {
      meta.lastSource = String(source);
      if (sourceDetail) meta.lastSourceDetail = String(sourceDetail);
      meta.lastSourceAt = Date.now();
    }
    if (loginMethod) meta.loginMethod = loginMethod;
    if (typeof hasPhone === 'boolean') meta.hasPhone = hasPhone;
    if (typeof has2FA === 'boolean') meta.has2FA = has2FA;
    if (notesAppend && (!meta.notes || !meta.notes.includes(notesAppend))) {
      meta.notes = meta.notes ? `${meta.notes}；${notesAppend}` : notesAppend;
    }

    let nextSecret = oldSecret;
    if (secretPatch && typeof secretPatch === 'object') {
      nextSecret = Object.assign({}, oldSecret, secretPatch);
      if (nextSecret.password) meta.pwHash = passwordFingerprint(this.keys.graphKey, nextSecret.password);
      meta.hasTotp = !!nextSecret.totpSeed;
      meta.hasSecret = !!(nextSecret.password || nextSecret.apiKey || nextSecret.recoveryCodes || nextSecret.totpSeed);
      rec.secretBlobEnc = encryptAESGCM(this.keys.secretKey, nextSecret);
    }

    rec.graphMetaEnc = encryptAESGCM(this.keys.graphKey, meta);
    rec.updatedAt = Date.now();
    this._persist();
    return Object.assign({ id: rec.id, kind: rec.kind }, meta);
  }

  // 加密存储/读取内置 AI 模型配置（API Key 同样受 SecretKey AES-256-GCM 保护）
  getAiConfig(maskKey) {
    this._requireUnlocked();
    if (!this.raw.aiConfigEnc) {
      return { enabled: false, provider: 'deepseek', baseUrl: 'https://api.deepseek.com/v1', model: 'deepseek-chat', apiKey: '', hasKey: false };
    }
    const cfg = decryptAESGCM(this.keys.secretKey, this.raw.aiConfigEnc);
    if (maskKey) {
      const k = cfg.apiKey || '';
      return Object.assign({}, cfg, {
        apiKey: k ? `${k.slice(0, 5)}***${k.slice(-4)}` : '',
        hasKey: !!k,
      });
    }
    return cfg;
  }

  saveAiConfig({ enabled, provider, baseUrl, model, apiKey }) {
    this._requireUnlocked();
    const prev = this.getAiConfig(false);
    const keepKey = !apiKey || String(apiKey).includes('***');
    const next = {
      enabled: typeof enabled === 'boolean' ? enabled : prev.enabled,
      provider: String(provider || prev.provider || 'deepseek'),
      baseUrl: String(baseUrl || prev.baseUrl || '').trim(),
      model: String(model || prev.model || '').trim(),
      apiKey: keepKey ? prev.apiKey : String(apiKey).trim(),
    };
    this.raw.aiConfigEnc = encryptAESGCM(this.keys.secretKey, next);
    this.appendAudit({ agentId: 'human_console', action: 'update_ai_config', domainOrCmd: `${next.provider}/${next.model}`, decision: 'approved_human' });
    this._persist();
    return this.getAiConfig(true);
  }

  // ==================== 按账号反查：某个邮箱/手机号/用户名在哪些网站使用 ====================

  findNodesByAccount(query) {
    this._requireUnlocked();
    const q = String(query || '').trim().toLowerCase();
    if (!q) return { query: '', matches: [] };
    const matches = [];
    for (const rec of this.raw.nodes) {
      if (rec.deleted) continue;
      const meta = decryptAESGCM(this.keys.graphKey, rec.graphMetaEnc);
      if (rec.kind === 'identity' && Array.isArray(meta.tags) && meta.tags.includes('自动归类')) continue;
      let username = '';
      let hit = false;
      if (rec.secretBlobEnc) {
        try {
          const sec = decryptAESGCM(this.keys.secretKey, rec.secretBlobEnc);
          username = String(sec.username || sec.email || sec.phone || '');
          if (username.toLowerCase().includes(q)) hit = true;
        } catch (e) {}
      }
      // 手机号/尾号等只存脱敏信息时，退回匹配脱敏标识、标题、域名与备注
      if (!hit && meta.identifierHint && String(meta.identifierHint).toLowerCase().includes(q)) hit = true;
      if (!hit && meta.title && String(meta.title).toLowerCase().includes(q)) hit = true;
      if (!hit && meta.domain && String(meta.domain).toLowerCase().includes(q)) hit = true;
      if (!hit && meta.notes && String(meta.notes).toLowerCase().includes(q)) hit = true;
      if (!hit) continue;
      matches.push({
        id: rec.id,
        kind: rec.kind,
        title: meta.title,
        domain: meta.domain || '',
        identifierHint: meta.identifierHint || '',
        username,
      });
    }
    // 同账号的邮箱身份节点放最前，其余按标题排序
    matches.sort((a, b) => (a.kind === 'identity' ? -1 : 0) - (b.kind === 'identity' ? -1 : 0) || a.title.localeCompare(b.title));
    return { query: String(query).trim(), matches };
  }

  updateNodeNotes(nodeId, notes) {
    this._requireUnlocked();
    const rec = this.raw.nodes.find((x) => x.id === nodeId && !x.deleted);
    if (!rec) throw new Error('NODE_NOT_FOUND');
    const meta = decryptAESGCM(this.keys.graphKey, rec.graphMetaEnc);
    meta.notes = String(notes || '').trim();
    rec.graphMetaEnc = encryptAESGCM(this.keys.graphKey, meta);
    rec.updatedAt = Date.now();
    this._persist();
    return { ok: true, id: nodeId, notes: meta.notes };
  }

  deleteNode(nodeId) {
    this._requireUnlocked();
    const n = this.raw.nodes.find((x) => x.id === nodeId && !x.deleted);
    if (!n) return false;
    n.deleted = true;
    n.updatedAt = Date.now();
    for (const e of this.raw.edges) {
      if (e.srcId === nodeId || e.dstId === nodeId) {
        e.deleted = true;
        e.updatedAt = Date.now();
      }
    }
    this._persist();
    return true;
  }

  // ==================== 屏蔽网址黑名单（加密持久化，永久拒绝再次导入/采集） ====================

  getBlacklist() {
    this._requireUnlocked();
    if (!this.raw.blacklistEnc) return [];
    try {
      const list = decryptAESGCM(this.keys.graphKey, this.raw.blacklistEnc);
      return Array.isArray(list) ? list : [];
    } catch (e) {
      return [];
    }
  }

  isDomainBlocked(domainOrUrl, titleFallback = '') {
    this._requireUnlocked();
    const list = this.getBlacklist();
    if (!list.length) return false;
    const dom = normalizeBlockPattern(domainOrUrl);
    const ttl = normalizeBlockPattern(titleFallback);
    for (const item of list) {
      const p = normalizeBlockPattern(item.pattern);
      if (!p) continue;
      for (const target of [dom, ttl]) {
        if (!target) continue;
        if (target === p) return true;
        if (target.endsWith('.' + p)) return true;
        if (target.startsWith(p + ':')) return true;
        if (p.startsWith(':') && target.endsWith(p)) return true;
        if (p.endsWith('.') && target.startsWith(p)) return true;
        if (p.includes('*')) {
          const esc = p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
          if (new RegExp('^' + esc + '$', 'i').test(target)) return true;
        }
        if (p.length >= 4 && target.includes(p)) return true;
      }
    }
    return false;
  }

  addBlacklist(patterns, { purgeExisting = true, note = '' } = {}) {
    this._requireUnlocked();
    const rawArr = Array.isArray(patterns) ? patterns : [patterns];
    const current = this.getBlacklist();
    const existingSet = new Set(current.map((x) => normalizeBlockPattern(x.pattern)));
    const added = [];
    for (const r of rawArr) {
      const norm = normalizeBlockPattern(r);
      if (!norm || existingSet.has(norm)) continue;
      existingSet.add(norm);
      const entry = { pattern: norm, note: String(note || '').trim(), createdAt: Date.now() };
      current.unshift(entry);
      added.push(norm);
    }
    this.raw.blacklistEnc = encryptAESGCM(this.keys.graphKey, current);

    let purgedIds = [];
    if (purgeExisting && current.length > 0) {
      const toDelete = [];
      for (const rec of this.raw.nodes) {
        if (rec.deleted) continue;
        const meta = decryptAESGCM(this.keys.graphKey, rec.graphMetaEnc);
        if (this.isDomainBlocked(meta.domain, meta.title)) {
          toDelete.push(rec.id);
        }
      }
      if (toDelete.length > 0) {
        const delOut = this.batchDelete(toDelete);
        purgedIds = delOut.deletedIds;
      } else {
        this._persist();
      }
    } else {
      this._persist();
    }
    this.appendAudit({
      agentId: 'human_console',
      action: 'blacklist_add',
      domainOrCmd: added.join(', ') || '已存在规则',
      decision: 'approved_human',
    });
    return { added, totalBlocked: current.length, purgedCount: purgedIds.length, purgedIds, blacklist: current };
  }

  removeBlacklist(pattern) {
    this._requireUnlocked();
    const norm = normalizeBlockPattern(pattern);
    const current = this.getBlacklist();
    const next = current.filter((x) => normalizeBlockPattern(x.pattern) !== norm);
    this.raw.blacklistEnc = encryptAESGCM(this.keys.graphKey, next);
    this.appendAudit({ agentId: 'human_console', action: 'blacklist_remove', domainOrCmd: norm, decision: 'approved_human' });
    this._persist();
    return { removed: current.length - next.length, blacklist: next };
  }

  addEdge({ srcId, dstId, relation, note }) {
    this._requireUnlocked();
    if (srcId === dstId) throw new Error('SELF_LOOP_NOT_ALLOWED');
    const rel = EDGE_RELATIONS.includes(relation) ? relation : 'OAUTH_LOGIN_VIA';
    const dup = this.raw.edges.find((e) => !e.deleted && e.srcId === srcId && e.dstId === dstId && e.relation === rel);
    if (dup) return { id: dup.id, srcId, dstId, relation: rel, label: RELATION_LABELS[rel], note: note || '' };

    const id = newId('edg');
    const meta = { note: String(note || '').trim() };
    this.raw.edges.push({
      id,
      srcId,
      dstId,
      relation: rel,
      metaEnc: encryptAESGCM(this.keys.graphKey, meta),
      createdAt: Date.now(),
      updatedAt: Date.now(),
      deleted: false,
    });
    this._persist();
    return { id, srcId, dstId, relation: rel, label: RELATION_LABELS[rel], note: meta.note };
  }

  // 获取脱敏图谱（L0：AI 与前端星图共用，绝对不含任何明文密码！）
  getGraph({ unmask = false } = {}) {
    this._requireUnlocked();
    const nodes = [];
    const accKeyByNode = new Map();
    const byAccount = new Map();
    const byDomain = new Map();
    const GENERIC_USERS = new Set(['admin', 'root', 'user', 'test', 'guest', 'administrator']);

    for (const n of this.raw.nodes) {
      if (n.deleted) continue;
      const meta = tryDecrypt(this.keys.graphKey, n.graphMetaEnc);
      if (!meta) continue;
      let fullUsername = '';
      if (n.secretBlobEnc) {
        const sec = tryDecrypt(this.keys.secretKey, n.secretBlobEnc);
        fullUsername = String((sec && (sec.username || sec.email || sec.phone)) || '');
      }
      const resolvedUser = fullUsername || meta.identifierHint || '';
      const nodeObj = Object.assign(
        { id: n.id, kind: n.kind, createdAt: n.createdAt, updatedAt: n.updatedAt },
        meta,
        unmask ? { fullUsername: resolvedUser } : {}
      );
      nodes.push(nodeObj);

      // 按完整账号（邮箱 / 手机号 / 非通用用户名）建立跨域名自动关联索引
      const uNorm = resolvedUser.trim().toLowerCase();
      const isEmailOrPhone = uNorm.includes('@') || /^1\d{10}$/.test(uNorm);
      if (uNorm && !uNorm.includes('***') && (isEmailOrPhone || (uNorm.length >= 3 && !GENERIC_USERS.has(uNorm)))) {
        accKeyByNode.set(n.id, { key: uNorm, isEmail: uNorm.includes('@'), isPhone: /^1\d{10}$/.test(uNorm) });
        if (!byAccount.has(uNorm)) byAccount.set(uNorm, []);
        byAccount.get(uNorm).push(nodeObj);
      }

      const dNorm = String(meta.domain || '').toLowerCase().replace(/^www\./, '').trim();
      if (dNorm) {
        if (!byDomain.has(dNorm)) byDomain.set(dNorm, []);
        byDomain.get(dNorm).push(nodeObj);
      }
    }

    const aliveNodeIds = new Set(nodes.map((n) => n.id));
    const edges = [];
    const seenPairs = new Set();
    const pairKey = (a, b) => (a < b ? `${a}::${b}` : `${b}::${a}`);

    for (const e of this.raw.edges) {
      if (e.deleted) continue;
      if (!aliveNodeIds.has(e.srcId) || !aliveNodeIds.has(e.dstId)) continue;
      const meta = tryDecrypt(this.keys.graphKey, e.metaEnc, { note: '' });
      seenPairs.add(pairKey(e.srcId, e.dstId));
      edges.push({
        id: e.id,
        srcId: e.srcId,
        dstId: e.dstId,
        relation: e.relation,
        label: RELATION_LABELS[e.relation] || e.relation,
        note: meta.note || '',
      });
    }

    // 1) 同邮箱 / 同手机号 / 同账号名跨域名自动关联（优先挂接到 identity 邮箱/手机节点）
    for (const [uNorm, group] of byAccount.entries()) {
      if (group.length < 2) continue;
      const hub = group.find((x) => x.kind === 'identity') || group[0];
      const info = accKeyByNode.get(hub.id);
      const rel = info && info.isEmail ? 'BINDS_EMAIL' : (info && info.isPhone ? 'BINDS_PHONE' : 'SAME_ACCOUNT');
      const label = info && info.isEmail ? '同邮箱关联' : (info && info.isPhone ? '同手机关联' : '同账号名');
      for (const peer of group) {
        if (peer.id === hub.id) continue;
        const pk = pairKey(peer.id, hub.id);
        if (seenPairs.has(pk)) continue;
        seenPairs.add(pk);
        edges.push({
          id: `auto_acc_${peer.id}_${hub.id}`,
          srcId: peer.id,
          dstId: hub.id,
          relation: rel,
          label,
          note: `相同账号 ${uNorm}`,
          auto: true,
        });
      }
    }

    // 2) 同域名下多个不同账号自动串联
    for (const [dNorm, group] of byDomain.entries()) {
      if (group.length < 2) continue;
      const hub = group[0];
      for (let i = 1; i < group.length; i++) {
        const peer = group[i];
        const pk = pairKey(peer.id, hub.id);
        if (seenPairs.has(pk)) continue;
        seenPairs.add(pk);
        edges.push({
          id: `auto_dom_${peer.id}_${hub.id}`,
          srcId: peer.id,
          dstId: hub.id,
          relation: 'SAME_DOMAIN',
          label: '同域名账号',
          note: dNorm,
          auto: true,
        });
      }
    }

    return { nodes, edges };
  }

  // 仅限人类在本地 UI 主动点击查看，或 Local Broker 审批通过后瞬时解密（绝不直接给 LLM！）
  revealSecretForBroker(nodeId, auditMeta) {
    this._requireUnlocked();
    const n = this.raw.nodes.find((x) => x.id === nodeId && !x.deleted);
    if (!n || !n.secretBlobEnc) return null;
    const secret = tryDecrypt(this.keys.secretKey, n.secretBlobEnc);
    if (!secret) return null;
    this.appendAudit(Object.assign({ targetNodeId: nodeId }, auditMeta || { agentId: 'human_ui', action: 'reveal_secret', decision: 'approved_human' }));
    return secret;
  }

  // ==================== L0 图谱智能查询 & 影响面分析 ====================

  queryGraph(queryText) {
    const { nodes, edges } = this.getGraph();
    const q = String(queryText || '').trim().toLowerCase();
    const nodeMap = new Map(nodes.map((n) => [n.id, n]));

    const matched = !q
      ? nodes
      : nodes.filter((n) => {
          const hay = [n.title, n.subType, n.identifierHint, n.domain, n.loginMethod, n.envVar, n.notes, ...(n.tags || [])]
            .join(' ')
            .toLowerCase();
          return hay.includes(q);
        });

    const matchedIds = new Set(matched.map((n) => n.id));
    const relatedEdges = edges
      .filter((e) => matchedIds.has(e.srcId) || matchedIds.has(e.dstId))
      .map((e) => ({
        id: e.id,
        relation: e.relation,
        label: e.label,
        from: nodeMap.get(e.srcId) ? nodeMap.get(e.srcId).title : e.srcId,
        to: nodeMap.get(e.dstId) ? nodeMap.get(e.dstId).title : e.dstId,
        srcId: e.srcId,
        dstId: e.dstId,
        note: e.note,
      }));

    return { matchedNodes: matched, relatedEdges };
  }

  // 换号/换邮箱/主账号异常的“爆炸半径” BFS 影响面扫描
  blastRadius(rootNodeId) {
    const { nodes, edges } = this.getGraph();
    const nodeMap = new Map(nodes.map((n) => [n.id, n]));
    const root = nodeMap.get(rootNodeId);
    if (!root) return null;

    const visited = new Set([rootNodeId]);
    const queue = [{ id: rootNodeId, depth: 0, via: null }];
    const impacted = [];

    while (queue.length > 0) {
      const cur = queue.shift();
      for (const e of edges) {
        // 反向与正向依赖均纳入影响面（例如：某账号 BINDS_PHONE -> 手机号，或 OAUTH_LOGIN_VIA -> Apple ID）
        let neighbor = null;
        let direction = '';
        if (e.dstId === cur.id && !visited.has(e.srcId)) {
          neighbor = e.srcId;
          direction = `依赖此节点（${e.label}）`;
        } else if (e.srcId === cur.id && !visited.has(e.dstId)) {
          neighbor = e.dstId;
          direction = `关联至（${e.label}）`;
        }
        if (neighbor && nodeMap.has(neighbor)) {
          visited.add(neighbor);
          const nObj = nodeMap.get(neighbor);
          impacted.push({
            id: nObj.id,
            title: nObj.title,
            kind: nObj.kind,
            depth: cur.depth + 1,
            reason: direction,
            domain: nObj.domain,
          });
          queue.push({ id: neighbor, depth: cur.depth + 1, via: e.label });
        }
      }
    }

    return {
      root: { id: root.id, title: root.title, kind: root.kind, identifierHint: root.identifierHint },
      impactedCount: impacted.length,
      impacted,
    };
  }

  // 本地安全体检（密码复用、无手机绑定、未开 2FA）
  securityAudit() {
    const { nodes, edges } = this.getGraph();
    const pwGroups = {};
    const noPhone = [];
    const no2FA = [];

    const phoneBoundIds = new Set(edges.filter((e) => e.relation === 'BINDS_PHONE').map((e) => e.srcId));
    const mfaBoundIds = new Set(edges.filter((e) => e.relation === 'PROTECTED_BY').map((e) => e.srcId));

    for (const n of nodes) {
      if (n.pwHash) {
        if (!pwGroups[n.pwHash]) pwGroups[n.pwHash] = [];
        pwGroups[n.pwHash].push({ id: n.id, title: n.title, domain: n.domain });
      }
      if (n.kind === 'account' || (n.kind === 'identity' && n.subType !== 'phone')) {
        if (!n.hasPhone && !phoneBoundIds.has(n.id)) {
          noPhone.push({ id: n.id, title: n.title, kind: n.kind });
        }
        if (!n.has2FA && !mfaBoundIds.has(n.id)) {
          no2FA.push({ id: n.id, title: n.title, kind: n.kind });
        }
      }
    }

    const reusedPasswords = Object.values(pwGroups).filter((g) => g.length >= 2);
    const score = Math.max(
      20,
      100 - reusedPasswords.length * 18 - Math.min(25, noPhone.length * 4) - Math.min(25, no2FA.length * 4)
    );

    return {
      healthScore: score,
      totalNodes: nodes.length,
      totalEdges: edges.length,
      reusedPasswords,
      noPhone,
      no2FA,
    };
  }

  // ==================== L1 待确认草稿箱（AI 或语音随口记） ====================

  proposeDraft(agentId, rawText, structuredHint) {
    this._requireUnlocked();
    const parsed = structuredHint && structuredHint.title
      ? structuredHint
      : parseNaturalLanguageNote(rawText, this.getGraph().nodes);

    const draft = {
      id: newId('drf'),
      agentId: agentId || 'quick_voice',
      rawText: String(rawText || ''),
      proposed: parsed,
      status: 'pending',
      createdAt: Date.now(),
    };
    this.raw.drafts.push({
      id: draft.id,
      status: 'pending',
      createdAt: draft.createdAt,
      payloadEnc: encryptAESGCM(this.keys.graphKey, draft),
    });
    this.appendAudit({ agentId: draft.agentId, action: 'propose_record', domainOrCmd: parsed.title, decision: 'pending_review' });
    this._persist();
    return draft;
  }

  listDrafts() {
    this._requireUnlocked();
    return this.raw.drafts
      .filter((d) => d.status === 'pending')
      .map((d) => decryptAESGCM(this.keys.graphKey, d.payloadEnc));
  }

  resolveDraft(draftId, approve, overrideSecret) {
    this._requireUnlocked();
    const rec = this.raw.drafts.find((d) => d.id === draftId && d.status === 'pending');
    if (!rec) throw new Error('DRAFT_NOT_FOUND');
    const draft = decryptAESGCM(this.keys.graphKey, rec.payloadEnc);
    rec.status = approve ? 'approved' : 'rejected';

    let createdNode = null;
    if (approve) {
      const p = draft.proposed;
      createdNode = this.addNode({
        kind: p.kind || 'account',
        title: p.title,
        subType: p.subType,
        identifierHint: p.identifierHint,
        domain: p.domain,
        loginMethod: p.loginMethod,
        tags: p.tags,
        notes: p.notes || draft.rawText,
        hasPhone: p.hasPhone,
        has2FA: p.has2FA,
        secret: overrideSecret || p.secret || null,
      });
      for (const link of p.suggestedLinks || []) {
        try {
          this.addEdge({ srcId: createdNode.id, dstId: link.targetId, relation: link.relation, note: link.note });
        } catch (e) {}
      }
    }
    this.appendAudit({
      agentId: draft.agentId,
      action: 'resolve_draft',
      targetNodeId: createdNode ? createdNode.id : null,
      domainOrCmd: draft.proposed.title,
      decision: approve ? 'approved_human' : 'denied',
    });
    this._persist();
    return { approved: approve, createdNode };
  }

  // ==================== 审计日志 ====================

  appendAudit({ agentId, action, targetNodeId, domainOrCmd, decision }) {
    if (!this.raw) return;
    this.raw.auditLogs.unshift({
      id: newId('aud'),
      agentId: agentId || 'unknown',
      action: action || 'unknown',
      targetNodeId: targetNodeId || null,
      domainOrCmd: domainOrCmd || '',
      decision: decision || 'ok',
      createdAt: Date.now(),
    });
    if (this.raw.auditLogs.length > 200) this.raw.auditLogs.length = 200;
  }

  getAuditLogs(limit) {
    this._requireUnlocked();
    return this.raw.auditLogs.slice(0, limit || 50);
  }

  // 一键导入 Chrome / Safari / 1Password 导出的 CSV（自动聚合邮箱主身份并连线！）
  importCsv(csvText) {
    this._requireUnlocked();
    const lines = String(csvText || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length < 2) return { importedAccounts: 0, createdIdentities: 0, createdEdges: 0 };

    const parseRow = (line) => {
      const cols = [];
      let cur = '', inQ = false;
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (ch === '"') { inQ = !inQ; continue; }
        if (ch === ',' && !inQ) { cols.push(cur.trim()); cur = ''; continue; }
        cur += ch;
      }
      cols.push(cur.trim());
      return cols;
    };

    const header = parseRow(lines[0]).map((h) => h.toLowerCase());
    const idxName = header.findIndex((h) => h.includes('name') || h.includes('title'));
    const idxUrl = header.findIndex((h) => h.includes('url') || h.includes('website'));
    const idxUser = header.findIndex((h) => h.includes('user') || h.includes('login') || h.includes('email'));
    const idxPass = header.findIndex((h) => h.includes('pass'));

    const existing = this.getGraph().nodes;
    const emailNodeByHint = new Map();
    for (const n of existing) {
      if (n.kind === 'identity' && n.subType === 'email' && n.identifierHint) {
        emailNodeByHint.set(n.identifierHint.toLowerCase(), n.id);
      }
    }

    let importedAccounts = 0;
    let createdIdentities = 0;
    let createdEdges = 0;

    for (let i = 1; i < lines.length; i++) {
      const cols = parseRow(lines[i]);
      const rawUrl = idxUrl >= 0 ? cols[idxUrl] : '';
      const user = idxUser >= 0 ? cols[idxUser] : '';
      const pass = idxPass >= 0 ? cols[idxPass] : '';
      let domain = '';
      try { domain = rawUrl ? new URL(rawUrl.startsWith('http') ? rawUrl : `https://${rawUrl}`).hostname.toLowerCase() : ''; } catch (e) {}
      const title = (idxName >= 0 && cols[idxName]) || domain || `导入账号 #${i}`;
      if (!title && !user) continue;

      const acc = this.addNode({
        kind: 'account',
        subType: 'website',
        title,
        identifierHint: user,
        domain,
        loginMethod: 'password',
        tags: ['CSV导入'],
        notes: rawUrl ? `来自 CSV 导入 (${rawUrl})` : '来自 CSV 导入',
        hasPhone: false,
        has2FA: false,
        secret: { username: user, password: pass },
      });
      importedAccounts++;

      // 若用户名是邮箱，自动匹配或创建邮箱主身份节点并建立 BINDS_EMAIL 关系边
      if (user && user.includes('@')) {
        const hint = maskIdentifier(user).toLowerCase();
        let emailId = emailNodeByHint.get(hint);
        if (!emailId) {
          const idNode = this.addNode({
            kind: 'identity',
            subType: 'email',
            title: `邮箱 (${user.split('@')[1]})`,
            identifierHint: user,
            tags: ['CSV聚合'],
            notes: '导入 CSV 时自动聚合的主邮箱节点',
            secret: { username: user },
          });
          emailId = idNode.id;
          emailNodeByHint.set(hint, emailId);
          createdIdentities++;
        }
        this.addEdge({ srcId: acc.id, dstId: emailId, relation: 'BINDS_EMAIL', note: 'CSV 自动聚类关联' });
        createdEdges++;
      }
    }

    this.appendAudit({ agentId: 'human_console', action: 'import_csv', domainOrCmd: `${importedAccounts} accounts`, decision: 'approved_human' });
    this._persist();
    return { importedAccounts, createdIdentities, createdEdges };
  }
}

// 轻量本地自然语言解析器（无需外发云端大模型，直接从中文口述提取节点与关系边！）
function parseNaturalLanguageNote(text, existingNodes) {
  const s = String(text || '').trim();
  const emailMatch = s.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
  const phoneMatch = s.match(/1[3-9]\d{9}/);
  const tailPhoneMatch = s.match(/尾号\s*(\d{4})/);
  const domainMatch = s.match(/(?:https?:\/\/)?([a-zA-Z0-9-]+\.(?:com|cn|io|dev|net|org|ai|app))/i);

  let kind = 'account';
  let subType = 'website';
  if (/api\s*key|token|ssh|密钥|数据库/i.test(s)) { kind = 'secret'; subType = 'api_key'; }
  else if (/apple\s*id|icloud|微信|google|手机号|邮箱/i.test(s) && !/注册了|登录/.test(s)) { kind = 'identity'; subType = 'primary'; }

  let loginMethod = 'password';
  if (/apple\s*(?:id)?(?:一键)?登录|用\s*apple/i.test(s)) loginMethod = 'oauth_apple';
  else if (/微信扫码|微信登录/.test(s)) loginMethod = 'oauth_wechat';
  else if (/github\s*登录/i.test(s)) loginMethod = 'oauth_github';
  else if (/google\s*登录/i.test(s)) loginMethod = 'oauth_google';

  const hasPhone = !(/没绑手机|没有绑定手机|未绑手机/.test(s)) && (!!phoneMatch || !!tailPhoneMatch || /绑了手机|绑定了手机/.test(s));
  const has2FA = !(/没开\s*2fa|未开双重/.test(s)) && (/2fa|双重验证|totp/i.test(s));

  // 提取服务名
  let title = '新账号记录';
  const regMatch = s.match(/(?:注册了|开了|新增|记一下|登录)\s*([^\s，,。；;]{2,18})/);
  if (regMatch) title = regMatch[1].replace(/账号|账户|的$/, '');
  else if (domainMatch) title = domainMatch[1];
  else title = s.slice(0, 14);

  // 自动匹配图谱中已有身份节点，生成建议连线
  const suggestedLinks = [];
  for (const n of existingNodes || []) {
    const tLow = n.title.toLowerCase();
    if (emailMatch && (n.identifierHint.includes(emailMatch[0].split('@')[1]) || tLow.includes(emailMatch[0].split('@')[0].toLowerCase()))) {
      suggestedLinks.push({ targetId: n.id, targetTitle: n.title, relation: 'BINDS_EMAIL', note: '语音自动匹配邮箱' });
    } else if (tailPhoneMatch && n.identifierHint.endsWith(tailPhoneMatch[1])) {
      suggestedLinks.push({ targetId: n.id, targetTitle: n.title, relation: 'BINDS_PHONE', note: '语音自动匹配尾号' });
    } else if (phoneMatch && n.identifierHint.endsWith(phoneMatch[0].slice(-4))) {
      suggestedLinks.push({ targetId: n.id, targetTitle: n.title, relation: 'BINDS_PHONE', note: '语音自动匹配手机号' });
    } else if (/apple\s*id|icloud/i.test(s) && /apple\s*id/i.test(n.title)) {
      suggestedLinks.push({ targetId: n.id, targetTitle: n.title, relation: 'OAUTH_LOGIN_VIA', note: '关联 Apple ID' });
    } else if (/搜狐邮箱|sohu/i.test(s) && /搜狐|sohu/i.test(n.title + n.identifierHint)) {
      suggestedLinks.push({ targetId: n.id, targetTitle: n.title, relation: 'BINDS_EMAIL', note: '自动关联搜狐邮箱' });
    }
  }

  return {
    kind,
    subType,
    title,
    identifierHint: emailMatch ? emailMatch[0] : (phoneMatch ? phoneMatch[0] : ''),
    domain: domainMatch ? domainMatch[1].toLowerCase() : '',
    loginMethod,
    hasPhone,
    has2FA,
    tags: ['随口记'],
    notes: s,
    suggestedLinks,
  };
}

// 预置一组真实感的示范身份星图（演示 Apple ID / iCloud / 手机号 / 邮箱 / 云账号的复杂网状关系）
function seedDemoGraph(vault) {
  const phoneMain = vault.addNode({
    kind: 'identity', subType: 'phone', title: '主手机号 (138)', identifierHint: '13812348899',
    tags: ['核心', '常用'], notes: '日常主力号码，绑定了绝大多数国内核心服务', hasPhone: true, has2FA: true,
    secret: { username: '13812348899', notes: '运营商：中国移动' },
  });
  const gmail = vault.addNode({
    kind: 'identity', subType: 'email', title: '主力 Gmail', identifierHint: 'dev.alex@gmail.com',
    domain: 'mail.google.com', tags: ['核心', '海外'], notes: '用于海外开发服务与美区账号', hasPhone: true, has2FA: true,
    secret: { username: 'dev.alex@gmail.com', password: 'Demo-Gmail-Strong!2026' },
  });
  const sohu = vault.addNode({
    kind: 'identity', subType: 'email', title: '搜狐邮箱 (小游戏专用)', identifierHint: 'creator@sohu.com',
    domain: 'mail.sohu.com', tags: ['微信小游戏'], notes: '注册微信公众平台与小游戏后台', hasPhone: false, has2FA: false,
    secret: { username: 'creator@sohu.com', password: 'Demo-Reused-Pass!123' },
  });
  const appleCN = vault.addNode({
    kind: 'identity', subType: 'apple_id', title: 'Apple ID (国区主号)', identifierHint: '13812348899',
    domain: 'icloud.com.cn', tags: ['Apple', 'iCloud'], notes: 'iPhone/Mac 日常 iCloud 同步与云盘', hasPhone: true, has2FA: true,
    secret: { username: 'alex.cn@icloud.com', password: 'Demo-AppleCN-Vault#99' },
  });
  const appleUS = vault.addNode({
    kind: 'identity', subType: 'apple_id', title: 'Apple ID (美区下载专用)', identifierHint: 'dev.alex@gmail.com',
    domain: 'appleid.apple.com', tags: ['Apple', '海外'], notes: '仅用于下载海外 App，未绑国内手机', hasPhone: false, has2FA: true,
    secret: { username: 'dev.alex@gmail.com', password: 'Demo-AppleUS-Vault#88' },
  });
  const wechat = vault.addNode({
    kind: 'identity', subType: 'wechat', title: '个人微信主号', identifierHint: '13812348899',
    tags: ['核心', 'OAuth母号'], notes: '微信扫码登录各类小程序与开发者工具', hasPhone: true, has2FA: true,
    secret: { username: 'wxid_demo_main' },
  });
  const github = vault.addNode({
    kind: 'account', subType: 'dev', title: 'GitHub 主账号', identifierHint: 'dev.alex@gmail.com',
    domain: 'github.com', loginMethod: 'password', tags: ['开发', 'OAuth母号'], notes: '代码托管与多个云平台 OAuth 登录源（内置 TOTP 2FA）', hasPhone: false, has2FA: true,
    secret: { username: 'alex-builder', password: 'Demo-GitHub-Key$77', totpSeed: 'JBSWY3DPEHPK3PXP' },
  });
  const cloudflare = vault.addNode({
    kind: 'account', subType: 'cloud', title: 'Cloudflare 云账号', identifierHint: 'dev.alex@gmail.com',
    domain: 'dash.cloudflare.com', loginMethod: 'oauth_apple', tags: ['云服务'], notes: '域名 DNS 与 Workers 部署', hasPhone: false, has2FA: false,
    secret: { username: 'dev.alex@gmail.com', password: 'Demo-Reused-Pass!123' },
  });
  const mpGame = vault.addNode({
    kind: 'account', subType: 'wechat_mp', title: '微信公众平台 (推块过彩门)', identifierHint: 'creator@sohu.com',
    domain: 'mp.weixin.qq.com', loginMethod: 'oauth_wechat', tags: ['微信小游戏'], notes: 'AppID: wx3217ff9a350abbbc', hasPhone: true, has2FA: true,
    secret: { username: 'creator@sohu.com', password: 'Demo-WeChatMP-Pass#66' },
  });
  const openaiKey = vault.addNode({
    kind: 'secret', subType: 'api_key', title: 'OpenAI Production Key', identifierHint: 'sk-proj-***9a2f',
    domain: 'api.openai.com', envVar: 'OPENAI_API_KEY', tags: ['AI', 'API Key'], notes: '仅供 Local Broker 注入环境变量，严禁明文暴露给 LLM', hasPhone: false, has2FA: true,
    secret: { apiKey: 'sk-demo-keygraph-secret-998877665544' },
  });

  // 建立网状依赖关系边
  vault.addEdge({ srcId: appleCN.id, dstId: phoneMain.id, relation: 'BINDS_PHONE', note: '接收双重验证短信' });
  vault.addEdge({ srcId: wechat.id, dstId: phoneMain.id, relation: 'BINDS_PHONE', note: '主绑定手机' });
  vault.addEdge({ srcId: gmail.id, dstId: phoneMain.id, relation: 'BINDS_PHONE', note: '辅助找回手机' });
  vault.addEdge({ srcId: appleUS.id, dstId: gmail.id, relation: 'BINDS_EMAIL', note: '美区主邮箱' });
  vault.addEdge({ srcId: github.id, dstId: gmail.id, relation: 'BINDS_EMAIL', note: '主绑定邮箱' });
  vault.addEdge({ srcId: cloudflare.id, dstId: appleUS.id, relation: 'OAUTH_LOGIN_VIA', note: '通过美区 Apple ID 一键登录' });
  vault.addEdge({ srcId: cloudflare.id, dstId: gmail.id, relation: 'BINDS_EMAIL', note: '账单与通知邮箱' });
  vault.addEdge({ srcId: mpGame.id, dstId: sohu.id, relation: 'BINDS_EMAIL', note: '注册邮箱' });
  vault.addEdge({ srcId: mpGame.id, dstId: wechat.id, relation: 'OAUTH_LOGIN_VIA', note: '管理员微信扫码登录' });
  vault.addEdge({ srcId: openaiKey.id, dstId: gmail.id, relation: 'SUB_ACCOUNT_OF', note: '归属海外开发主账号' });
}

module.exports = {
  KeyGraphVault,
  NODE_KINDS,
  EDGE_RELATIONS,
  RELATION_LABELS,
  parseNaturalLanguageNote,
  seedDemoGraph,
};
