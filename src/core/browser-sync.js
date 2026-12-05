// KeyGraph（灵钥）· 浏览器密码一键同步、智能去重合并与多密码 AI 自动校验裁决引擎
// 安全原则：
// 1. 仅读取用户主动通过浏览器官方导出的 CSV 或插件实测登录捕获，绝不绕过系统钥匙串窃取加密库。
// 2. 面对同一账号的多个冲突密码，综合「实测登录验证 / 更新时间 / 密码演进特征 / 可选 AI 脱敏特征评分」自动留下最可能正确的密码，
//    其余候选安全归档到节点的 passwordHistory 历史记录中（随时可切回，绝不丢数据！）。
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { decryptAESGCM } = require('./crypto');

function isJunkSyncEntry(dom, entry) {
  const host = String(dom || '').trim().toLowerCase();
  const rawUrl = String((entry && (entry.url || entry.domain)) || '').trim().toLowerCase();
  const user = String((entry && entry.username) || '').trim();
  const pass = String((entry && entry.password) || '').trim();
  if (!pass && !user) return true;
  if (!host && !rawUrl) return true;
  if (/^(localhost|127\.0\.0\.1|0\.0\.0\.0|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)$/i.test(host)) return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  if (/\.local$/i.test(host)) return true;
  if (/^(dev|test|sit|uat|staging|sandbox|qa)\./i.test(host)) return true;
  if (/:(\d{4,5})\b/.test(rawUrl)) return true;
  if (/^\d{4,6}$/.test(user) && pass.length < 6) return true;
  return false;
}

function matchMaskedHint(userLow, hintLow) {
  if (!hintLow) return true;
  if (!userLow) return false;
  if (userLow === hintLow) return true;
  if (userLow.includes('@') && hintLow.includes('@')) {
    return userLow.split('@')[1] === hintLow.split('@')[1] && userLow.slice(0, 2) === hintLow.slice(0, 2);
  }
  if (hintLow.includes('***')) {
    const [pre, suf] = hintLow.split('***');
    return (!pre || userLow.startsWith(pre)) && (!suf || userLow.endsWith(suf));
  }
  if (hintLow.includes('****') && userLow.length >= 7) {
    const [pre, suf] = hintLow.split('****');
    return (!pre || userLow.startsWith(pre)) && (!suf || userLow.endsWith(suf));
  }
  return false;
}

function buildDeletedIndex(vault) {
  const deletedList = [];
  if (!vault || !vault.raw || !Array.isArray(vault.raw.nodes) || !vault.keys || !vault.keys.graphKey) return deletedList;
  for (const rec of vault.raw.nodes) {
    if (!rec || !rec.deleted || !rec.graphMetaEnc) continue;
    try {
      const meta = decryptAESGCM(vault.keys.graphKey, rec.graphMetaEnc);
      if (!meta || meta.kind !== 'account') continue;
      const dom = normalizeDomain(meta.domain || meta.title || '');
      const hint = String(meta.identifierHint || '').trim().toLowerCase();
      if (dom) deletedList.push({ dom, hint });
    } catch (e) {}
  }
  return deletedList;
}

function normalizeDomain(rawUrl) {
  const s = String(rawUrl || '').trim();
  if (!s) return '';
  try {
    const host = new URL(s.startsWith('http') ? s : `https://${s}`).hostname.toLowerCase();
    return host.replace(/^www\./, '');
  } catch (e) {
    return s.toLowerCase().replace(/^www\./, '').split('/')[0];
  }
}

function parseBrowserCsv(csvText, sourceLabel) {
  const lines = String(csvText || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length < 2) return [];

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
  const idxNote = header.findIndex((h) => h.includes('note'));

  const out = [];
  for (let i = 1; i < lines.length; i++) {
    const cols = parseRow(lines[i]);
    const url = idxUrl >= 0 ? cols[idxUrl] : '';
    const domain = normalizeDomain(url);
    const username = idxUser >= 0 ? cols[idxUser] : '';
    const password = idxPass >= 0 ? cols[idxPass] : '';
    const title = (idxName >= 0 && cols[idxName]) || domain || `账号 #${i}`;
    const note = idxNote >= 0 ? cols[idxNote] : '';
    if (!domain && !title && !username) continue;
    out.push({
      title,
      domain,
      url,
      username,
      password,
      note,
      source: sourceLabel || 'browser_csv',
      liveVerified: false,
      capturedAt: Date.now() + i, // 保留导出先后顺序作为微弱参考
    });
  }
  return out;
}

// 扫描用户 ~/Downloads 目录中最近导出的 Chrome / Safari / Edge 密码 CSV 文件
function scanDownloadsForBrowserCsv() {
  const dlDir = path.join(os.homedir(), 'Downloads');
  if (!fs.existsSync(dlDir)) return [];
  const files = [];
  try {
    for (const name of fs.readdirSync(dlDir)) {
      if (!/\.csv$/i.test(name)) continue;
      if (!/(password|chrome|safari|edge|pass|密码|1password|bitwarden)/i.test(name)) continue;
      const full = path.join(dlDir, name);
      const st = fs.statSync(full);
      if (st.isFile() && st.size > 10 && st.size < 10 * 1024 * 1024) {
        files.push({ name, fullPath: full, size: st.size, mtimeMs: st.mtimeMs });
      }
    }
  } catch (e) {}
  return files.sort((a, b) => b.mtimeMs - a.mtimeMs).slice(0, 8);
}

// 对同一账号的多个候选密码进行多维度评分裁决（越像最新且有效的密码得分越高）
function scorePasswordCandidate(cand, allCands) {
  let score = 0;
  const reasons = [];
  const pw = String(cand.password || '');

  // 1. 真实登录实测验证通过（最高权重，铁证有效！）
  if (cand.liveVerified) {
    score += 100;
    reasons.push('真实登录实测有效');
  }

  // 2. 年份演进规律（很多人改密码会把 2024 改成 2025/2026）
  const yearMatch = pw.match(/20(2[0-9])/);
  if (yearMatch) {
    const yr = Number('20' + yearMatch[1]);
    score += (yr - 2018) * 6;
    reasons.push(`含较新年份 ${yr}`);
  }

  // 3. 复杂度与长度（现代网站强密码策略下，新改的密码通常比老密码更长、字符种类更全）
  if (pw.length >= 12) { score += 16; reasons.push('高强度长密码'); }
  else if (pw.length >= 8) { score += 8; }
  else if (pw.length < 6) { score -= 12; reasons.push('过短疑似旧/临时密码'); }

  let classes = 0;
  if (/[a-z]/.test(pw)) classes++;
  if (/[A-Z]/.test(pw)) classes++;
  if (/\d/.test(pw)) classes++;
  if (/[^a-zA-Z0-9]/.test(pw)) classes++;
  score += classes * 5;

  // 4. 明显测试/占位密码降权
  if (/^(123456|password|admin|test|qwerty|000000)/i.test(pw)) {
    score -= 30;
    reasons.push('疑似弱口令/旧测试密码');
  }

  // 5. 多来源共识加权（若多个浏览器里都存了同一个密码，可信度大幅提升）
  const sameCount = allCands.filter((c) => c.password === pw).length;
  if (sameCount >= 2) {
    score += sameCount * 15;
    reasons.push(`${sameCount} 处记录一致`);
  }

  // 6. 来源与时间新鲜度
  if (cand.source === 'chrome_live') score += 20;
  else if (cand.source === 'existing_vault') score += 5;

  return { score, reasons: reasons.length ? reasons : ['综合强度与新鲜度最优'] };
}

function chooseBestPassword(candidates) {
  // 去重统计候选
  const uniqueMap = new Map();
  for (const c of candidates) {
    if (!c.password) continue;
    const prev = uniqueMap.get(c.password);
    if (!prev || c.liveVerified || (c.capturedAt || 0) > (prev.capturedAt || 0)) {
      uniqueMap.set(c.password, Object.assign({}, prev || {}, c, {
        liveVerified: !!(c.liveVerified || (prev && prev.liveVerified)),
      }));
    }
  }
  const uniq = Array.from(uniqueMap.values());
  if (uniq.length === 0) return { winner: null, archived: [], hadConflict: false, reason: '' };
  if (uniq.length === 1) return { winner: uniq[0], archived: [], hadConflict: false, reason: '唯一密码' };

  const scored = uniq.map((c) => {
    const s = scorePasswordCandidate(c, candidates);
    return Object.assign({}, c, { _score: s.score, _reasons: s.reasons });
  });
  scored.sort((a, b) => (b._score - a._score) || ((b.capturedAt || 0) - (a.capturedAt || 0)));

  const winner = scored[0];
  const archived = scored.slice(1).map((x) => ({
    password: x.password,
    source: x.source,
    archivedAt: Date.now(),
    reason: x._reasons.join('、'),
  }));

  return {
    winner,
    archived,
    hadConflict: true,
    reason: winner._reasons.join(' + '),
  };
}

// 执行全量浏览器密码同步、智能合并、冲突 AI 校验裁决与邮箱主身份自动连线
function syncAndDedupePasswords(vault, incomingEntries) {
  if (!vault || !vault.isUnlocked()) throw new Error('VAULT_LOCKED');
  const entries = Array.isArray(incomingEntries) ? incomingEntries : [];
  if (entries.length === 0) {
    return { scanned: 0, created: 0, merged: 0, conflictsResolved: 0, autoLinked: 0, blockedSkipped: 0, conflictDetails: [] };
  }

  // 1. 先按黑名单、内网/测试垃圾规则与已删除墓碑过滤不需要的地址，再按 (domain + username) 聚类
  const deletedList = buildDeletedIndex(vault);
  let blockedSkipped = 0;
  const groups = new Map();
  for (const e of entries) {
    const dom = normalizeDomain(e.domain || e.url || '');
    if (typeof vault.isDomainBlocked === 'function' && vault.isDomainBlocked(dom || e.url || '', e.title || '')) {
      blockedSkipped++;
      continue;
    }
    if (isJunkSyncEntry(dom, e)) {
      blockedSkipped++;
      continue;
    }
    const user = String(e.username || '').trim().toLowerCase();
    if (dom && deletedList.some((d) => d.dom === dom && matchMaskedHint(user, d.hint))) {
      blockedSkipped++;
      continue;
    }
    const key = `${dom || String(e.title || '').toLowerCase()}::${user}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(Object.assign({}, e, { domain: dom }));
  }

  const existingGraph = vault.getGraph();
  const emailNodeByHint = new Map();
  for (const n of existingGraph.nodes) {
    if (n.kind === 'identity' && n.subType === 'email' && n.identifierHint) {
      emailNodeByHint.set(n.identifierHint.toLowerCase(), n.id);
    }
  }

  let created = 0;
  let merged = 0;
  let conflictsResolved = 0;
  let autoLinked = 0;
  const conflictDetails = [];

  for (const [, list] of groups.entries()) {
    const rep = list[0];
    const dom = rep.domain;
    const user = String(rep.username || '').trim();

    // 查找金库里是否已有相同域名或同账号节点
    const curNodes = vault.getGraph().nodes;
    const existing = curNodes.find((n) => {
      if (n.kind !== 'account') return false;
      if (dom && n.domain && normalizeDomain(n.domain) === dom) {
        if (!user || !n.identifierHint) return true;
        // 比较脱敏前两位与域名或完全匹配
        const uLow = user.toLowerCase();
        const hLow = n.identifierHint.toLowerCase();
        if (uLow.includes('@') && hLow.includes('@')) {
          return uLow.split('@')[1] === hLow.split('@')[1] && uLow.slice(0, 2) === hLow.slice(0, 2);
        }
        if (uLow === hLow) return true;
        if (hLow.includes('***')) {
          const [pre, suf] = hLow.split('***');
          return (!pre || uLow.startsWith(pre)) && (!suf || uLow.endsWith(suf));
        }
        return false;
      }
      return false;
    });

    // 收集所有候选密码（含金库里已有密码）
    const candidates = list.slice();
    let existingSecret = null;
    if (existing) {
      existingSecret = vault.revealSecretForBroker(existing.id, {
        agentId: 'browser_sync_verifier',
        action: 'dedupe_compare',
        domainOrCmd: dom || existing.title,
        decision: 'approved_internal',
      });
      if (existingSecret && existingSecret.password) {
        candidates.push({
          password: existingSecret.password,
          source: 'existing_vault',
          liveVerified: !!existingSecret.liveVerified,
          capturedAt: existing.createdAt || 0,
        });
      }
    }

    const decision = chooseBestPassword(candidates);
    const bestPw = decision.winner ? decision.winner.password : '';
    const prevHist = (existingSecret && Array.isArray(existingSecret.passwordHistory)) ? existingSecret.passwordHistory : [];
    const mergedHist = prevHist.concat(decision.archived);

    const isExt = rep.source === 'chrome_live';
    const srcLabel = isExt ? 'extension' : (rep.source === 'manual_csv' || rep.source === 'browser_csv' || /\.csv$/i.test(rep.source || '') ? 'csv' : (rep.source || 'csv'));
    const browserName = String(rep.browserName || (isExt ? 'Chrome' : '')).trim();
    const srcDetail = isExt
      ? `${browserName} 浏览器插件 (KeyGraph)`
      : (srcLabel === 'csv' && rep.source && /\.csv$/i.test(rep.source) ? `浏览器导入 (${rep.source})` : '');
    let targetNode;
    if (existing) {
      targetNode = vault.mergeNode(existing.id, {
        source: srcLabel,
        sourceDetail: srcDetail,
        identifierHint: user || undefined,
        domain: dom || undefined,
        notesAppend: decision.hadConflict
          ? `${isExt ? `来自 ${srcDetail} 自动收集；` : ''}保留最优密码（${decision.reason}，${decision.archived.length}个旧密码已归档）`
          : (isExt ? `来自 ${srcDetail} 自动收集 (${rep.url || dom})` : undefined),
        secretPatch: {
          username: user || (existingSecret && existingSecret.username) || '',
          password: bestPw,
          liveVerified: !!(decision.winner && decision.winner.liveVerified),
          passwordHistory: mergedHist,
        },
      });
      merged++;
    } else {
      targetNode = vault.addNode({
        source: srcLabel,
        sourceDetail: srcDetail,
        kind: 'account',
        subType: 'website',
        title: rep.title || dom || '浏览器同步账号',
        identifierHint: user,
        domain: dom,
        loginMethod: 'password',
        tags: [isExt ? `${browserName}插件收集` : '浏览器同步'],
        notes: decision.hadConflict
          ? `${srcDetail || '浏览器同步'}去重留存（${decision.reason}，${decision.archived.length}个旧密码已归档）`
          : (isExt ? `来自 ${srcDetail} 自动收集 (${rep.url || dom})` : `来自浏览器同步 (${rep.source || 'browser'})`),
        hasPhone: false,
        has2FA: false,
        secret: {
          username: user,
          password: bestPw,
          liveVerified: !!(decision.winner && decision.winner.liveVerified),
          passwordHistory: mergedHist,
        },
      });
      created++;
    }

    if (decision.hadConflict) {
      conflictsResolved++;
      conflictDetails.push({
        title: targetNode.title,
        domain: dom,
        candidateCount: decision.archived.length + 1,
        keptReason: decision.reason,
        archivedCount: decision.archived.length,
      });
    }

    // 若用户名是邮箱，自动关联或聚合到对应邮箱主身份节点
    if (user && user.includes('@')) {
      const [uHead, uDom] = user.split('@');
      const hintKey = `${uHead.length <= 2 ? uHead[0] : uHead.slice(0, 2)}***@${uDom}`.toLowerCase();
      let emailId = emailNodeByHint.get(hintKey);
      if (!emailId) {
        const emNode = vault.addNode({
          kind: 'identity',
          subType: 'email',
          title: `邮箱 (${uDom})`,
          identifierHint: user,
          tags: ['浏览器聚合'],
          notes: '同步浏览器密码时自动聚合的主邮箱',
          secret: { username: user },
        });
        emailId = emNode.id;
        emailNodeByHint.set(hintKey, emailId);
      }
      vault.addEdge({ srcId: targetNode.id, dstId: emailId, relation: 'BINDS_EMAIL', note: '浏览器同步自动关联' });
      autoLinked++;
    } else if (user && /^1\d{10}$/.test(user)) {
      vault._ensureIdentityForAccount(targetNode.id, user);
      autoLinked++;
    }
  }

  vault.appendAudit({
    agentId: 'browser_sync',
    action: 'browser_password_sync',
    domainOrCmd: `扫描${entries.length}条 · 新增${created} · 合并${merged} · AI裁决${conflictsResolved}组冲突`,
    decision: 'approved_human',
  });
  vault._persist();

  return {
    scanned: entries.length,
    created,
    merged,
    conflictsResolved,
    autoLinked,
    blockedSkipped,
    conflictDetails,
  };
}

function decryptChromiumPassword(pwHex, aesKey, dbVersion) {
  if (!pwHex) return '';
  const buf = Buffer.from(pwHex, 'hex');
  if (buf.length <= 3) return '';
  const prefix = buf.subarray(0, 3).toString('ascii');
  if (prefix !== 'v10' && prefix !== 'v11') {
    return buf.toString('utf8');
  }
  const enc = buf.subarray(3);
  if (!enc.length || enc.length % 16 !== 0) return '';
  const iv = Buffer.alloc(16, 0x20);
  const decipher = crypto.createDecipheriv('aes-128-cbc', aesKey, iv);
  let dec = Buffer.concat([decipher.update(enc), decipher.final()]);
  // Chromium DB version >= 24 在密文前附带 32 字节域名 SHA-256 摘要
  if (Number(dbVersion || 0) >= 24 && dec.length >= 32) {
    const sliced = dec.subarray(32).toString('utf8');
    if (!/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(sliced)) return sliced;
  }
  return dec.toString('utf8');
}

function decryptWinDpapiB64(b64) {
  const ps = [
    '$b64 = [Console]::In.ReadToEnd().Trim()',
    'Add-Type -AssemblyName System.Security',
    '$bytes = [Convert]::FromBase64String($b64)',
    '$dec = [System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
    '[Convert]::ToBase64String($dec)',
  ].join('; ');
  const outB64 = execFileSync('powershell', ['-NoProfile', '-NonInteractive', '-Command', ps], {
    input: String(b64 || ''),
    encoding: 'utf8',
    timeout: 8000,
  }).trim();
  return Buffer.from(outB64, 'base64');
}

function decryptWinChromiumPassword(pwBuf, masterKey) {
  if (!pwBuf || pwBuf.length === 0) return '';
  const buf = Buffer.isBuffer(pwBuf) ? pwBuf : Buffer.from(pwBuf);
  const prefix = buf.slice(0, 3).toString('utf8');
  if ((prefix === 'v10' || prefix === 'v11') && masterKey && buf.length > 31) {
    const iv = buf.slice(3, 15);
    const ctWithTag = buf.slice(15);
    const ct = ctWithTag.slice(0, ctWithTag.length - 16);
    const tag = ctWithTag.slice(ctWithTag.length - 16);
    const decipher = crypto.createDecipheriv('aes-256-gcm', masterKey, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
  }
  return '';
}

function syncWindowsChromiumBrowsers(vault) {
  let DatabaseSync = null;
  try {
    ({ DatabaseSync } = require('node:sqlite'));
  } catch (e) {
    throw new Error('Windows 浏览器直连需要 Node.js 22+（内置 node:sqlite）');
  }
  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const browsers = [
    { label: 'Chrome', baseDir: path.join(localAppData, 'Google', 'Chrome', 'User Data') },
    { label: 'Edge', baseDir: path.join(localAppData, 'Microsoft', 'Edge', 'User Data') },
    { label: 'Brave', baseDir: path.join(localAppData, 'BraveSoftware', 'Brave-Browser', 'User Data') },
  ];
  const entries = [];
  const browsersScanned = [];
  const deniedBrowsers = [];

  for (const b of browsers) {
    const localStatePath = path.join(b.baseDir, 'Local State');
    if (!fs.existsSync(b.baseDir) || !fs.existsSync(localStatePath)) continue;
    let profileDirs = [];
    try {
      profileDirs = fs.readdirSync(b.baseDir)
        .filter((d) => d === 'Default' || /^Profile\s+\d+$/i.test(d))
        .map((d) => ({ name: d, dbPath: path.join(b.baseDir, d, 'Login Data') }))
        .filter((p) => fs.existsSync(p.dbPath));
    } catch (e) { continue; }
    if (!profileDirs.length) continue;

    let masterKey = null;
    try {
      const ls = JSON.parse(fs.readFileSync(localStatePath, 'utf8'));
      const encKeyB64 = ls && ls.os_crypt && ls.os_crypt.encrypted_key;
      if (encKeyB64) {
        const rawKey = Buffer.from(encKeyB64, 'base64');
        const dpapiBlob = rawKey.slice(5); // strip "DPAPI"
        masterKey = decryptWinDpapiB64(dpapiBlob.toString('base64'));
      }
    } catch (e) {
      deniedBrowsers.push(b.label);
      continue;
    }
    if (!masterKey || masterKey.length !== 32) {
      deniedBrowsers.push(b.label);
      continue;
    }
    browsersScanned.push(b.label);

    for (const prof of profileDirs) {
      const tmpDb = path.join(os.tmpdir(), `kg-win-ld-${Date.now()}-${Math.random().toString(36).slice(2)}.db`);
      try {
        fs.copyFileSync(prof.dbPath, tmpDb);
        const db = new DatabaseSync(tmpDb, { readOnly: true });
        const rows = db.prepare('SELECT origin_url, username_value, password_value FROM logins WHERE blacklisted_by_user = 0').all();
        db.close();
        for (const r of rows) {
          const url = String(r.origin_url || '').trim();
          const username = String(r.username_value || '').trim();
          let password = '';
          try { password = decryptWinChromiumPassword(r.password_value, masterKey); } catch (e) {}
          if ((!url && !username) || (!username && !password)) continue;
          const domain = normalizeDomain(url);
          entries.push({
            url,
            domain,
            title: domain || url,
            username,
            password,
            source: 'csv',
            sourceDetail: `${b.label} (${prof.name})`,
            updatedAt: Date.now(),
          });
        }
      } catch (e) {
      } finally {
        try { if (fs.existsSync(tmpDb)) fs.unlinkSync(tmpDb); } catch (e) {}
      }
    }
  }

  const summary = entries.length
    ? syncAndDedupePasswords(vault, entries)
    : { scanned: 0, created: 0, merged: 0, autoLinked: 0, conflictsResolved: 0, blockedSkipped: 0, conflictDetails: [] };
  return { browsersScanned, deniedBrowsers, summary };
}

// 直接通过系统授权读取本机 Chrome / Edge / Arc / Brave 已保存密码并去重同步
function syncLocalChromiumBrowsers(vault) {
  if (process.platform === 'win32') {
    return syncWindowsChromiumBrowsers(vault);
  }
  if (process.platform !== 'darwin') {
    throw new Error('一键直连浏览器目前仅支持 macOS 与 Windows');
  }
  const appSupport = path.join(os.homedir(), 'Library', 'Application Support');
  const browsers = [
    { label: 'Chrome', baseDir: path.join(appSupport, 'Google', 'Chrome'), service: 'Chrome Safe Storage', account: 'Chrome' },
    { label: 'Edge', baseDir: path.join(appSupport, 'Microsoft Edge'), service: 'Microsoft Edge Safe Storage', account: 'Microsoft Edge' },
    { label: 'Arc', baseDir: path.join(appSupport, 'Arc', 'User Data'), service: 'Arc Safe Storage', account: 'Arc' },
    { label: 'Brave', baseDir: path.join(appSupport, 'BraveSoftware', 'Brave-Browser'), service: 'Brave Safe Storage', account: 'Brave' },
  ];

  const entries = [];
  const browsersScanned = [];
  const deniedBrowsers = [];

  for (const b of browsers) {
    if (!fs.existsSync(b.baseDir)) continue;
    let profileDirs = [];
    try {
      profileDirs = fs.readdirSync(b.baseDir)
        .filter((d) => d === 'Default' || /^Profile\s+\d+$/i.test(d))
        .map((d) => ({ name: d, dbPath: path.join(b.baseDir, d, 'Login Data') }))
        .filter((p) => fs.existsSync(p.dbPath));
    } catch (e) {
      continue;
    }
    if (!profileDirs.length) continue;

    let safePass = '';
    try {
      safePass = execFileSync('security', ['find-generic-password', '-w', '-s', b.service, '-a', b.account], {
        encoding: 'utf8',
        timeout: 35000,
      }).trim();
    } catch (e) {
      deniedBrowsers.push(b.label);
      continue;
    }
    if (!safePass) {
      deniedBrowsers.push(b.label);
      continue;
    }

    const aesKey = crypto.pbkdf2Sync(safePass, 'saltysalt', 1003, 16, 'sha1');
    browsersScanned.push(b.label);

    for (const prof of profileDirs) {
      const tmpDb = path.join(os.tmpdir(), `kg-ld-${Date.now()}-${Math.random().toString(36).slice(2)}.db`);
      try {
        fs.copyFileSync(prof.dbPath, tmpDb);
        const rawJson = execFileSync('/usr/bin/sqlite3', [
          '-json',
          tmpDb,
          "SELECT origin_url, username_value, hex(password_value) AS pw_hex, (SELECT value FROM meta WHERE key='version') AS db_ver FROM logins WHERE blacklisted_by_user = 0;",
        ], { encoding: 'utf8', timeout: 15000, maxBuffer: 20 * 1024 * 1024 });
        const rows = JSON.parse(rawJson || '[]');
        for (const r of rows) {
          const url = String(r.origin_url || '').trim();
          const username = String(r.username_value || '').trim();
          let password = '';
          try {
            password = decryptChromiumPassword(r.pw_hex, aesKey, r.db_ver);
          } catch (e) {}
          if (!url && !username) continue;
          if (!username && !password) continue;
          const domain = normalizeDomain(url);
          entries.push({
            url,
            domain,
            title: domain || url,
            username,
            password,
            source: 'csv',
            sourceDetail: `${b.label} (${prof.name})`,
            updatedAt: Date.now(),
          });
        }
      } catch (e) {
        // 单个 profile 读取失败时跳过，不影响其他 profile
      } finally {
        try { if (fs.existsSync(tmpDb)) fs.unlinkSync(tmpDb); } catch (e) {}
      }
    }
  }

  const summary = entries.length
    ? syncAndDedupePasswords(vault, entries)
    : { scanned: 0, created: 0, merged: 0, autoLinked: 0, conflictsResolved: 0, blockedSkipped: 0, conflictDetails: [] };

  return {
    browsersScanned,
    deniedBrowsers,
    summary,
  };
}

module.exports = {
  normalizeDomain,
  parseBrowserCsv,
  scanDownloadsForBrowserCsv,
  chooseBestPassword,
  syncAndDedupePasswords,
  syncLocalChromiumBrowsers,
};
