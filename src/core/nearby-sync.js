// KeyGraph（灵钥）· 零公网近场发现与双向 CRDT 同步引擎
// - 严格限制仅在局域网 / 手机热点 / 本机回环通信，绝不走公网！
// - macOS 使用原生 Bonjour (dns-sd) 自动发现附近广播 _keygraph._tcp.local 的 Android / iOS 设备
// - 拉取手机密文快照 -> 本地比对生成合并预览 -> 确认后双向 LWW CRDT 合并并回推手机
const os = require('os');
const fs = require('fs');
const path = require('path');
const http = require('http');
const crypto = require('crypto');
const { spawn } = require('child_process');
const { encryptAESGCM, decryptAESGCM } = require('./crypto');
const { deriveSyncIdentity, mergeEncryptedList, postJson } = require('./sync');

const SERVICE_TYPE = '_keygraph._tcp';

function isPrivateLanHost(host) {
  const h = String(host || '').trim().toLowerCase();
  if (!h) return false;
  if (h === '127.0.0.1' || h === 'localhost' || h.endsWith('.local')) return true;
  if (/^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h)) return true;
  if (/^192\.168\.\d{1,3}\.\d{1,3}$/.test(h)) return true;
  if (/^169\.254\.\d{1,3}\.\d{1,3}$/.test(h)) return true;
  const m172 = h.match(/^172\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/);
  if (m172 && Number(m172[1]) >= 16 && Number(m172[1]) <= 31) return true;
  return false;
}

function getLanAddresses() {
  const ifaces = os.networkInterfaces();
  const addrs = [];
  const skipRe = /^(lo|utun|tun|tap|ppp|bridge|docker|veth|vmnet|vnic|awdl|llw|ap\d)/i;
  for (const name of Object.keys(ifaces)) {
    if (skipRe.test(name)) continue;
    for (const info of ifaces[name] || []) {
      if (info.family === 'IPv4' && !info.internal && isPrivateLanHost(info.address)) {
        addrs.push({ iface: name, address: info.address });
      }
    }
  }
  addrs.sort((a, b) => (/^en0$/i.test(b.iface) ? 1 : 0) - (/^en0$/i.test(a.iface) ? 1 : 0));
  return addrs;
}

function getTrustedPeers(vault) {
  if (!vault || !vault.isUnlocked()) return [];
  if (!vault.raw.trustedPeersEnc) return [];
  try {
    const list = decryptAESGCM(vault.keys.graphKey, vault.raw.trustedPeersEnc);
    return Array.isArray(list) ? list : [];
  } catch (e) {
    return [];
  }
}

function saveTrustedPeer(vault, peer) {
  const list = getTrustedPeers(vault).filter((p) => p.deviceId !== peer.deviceId);
  list.unshift({
    deviceId: peer.deviceId,
    name: peer.name,
    platform: peer.platform || 'mobile',
    host: peer.host,
    port: Number(peer.port),
    peerToken: peer.peerToken || '',
    pairedAt: peer.pairedAt || Date.now(),
  });
  vault.raw.trustedPeersEnc = encryptAESGCM(vault.keys.graphKey, list);
  vault._persist();
  return list;
}

function resolveDnsSdInstance(instanceName, timeoutMs = 900) {
  return new Promise((resolve) => {
    const proc = spawn('dns-sd', ['-L', instanceName, SERVICE_TYPE, 'local.'], { stdio: ['ignore', 'pipe', 'ignore'] });
    let out = '';
    let done = false;
    const finish = (res) => {
      if (done) return;
      done = true;
      try { proc.kill(); } catch (e) {}
      resolve(res);
    };
    proc.stdout.on('data', (chunk) => {
      out += chunk.toString('utf8');
      const m = out.match(/can be reached at\s+([^\s:]+):(\d+)/i);
      if (m) {
        const platM = out.match(/platform=([^\s]+)/i);
        const idM = out.match(/id=([^\s]+)/i);
        finish({
          deviceId: idM ? idM[1] : `bonjour_${instanceName}`,
          name: instanceName,
          platform: platM ? platM[1] : 'mobile',
          host: m[1].replace(/\.$/, ''),
          port: Number(m[2]),
          via: 'bonjour',
        });
      }
    });
    setTimeout(() => finish(null), timeoutMs);
  });
}

function scanBonjourPeers(timeoutMs = 1100) {
  return new Promise((resolve) => {
    if (process.platform !== 'darwin') return resolve([]);
    const proc = spawn('dns-sd', ['-B', SERVICE_TYPE, 'local.'], { stdio: ['ignore', 'pipe', 'ignore'] });
    const names = new Set();
    let buf = '';
    proc.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      for (const line of buf.split('\n')) {
        if (/\sAdd\s/.test(line) && line.includes(SERVICE_TYPE)) {
          const parts = line.trim().split(/\s+/);
          const instName = parts.slice(6).join(' ').trim();
          if (instName) names.add(instName);
        }
      }
    });
    setTimeout(async () => {
      try { proc.kill(); } catch (e) {}
      const resolved = [];
      for (const n of names) {
        const item = await resolveDnsSdInstance(n, 850);
        if (item && !String(item.host).includes(':') && isPrivateLanHost(item.host)) resolved.push(item);
      }
      resolve(resolved);
    }, timeoutMs);
  });
}

function probeMobileStatus(host, port = 4179, timeoutMs = 280) {
  return new Promise((resolve) => {
    const req = http.get({ host, port, path: '/api/status', timeout: timeoutMs }, (res) => {
      if (res.statusCode !== 200) { res.resume(); return resolve(null); }
      let raw = '';
      res.on('data', (c) => { raw += c; });
      res.on('end', () => {
        try {
          const j = JSON.parse(raw || '{}');
          if (j && j.deviceId) {
            return resolve({
              deviceId: String(j.deviceId),
              name: String(j.deviceName || j.name || `KeyGraph 手机 (${host})`),
              platform: String(j.platform || 'mobile'),
              host,
              port,
              via: 'subnet',
            });
          }
        } catch (e) {}
        resolve(null);
      });
    });
    req.on('error', () => resolve(null));
    req.on('timeout', () => { try { req.destroy(); } catch (e) {} resolve(null); });
  });
}

async function scanLanMobilePeers() {
  const lanAddrs = getLanAddresses();
  if (!lanAddrs.length) return [];
  const targets = [];
  const seenPrefix = new Set();
  for (const a of lanAddrs.slice(0, 2)) {
    const parts = a.address.split('.');
    if (parts.length !== 4) continue;
    const prefix = `${parts[0]}.${parts[1]}.${parts[2]}.`;
    if (seenPrefix.has(prefix)) continue;
    seenPrefix.add(prefix);
    for (let i = 1; i <= 254; i++) {
      const ip = prefix + i;
      if (ip !== a.address) targets.push(ip);
    }
  }
  const found = [];
  const CONCURRENCY = 40;
  let idx = 0;
  const workers = Array.from({ length: Math.min(CONCURRENCY, targets.length) }, async () => {
    while (idx < targets.length) {
      const ip = targets[idx++];
      const hit = await probeMobileStatus(ip, 4179, 260);
      if (hit) found.push(hit);
    }
  });
  await Promise.all(workers);
  return found;
}

function removeTrustedPeer(vault, deviceId) {
  if (!vault || !vault.isUnlocked()) throw new Error('VAULT_LOCKED');
  const prev = getTrustedPeers(vault);
  const next = prev.filter((p) => p.deviceId !== deviceId);
  vault.raw.trustedPeersEnc = encryptAESGCM(vault.keys.graphKey, next);
  vault._persist();
  return { removed: prev.length - next.length, trustedPeers: next };
}

function isSelfPeer(p) {
  if (!p) return false;
  const selfHost = os.hostname().toLowerCase().replace(/\.local$/i, '');
  const pHost = String(p.host || '').toLowerCase().replace(/\.local$/i, '');
  const pName = String(p.name || '').toLowerCase();
  const isSelfPort = Number(p.port) === 4178 || Number(p.port) === 4177;
  if (pName === `keygraph-${selfHost}`) return true;
  if (isSelfPort && (pHost === selfHost || getLanAddresses().some((a) => a.address === pHost))) return true;
  return false;
}

function probeTcp(host, port, timeoutMs = 1200) {
  return new Promise((resolve) => {
    const net = require('net');
    const sock = net.createConnection({ host, port: Number(port) });
    let done = false;
    const finish = (ok) => {
      if (done) return;
      done = true;
      try { sock.destroy(); } catch (e) {}
      resolve(ok);
    };
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => finish(true));
    sock.once('timeout', () => finish(false));
    sock.once('error', () => finish(false));
  });
}

async function discoverNearbyPeers(vault, extraPeers = []) {
  const [bonjourRaw, subnetRaw] = await Promise.all([
    scanBonjourPeers(1500),
    scanLanMobilePeers(),
  ]);
  const bonjourList = [...subnetRaw, ...bonjourRaw].filter((p) => !isSelfPeer(p));
  const trusted = vault && vault.isUnlocked() ? getTrustedPeers(vault).filter((p) => !isSelfPeer(p)) : [];
  const trustedMap = new Map(trusted.map((p) => [p.deviceId, p]));
  const onlineSet = new Set([...extraPeers, ...bonjourList].map((p) => p.deviceId));

  const merged = new Map();
  for (const p of [...trusted, ...extraPeers, ...bonjourList]) {
    if (!p || !p.host || !isPrivateLanHost(p.host) || isSelfPeer(p)) continue;
    const prev = merged.get(p.deviceId) || {};
    const tInfo = trustedMap.get(p.deviceId);
    merged.set(p.deviceId, {
      deviceId: p.deviceId,
      name: p.name || prev.name || '移动设备',
      platform: p.platform || prev.platform || 'mobile',
      host: p.host,
      port: Number(p.port || prev.port || 4179),
      via: p.via || prev.via || 'lan',
      trusted: !!tInfo,
      online: onlineSet.has(p.deviceId),
      peerToken: (tInfo && tInfo.peerToken) || p.peerToken || '',
      pairedAt: tInfo ? tInfo.pairedAt : null,
    });
  }
  const list = Array.from(merged.values());
  await Promise.all(list.map(async (p) => {
    if (!p.online && p.host && p.port) {
      p.online = await probeTcp(p.host, p.port, 1200);
    }
  }));
  return list;
}

function assertLanPeer(peer) {
  if (!peer || !peer.host || !peer.port) throw new Error('MISSING_PEER_ADDRESS');
  if (!isPrivateLanHost(peer.host)) {
    throw new Error('SECURITY_BLOCKED_PUBLIC_HOST: 近场同步仅允许内网/热点地址，已拦截公网连接');
  }
}

async function pairNearbyPeer(vault, { deviceId, name, platform, host, port, pairCode }) {
  if (!vault || !vault.isUnlocked()) throw new Error('VAULT_LOCKED');
  assertLanPeer({ host, port });
  const { vaultId } = deriveSyncIdentity(vault.keys.graphKey);
  const code = String(pairCode || '').trim();
  let res;
  if (code) {
    res = await postJson(`http://${host}:${port}/api/nearby/pair-ack`, {
      pairCode: code,
      vaultId,
      macName: os.hostname(),
    });
  } else {
    const reqId = 'req_' + crypto.randomBytes(8).toString('hex');
    const rq = await postJson(`http://${host}:${port}/api/nearby/pair-request`, {
      reqId,
      deviceId: 'mac_' + os.hostname(),
      name: os.hostname(),
      platform: 'macOS',
      port: 4178,
    });
    if (!rq || !rq.ok) throw new Error((rq && rq.error) || '发起配对请求失败');
    const deadline = Date.now() + 35000;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 700));
      const st = await postJson(`http://${host}:${port}/api/nearby/pair-status`, { reqId }).catch(() => null);
      if (st && st.status === 'approved' && st.peerToken) {
        res = { ok: true, peerToken: st.peerToken, deviceId: st.deviceId, name: st.name, platform: st.platform };
        break;
      }
      if (st && st.status === 'rejected') {
        throw new Error('对方已拒绝配对请求');
      }
    }
    if (!res) throw new Error('等待对方确认配对超时，请重试');
  }
  if (!res || !res.ok || !res.peerToken) {
    throw new Error((res && res.error) || '配对校验未通过');
  }
  saveTrustedPeer(vault, {
    deviceId: res.deviceId || deviceId || `peer_${host}_${port}`,
    name: res.name || name || '手机设备',
    platform: res.platform || platform || 'mobile',
    host,
    port: Number(port),
    peerToken: res.peerToken,
  });
  vault.appendAudit({
    agentId: 'nearby_sync',
    action: 'nearby_pair',
    domainOrCmd: `${name || host} (${platform || 'mobile'})`,
    decision: 'approved_human',
  });
  return { ok: true, trustedPeers: getTrustedPeers(vault) };
}

function summarizeNodeDiff(vault, incomingNodes) {
  const localMap = new Map((vault.raw.nodes || []).map((n) => [n.id, n]));
  const remoteMap = new Map((incomingNodes || []).map((n) => [n.id, n]));
  const phoneOnly = [];
  const macOnly = [];
  const conflicts = [];

  const readTitle = (rec) => {
    try {
      const m = decryptAESGCM(vault.keys.graphKey, rec.graphMetaEnc);
      return { title: m.title || '未命名', domain: m.domain || '', identifierHint: m.identifierHint || '' };
    } catch (e) {
      return { title: rec.id, domain: '', identifierHint: '' };
    }
  };

  for (const [id, rNode] of remoteMap.entries()) {
    const lNode = localMap.get(id);
    if (!lNode) {
      if (!rNode.deleted) phoneOnly.push(Object.assign({ id, winner: 'phone' }, readTitle(rNode)));
    } else if ((Number(rNode.updatedAt) || 0) !== (Number(lNode.updatedAt) || 0)) {
      const winner = (Number(rNode.updatedAt) || 0) > (Number(lNode.updatedAt) || 0) ? 'phone' : 'mac';
      conflicts.push(Object.assign({ id, winner }, readTitle(winner === 'phone' ? rNode : lNode)));
    }
  }

  for (const [id, lNode] of localMap.entries()) {
    if (!remoteMap.has(id) && !lNode.deleted) {
      macOnly.push(Object.assign({ id, winner: 'mac' }, readTitle(lNode)));
    }
  }

  return {
    phoneOnlyCount: phoneOnly.length,
    macOnlyCount: macOnly.length,
    conflictCount: conflicts.length,
    previewItems: [...phoneOnly.slice(0, 12), ...conflicts.slice(0, 8), ...macOnly.slice(0, 8)],
  };
}

async function pullNearbyPreview(vault, peer) {
  if (!vault || !vault.isUnlocked()) throw new Error('VAULT_LOCKED');
  assertLanPeer(peer);
  const trusted = getTrustedPeers(vault).find((p) => p.deviceId === peer.deviceId || (p.host === peer.host && Number(p.port) === Number(peer.port)));
  let snap;
  try {
    snap = await postJson(`http://${peer.host}:${peer.port}/api/nearby/snapshot`, {
      peerToken: (trusted && trusted.peerToken) || peer.peerToken || '',
    });
  } catch (e) {
    if (String(e.message || '').includes('UNAUTHORIZED_PEER')) {
      removeTrustedPeer(vault, (trusted && trusted.deviceId) || peer.deviceId);
      throw new Error('PEER_PAIR_EXPIRED');
    }
    throw e;
  }
  const diff = summarizeNodeDiff(vault, snap.nodes || []);
  return {
    ok: true,
    peer: {
      deviceId: snap.deviceId || peer.deviceId,
      name: snap.name || peer.name,
      platform: snap.platform || peer.platform,
      host: peer.host,
      port: Number(peer.port),
    },
    remoteNodeCount: (snap.nodes || []).filter((n) => !n.deleted).length,
    diff,
  };
}

async function mergeNearbyPeer(vault, peer) {
  if (!vault || !vault.isUnlocked()) throw new Error('VAULT_LOCKED');
  assertLanPeer(peer);
  const trusted = getTrustedPeers(vault).find((p) => p.deviceId === peer.deviceId || (p.host === peer.host && Number(p.port) === Number(peer.port)));
  const token = (trusted && trusted.peerToken) || peer.peerToken || '';

  const snap = await postJson(`http://${peer.host}:${peer.port}/api/nearby/snapshot`, { peerToken: token });
  if (snap.vaultKeys && snap.vaultKeys.gk && snap.vaultKeys.sk && typeof vault.adoptVaultKeys === 'function') {
    vault.adoptVaultKeys(
      Buffer.from(String(snap.vaultKeys.gk), 'base64'),
      Buffer.from(String(snap.vaultKeys.sk), 'base64')
    );
  }
  if (snap.aiConfigEnc && !vault.raw.aiConfigEnc) {
    vault.raw.aiConfigEnc = snap.aiConfigEnc;
  }
  const mergedN = mergeEncryptedList(vault.raw.nodes, snap.nodes || []);
  const mergedE = mergeEncryptedList(vault.raw.edges, snap.edges || []);
  vault.raw.nodes = mergedN.list;
  vault.raw.edges = mergedE.list;
  vault.raw.lastSyncedAt = Date.now();
  vault.appendAudit({
    agentId: 'nearby_sync',
    action: 'nearby_merge',
    domainOrCmd: `${snap.name || peer.host} (+${mergedN.updated}N/+${mergedE.updated}E)`,
    decision: 'synced_nearby',
  });
  vault._persist();

  // 将合并后的全量密文回推给手机，双端保持完全一致
  await postJson(`http://${peer.host}:${peer.port}/api/nearby/apply`, {
    peerToken: token,
    envelope: vault.raw.envelope,
    nodes: vault.raw.nodes,
    edges: vault.raw.edges,
    syncedAt: vault.raw.lastSyncedAt,
  });

  return {
    ok: true,
    pulledNodes: mergedN.updated,
    pulledEdges: mergedE.updated,
    totalNodes: vault.raw.nodes.filter((n) => !n.deleted).length,
    syncedAt: vault.raw.lastSyncedAt,
  };
}

// ==================== Mac 端被动近场响应器（让手机端也能主动发现并双向同步 Mac） ====================
function startMacNearbyResponder(vault, lanPort = 4178) {
  const pairCode = String(Math.floor(100000 + crypto.randomInt(0, 900000)));
  const tokenFile = vault && vault.vaultPath ? path.join(path.dirname(vault.vaultPath), 'keygraph-nearby-tokens.json') : '';
  const loadSavedTokens = () => {
    try {
      if (tokenFile && fs.existsSync(tokenFile)) {
        const arr = JSON.parse(fs.readFileSync(tokenFile, 'utf8'));
        if (Array.isArray(arr)) return new Set(arr.map(String));
      }
    } catch (e) {}
    return new Set();
  };
  const macTokens = loadSavedTokens();
  const pendingPairs = new Map();
  const persistTokens = () => {
    try {
      if (tokenFile) fs.writeFileSync(tokenFile, JSON.stringify(Array.from(macTokens)), 'utf8');
    } catch (e) {}
  };
  const getPendingPairs = () => {
    const now = Date.now();
    const out = [];
    for (const [id, r] of pendingPairs.entries()) {
      if (now - r.createdAt > 120000) { pendingPairs.delete(id); continue; }
      if (r.status === 'pending') out.push({ reqId: r.reqId, deviceId: r.deviceId, name: r.name, platform: r.platform, host: r.host });
    }
    return out;
  };
  const decidePendingPair = (reqId, approve) => {
    const r = pendingPairs.get(String(reqId || ''));
    if (!r) return { ok: false, error: '配对请求已过期' };
    if (!approve) { r.status = 'rejected'; return { ok: true, status: 'rejected' }; }
    const tok = 'mactok_' + crypto.randomBytes(12).toString('hex');
    macTokens.add(tok);
    persistTokens();
    if (r.deviceId) {
      saveTrustedPeer(vault, {
        deviceId: r.deviceId,
        name: r.name || 'Mobile',
        platform: r.platform || 'Mobile',
        host: r.host,
        port: Number(r.port) || 4179,
        peerToken: r.phoneToken || '',
      });
    }
    r.peerToken = tok;
    r.status = 'approved';
    return { ok: true, status: 'approved', peerToken: tok };
  };
  const srv = http.createServer((req, res) => {
    const remoteIp = String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
    if (!isPrivateLanHost(remoteIp)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      return res.end('{"error":"PUBLIC_NETWORK_BLOCKED"}');
    }
    let bodyStr = '';
    req.on('data', (c) => { bodyStr += c; });
    req.on('end', () => {
      const send = (status, obj) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(obj));
      };
      try {
        const body = bodyStr ? JSON.parse(bodyStr) : {};
        if (req.url === '/api/nearby/ping') {
          return send(200, { ok: true, name: os.hostname(), platform: 'macOS' });
        }
        if (req.url === '/api/nearby/pair-request') {
          const reqId = String(body.reqId || ('req_' + crypto.randomBytes(6).toString('hex')));
          pendingPairs.set(reqId, {
            reqId,
            deviceId: String(body.deviceId || ''),
            name: String(body.name || '手机设备'),
            platform: String(body.platform || 'Mobile'),
            host: remoteIp,
            port: Number(body.port) || 4179,
            phoneToken: String(body.phoneToken || ''),
            status: 'pending',
            peerToken: '',
            createdAt: Date.now(),
          });
          return send(200, { ok: true, pending: true, reqId });
        }
        if (req.url === '/api/nearby/pair-status') {
          const r = pendingPairs.get(String(body.reqId || ''));
          if (!r) return send(200, { status: 'expired' });
          return send(200, { status: r.status, peerToken: r.peerToken || '', deviceId: 'mac_' + os.hostname(), name: os.hostname(), platform: 'macOS' });
        }
        if (req.url === '/api/nearby/pair-ack') {
          if (String(body.pairCode || '').trim() !== pairCode) {
            return send(403, { ok: false, error: '配对码不匹配' });
          }
          const tok = 'mactok_' + crypto.randomBytes(12).toString('hex');
          macTokens.add(tok);
          persistTokens();
          if (body.deviceId) {
            saveTrustedPeer(vault, {
              deviceId: String(body.deviceId),
              name: String(body.name || 'Mobile'),
              platform: String(body.platform || 'Mobile'),
              host: remoteIp,
              port: Number(body.port) || 4179,
              peerToken: String(body.phoneToken || ''),
            });
          }
          return send(200, { ok: true, deviceId: 'mac_' + os.hostname(), name: os.hostname(), platform: 'macOS', peerToken: tok });
        }
        if (!vault || !vault.exists()) {
          return send(404, { error: 'VAULT_NOT_FOUND' });
        }
        const tok = String(body.peerToken || '');
        if (!tok || !macTokens.has(tok)) {
          return send(401, { error: 'UNAUTHORIZED_PEER' });
        }
        if (req.url === '/api/nearby/snapshot') {
          const disk = vault.raw || JSON.parse(require('fs').readFileSync(vault.vaultPath, 'utf8'));
          return send(200, {
            deviceId: 'mac_' + os.hostname(),
            name: os.hostname(),
            platform: 'macOS',
            recoveryKey: vault.isUnlocked() ? (vault.recoveryKey || '') : '',
            vaultKeys: (vault.isUnlocked() && vault.keys) ? {
              gk: vault.keys.graphKey.toString('base64'),
              sk: vault.keys.secretKey.toString('base64'),
            } : null,
            envelope: disk.envelope,
            aiConfigEnc: disk.aiConfigEnc || null,
            nodes: disk.nodes || [],
            edges: disk.edges || [],
          });
        }
        if (req.url === '/api/nearby/apply') {
          if (vault.isUnlocked()) {
            const mN = mergeEncryptedList(vault.raw.nodes, body.nodes || []);
            const mE = mergeEncryptedList(vault.raw.edges, body.edges || []);
            vault.raw.nodes = mN.list;
            vault.raw.edges = mE.list;
            vault.raw.lastSyncedAt = Date.now();
            vault._persist();
          }
          return send(200, { ok: true });
        }
        return send(404, { error: 'NOT_FOUND' });
      } catch (e) {
        return send(400, { error: e.message });
      }
    });
  });

  let bonjourProc = null;
  srv.on('error', () => {});
  srv.listen(lanPort, '0.0.0.0', () => {
    if (process.platform === 'darwin') {
      try {
        bonjourProc = spawn('dns-sd', [
          '-R', `KeyGraph-${os.hostname().replace(/\.local$/i, '')}`,
          SERVICE_TYPE, 'local.', String(lanPort), 'platform=macOS',
        ], { stdio: 'ignore' });
      } catch (e) {}
    }
  });

  return {
    pairCode,
    lanPort,
    getPendingPairs,
    decidePendingPair,
    close: () => {
      try { if (bonjourProc) bonjourProc.kill(); } catch (e) {}
      try { srv.close(); } catch (e) {}
    },
  };
}

module.exports = {
  SERVICE_TYPE,
  isPrivateLanHost,
  getLanAddresses,
  getTrustedPeers,
  saveTrustedPeer,
  removeTrustedPeer,
  discoverNearbyPeers,
  pairNearbyPeer,
  pullNearbyPreview,
  mergeNearbyPeer,
  startMacNearbyResponder,
};
