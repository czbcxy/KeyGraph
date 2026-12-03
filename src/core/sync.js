// KeyGraph（灵钥）· 客户端 CRDT 端到端加密同步引擎
// 仅用 GraphKey 派生不可逆的 vaultId 与 authToken，服务端永远无法反推出解密密钥！
const crypto = require('crypto');
const http = require('http');
const https = require('https');

function deriveSyncIdentity(graphKeyBuf) {
  const vaultId = crypto.createHmac('sha256', graphKeyBuf).update('KEYGRAPH_VAULT_ID_V1').digest('hex').slice(0, 24);
  const authToken = crypto.createHmac('sha256', graphKeyBuf).update('KEYGRAPH_SYNC_AUTH_V1').digest('hex');
  return { vaultId, authToken };
}

function postJson(urlStr, payload) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const mod = u.protocol === 'https:' ? https : http;
    const data = Buffer.from(JSON.stringify(payload), 'utf8');
    const req = mod.request(
      {
        hostname: u.hostname,
        port: u.port || (u.protocol === 'https:' ? 443 : 80),
        path: u.pathname + u.search,
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': data.length },
        timeout: 8000,
      },
      (res) => {
        let out = '';
        res.on('data', (c) => { out += c; });
        res.on('end', () => {
          try {
            const parsed = JSON.parse(out || '{}');
            if (res.statusCode >= 200 && res.statusCode < 300) resolve(parsed);
            else reject(new Error(parsed.error || `HTTP_${res.statusCode}`));
          } catch (e) {
            reject(e);
          }
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => { req.destroy(new Error('SYNC_TIMEOUT')); });
    req.write(data);
    req.end();
  });
}

function mergeEncryptedList(localArr, incomingArr) {
  const map = new Map(localArr.map((x) => [x.id, x]));
  let updated = 0;
  for (const item of incomingArr || []) {
    const prev = map.get(item.id);
    if (!prev || (Number(item.updatedAt) || 0) > (Number(prev.updatedAt) || 0)) {
      map.set(item.id, item);
      updated++;
    }
  }
  return { list: Array.from(map.values()), updated };
}

async function syncVaultWithRelay(vault, relayBaseUrl) {
  if (!vault || !vault.isUnlocked()) throw new Error('VAULT_LOCKED');
  const { vaultId, authToken } = deriveSyncIdentity(vault.keys.graphKey);
  const endpoint = `${String(relayBaseUrl || 'http://127.0.0.1:4188').replace(/\/$/, '')}/relay/sync`;

  const res = await postJson(endpoint, {
    vaultId,
    authToken,
    envelope: vault.raw.envelope,
    sinceTs: 0,
    pushNodes: vault.raw.nodes,
    pushEdges: vault.raw.edges,
  });

  const mergedN = mergeEncryptedList(vault.raw.nodes, res.pullNodes);
  const mergedE = mergeEncryptedList(vault.raw.edges, res.pullEdges);
  vault.raw.nodes = mergedN.list;
  vault.raw.edges = mergedE.list;
  vault.raw.lastSyncedAt = res.serverTs || Date.now();
  vault.appendAudit({
    agentId: 'e2ee_sync',
    action: 'cloud_blind_sync',
    domainOrCmd: `${relayBaseUrl} (+${mergedN.updated}N/+${mergedE.updated}E)`,
    decision: 'synced_e2ee',
  });
  vault._persist();

  return {
    ok: true,
    vaultId,
    pulledNodes: mergedN.updated,
    pulledEdges: mergedE.updated,
    totalNodes: vault.raw.nodes.filter((n) => !n.deleted).length,
    totalEdges: vault.raw.edges.filter((e) => !e.deleted).length,
    syncedAt: vault.raw.lastSyncedAt,
  };
}

module.exports = { deriveSyncIdentity, syncVaultWithRelay, mergeEncryptedList, postJson };
