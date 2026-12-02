// KeyGraph（灵钥）· 零知识端到端加密盲同步中继服务器（Blind Sync Relay）
// 安全铁律：服务端只存储与合并密文块（LWW CRDT），绝不接触主密码、恢复密钥或任何明文数据！
const http = require('http');
const fs = require('fs');
const path = require('path');

const RELAY_PORT = Number(process.env.KEYGRAPH_RELAY_PORT) || 4188;
const STORE_PATH = process.env.KEYGRAPH_RELAY_STORE || path.join(__dirname, '..', '..', 'data', 'relay-store.json');

function loadStore(storePath) {
  try {
    if (fs.existsSync(storePath)) return JSON.parse(fs.readFileSync(storePath, 'utf8'));
  } catch (e) {}
  return { vaults: {} };
}

function saveStore(storePath, store) {
  fs.mkdirSync(path.dirname(storePath), { recursive: true });
  fs.writeFileSync(storePath, JSON.stringify(store, null, 2), 'utf8');
}

function mergeLww(mapObj, incomingList) {
  let merged = 0;
  for (const item of incomingList || []) {
    if (!item || !item.id) continue;
    const prev = mapObj[item.id];
    const inTs = Number(item.updatedAt) || 0;
    const prevTs = prev ? (Number(prev.updatedAt) || 0) : -1;
    if (!prev || inTs >= prevTs) {
      mapObj[item.id] = item;
      merged++;
    }
  }
  return merged;
}

function createRelayServer(storePath = STORE_PATH) {
  const store = loadStore(storePath);

  const server = http.createServer((req, res) => {
    const send = (status, obj) => {
      res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
      });
      res.end(JSON.stringify(obj));
    };

    if (req.method === 'OPTIONS') return send(200, { ok: true });
    if (req.method === 'GET' && req.url === '/relay/health') {
      return send(200, { ok: true, service: 'keygraph-blind-sync-relay', vaultsCount: Object.keys(store.vaults).length });
    }

    if (req.method === 'POST' && req.url === '/relay/sync') {
      let bodyStr = '';
      req.on('data', (c) => { bodyStr += c; });
      req.on('end', () => {
        try {
          const body = JSON.parse(bodyStr || '{}');
          const { vaultId, authToken, envelope, sinceTs, pushNodes, pushEdges } = body;
          if (!vaultId || !authToken) return send(400, { error: 'MISSING_VAULT_AUTH' });

          let bucket = store.vaults[vaultId];
          if (!bucket) {
            bucket = {
              authToken,
              envelope: envelope || null,
              nodes: {},
              edges: {},
              updatedAt: Date.now(),
            };
            store.vaults[vaultId] = bucket;
          } else if (bucket.authToken !== authToken) {
            return send(403, { error: 'INVALID_SYNC_TOKEN' });
          }

          if (envelope && !bucket.envelope) bucket.envelope = envelope;
          const mergedNodes = mergeLww(bucket.nodes, pushNodes);
          const mergedEdges = mergeLww(bucket.edges, pushEdges);
          bucket.updatedAt = Date.now();
          saveStore(storePath, store);

          const since = Number(sinceTs) || 0;
          const pullNodes = Object.values(bucket.nodes).filter((n) => (Number(n.updatedAt) || 0) > since);
          const pullEdges = Object.values(bucket.edges).filter((e) => (Number(e.updatedAt) || 0) > since);

          return send(200, {
            ok: true,
            serverTs: Date.now(),
            mergedNodes,
            mergedEdges,
            envelope: bucket.envelope,
            pullNodes,
            pullEdges,
          });
        } catch (err) {
          return send(400, { error: err.message || 'SYNC_ERROR' });
        }
      });
      return;
    }

    send(404, { error: 'NOT_FOUND' });
  });

  return server;
}

if (require.main === module) {
  const srv = createRelayServer(STORE_PATH);
  srv.listen(RELAY_PORT, '127.0.0.1', () => {
    console.log(`KeyGraph 零知识盲同步中继服务已启动：http://127.0.0.1:${RELAY_PORT}`);
  });
}

module.exports = { createRelayServer };
