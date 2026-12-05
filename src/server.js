// KeyGraph（灵钥）· 本地零知识主控台 HTTP 服务（严格绑定 127.0.0.1 回环地址）
const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync, spawn } = require('child_process');
const { KeyGraphVault, EDGE_RELATIONS, RELATION_LABELS, seedDemoGraph } = require('./core/vault');
const { execWithEnv, BrowserFillBroker } = require('./core/broker');
const { generateTOTP } = require('./core/totp');
const { syncVaultWithRelay } = require('./core/sync');
const {
  getLanAddresses,
  discoverNearbyPeers,
  removeTrustedPeer,
  pairNearbyPeer,
  pullNearbyPreview,
  mergeNearbyPeer,
  startMacNearbyResponder,
} = require('./core/nearby-sync');
const { detectIntent, ingestSmartFragments, answerSmartQuery } = require('./core/smart-ai');
const { AiLeaseManager } = require('./core/lease');
const { parseBrowserCsv, scanDownloadsForBrowserCsv, syncAndDedupePasswords, syncLocalChromiumBrowsers } = require('./core/browser-sync');
const { scanVaultForCleanup } = require('./core/ai-cleaner');
const {
  saveKeychainCredentials,
  loadKeychainCredentials,
  hasKeychainCredentials,
  deleteKeychainCredentials,
  recordBioFailure,
  resetBioFailures,
  promptMacBiometric,
} = require('./core/keychain');

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > 2 * 1024 * 1024) reject(new Error('PAYLOAD_TOO_LARGE'));
    });
    req.on('end', () => {
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); } catch (e) { reject(new Error('INVALID_JSON')); }
    });
    req.on('error', reject);
  });
}

function copyToSystemClipboard(text) {
  const val = String(text || '');
  if (!val) return false;
  try {
    if (process.platform === 'darwin') {
      execFileSync('/usr/bin/pbcopy', [], { input: val });
      return true;
    }
    if (process.platform === 'win32') {
      execFileSync('powershell', [
        '-NoProfile', '-NonInteractive', '-Command',
        '[Console]::InputEncoding = [System.Text.Encoding]::UTF8; $t = [Console]::In.ReadToEnd(); Set-Clipboard -Value $t',
      ], { input: val, timeout: 4000 });
      return true;
    }
  } catch (e) {}
  return false;
}

function sendJson(res, status, obj) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, X-KeyGraph-Bio-Token',
  });
  res.end(JSON.stringify(obj));
}

function resolveDefaultVaultPath() {
  const legacyPath = path.join(__dirname, '..', 'data', 'vault.kg.json');
  if (process.platform === 'darwin' || process.platform === 'win32') {
    const baseDir = process.platform === 'darwin'
      ? path.join(os.homedir(), 'Library', 'Application Support', 'KeyGraph')
      : path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'KeyGraph');
    const appSupportVault = path.join(baseDir, 'vault.kg.json');
    try {
      fs.mkdirSync(baseDir, { recursive: true });
      if (!fs.existsSync(appSupportVault) && fs.existsSync(legacyPath)) {
        fs.copyFileSync(legacyPath, appSupportVault);
      }
      return appSupportVault;
    } catch (e) {}
  }
  return legacyPath;
}

function createKeyGraphServer(opts = {}) {
  const port = Number(opts.port || process.env.KEYGRAPH_PORT) || 4177;
  const host = opts.host || process.env.KEYGRAPH_HOST || '127.0.0.1';
  const relayUrl = opts.relayUrl || process.env.KEYGRAPH_RELAY_URL || 'http://127.0.0.1:4188';
  const vaultPath = opts.vaultPath || process.env.KEYGRAPH_VAULT_PATH || resolveDefaultVaultPath();
  const publicDir = opts.publicDir || path.join(__dirname, '..', 'public');
  const extDir = opts.extDir || path.join(__dirname, '..', 'extension');

  const vault = new KeyGraphVault(vaultPath);
  const fillBroker = new BrowserFillBroker();
  const leaseMgr = new AiLeaseManager();
  let lastDeletedBatch = [];
  let pendingEnrollCreds = null;
  const manualNearbyPeers = new Map();
  const macResponder = opts.disableNearbyResponder ? null : startMacNearbyResponder(vault, opts.nearbyPort != null ? opts.nearbyPort : 4178);

  const server = http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') return sendJson(res, 200, { ok: true });
    const urlObj = new URL(req.url, `http://127.0.0.1:${port}`);
    const pathname = urlObj.pathname;

    try {
      if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        const html = fs.readFileSync(path.join(publicDir, 'index.html'), 'utf8');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }
      if (req.method === 'GET' && (pathname === '/mobile' || pathname === '/mobile.html')) {
        const html = fs.readFileSync(path.join(publicDir, 'mobile.html'), 'utf8');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }
      if (req.method === 'GET' && (pathname === '/menubar' || pathname === '/menubar.html')) {
        const html = fs.readFileSync(path.join(publicDir, 'menubar.html'), 'utf8');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }
      if (req.method === 'GET' && (pathname === '/spotlight' || pathname === '/spotlight.html')) {
        const html = fs.readFileSync(path.join(publicDir, 'spotlight.html'), 'utf8');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }

      // 本机偏好设置（如「复制密码需二次验证」），持久化在金库同目录，不含机密
      const prefsPath = path.join(path.dirname(vaultPath), 'keygraph-prefs.json');
      const readPrefs = () => {
        try { return JSON.parse(fs.readFileSync(prefsPath, 'utf8')) || {}; } catch (e) { return {}; }
      };
      if (req.method === 'GET' && pathname === '/api/prefs') {
        const p = readPrefs();
        return sendJson(res, 200, { ok: true, prefs: { copyRequireAuth: p.copyRequireAuth !== false } });
      }
      if (req.method === 'POST' && pathname === '/api/prefs') {
        if (!vault.isUnlocked()) return sendJson(res, 401, { error: 'VAULT_LOCKED' });
        const body = await readBody(req);
        const prefs = Object.assign(readPrefs(), { copyRequireAuth: !!body.copyRequireAuth });
        fs.writeFileSync(prefsPath, JSON.stringify(prefs, null, 2), 'utf8');
        return sendJson(res, 200, { ok: true, prefs });
      }

      if (req.method === 'GET' && pathname === '/api/status') {
        const bioBound = vault.exists() && hasKeychainCredentials(vaultPath);
        return sendJson(res, 200, {
          exists: vault.exists(),
          unlocked: vault.isUnlocked(),
          biometricAvailable: bioBound,
          canEnrollBiometric: (process.platform === 'darwin' || process.platform === 'win32') && vault.isUnlocked() && !bioBound && !!pendingEnrollCreds,
          vaultPath,
          extensionPath: extDir,
          mcpCommand: `node ${path.join(__dirname, 'mcp-server.js')}`,
          relations: RELATION_LABELS,
        });
      }

      // 原生系统剪贴板写入兜底（彻底规避 WKWebView / 非 HTTPS 异步 fetch 后 navigator.clipboard 权限拦截！）
      if (req.method === 'POST' && pathname === '/api/clipboard') {
        const body = await readBody(req);
        const copied = copyToSystemClipboard(body.text || '');
        return sendJson(res, 200, { ok: true, copied });
      }

      if (req.method === 'POST' && pathname === '/api/extension/open-folder') {
        try {
          if (process.platform === 'darwin') {
            spawn('open', [extDir], { detached: true, stdio: 'ignore' }).unref();
            try { execFileSync('pbcopy', [], { input: extDir }); } catch (e) {}
          } else if (process.platform === 'win32') {
            spawn('explorer', [extDir], { detached: true, stdio: 'ignore' }).unref();
          } else {
            spawn('xdg-open', [extDir], { detached: true, stdio: 'ignore' }).unref();
          }
        } catch (e) {}
        return sendJson(res, 200, { ok: true, extensionPath: extDir, copied: process.platform === 'darwin' });
      }

      if (req.method === 'GET' && pathname === '/api/browsers/installed') {
        const candidates = [
          { id: 'chrome', name: 'Google Chrome', appName: 'Google Chrome', extUrl: 'chrome://extensions', paths: ['/Applications/Google Chrome.app', path.join(os.homedir(), 'Applications/Google Chrome.app')] },
          { id: 'edge', name: 'Microsoft Edge', appName: 'Microsoft Edge', extUrl: 'edge://extensions', paths: ['/Applications/Microsoft Edge.app', path.join(os.homedir(), 'Applications/Microsoft Edge.app')] },
          { id: 'arc', name: 'Arc', appName: 'Arc', extUrl: 'arc://extensions', paths: ['/Applications/Arc.app', path.join(os.homedir(), 'Applications/Arc.app')] },
          { id: 'brave', name: 'Brave Browser', appName: 'Brave Browser', extUrl: 'brave://extensions', paths: ['/Applications/Brave Browser.app', path.join(os.homedir(), 'Applications/Brave Browser.app')] },
          { id: 'chromium', name: 'Chromium', appName: 'Chromium', extUrl: 'chrome://extensions', paths: ['/Applications/Chromium.app', path.join(os.homedir(), 'Applications/Chromium.app')] },
        ];
        const installed = candidates
          .map((b) => {
            const foundPath = b.paths.find((p) => fs.existsSync(p));
            return foundPath ? { id: b.id, name: b.name, extUrl: b.extUrl, appPath: foundPath } : null;
          })
          .filter(Boolean);
        return sendJson(res, 200, { ok: true, browsers: installed });
      }

      if (req.method === 'POST' && pathname === '/api/extension/install-open') {
        const body = await readBody(req);
        const browserMap = {
          chrome: { name: 'Google Chrome', appName: 'Google Chrome', extUrl: 'chrome://extensions', paths: ['/Applications/Google Chrome.app', path.join(os.homedir(), 'Applications/Google Chrome.app')] },
          edge: { name: 'Microsoft Edge', appName: 'Microsoft Edge', extUrl: 'edge://extensions', paths: ['/Applications/Microsoft Edge.app', path.join(os.homedir(), 'Applications/Microsoft Edge.app')] },
          arc: { name: 'Arc', appName: 'Arc', extUrl: 'arc://extensions', paths: ['/Applications/Arc.app', path.join(os.homedir(), 'Applications/Arc.app')] },
          brave: { name: 'Brave Browser', appName: 'Brave Browser', extUrl: 'brave://extensions', paths: ['/Applications/Brave Browser.app', path.join(os.homedir(), 'Applications/Brave Browser.app')] },
          chromium: { name: 'Chromium', appName: 'Chromium', extUrl: 'chrome://extensions', paths: ['/Applications/Chromium.app', path.join(os.homedir(), 'Applications/Chromium.app')] },
        };
        const target = browserMap[String(body.browserId || '')];
        if (!target) return sendJson(res, 400, { ok: false, error: '不支持的浏览器类型' });
        const appPath = target.paths.find((p) => fs.existsSync(p));
        if (!appPath) return sendJson(res, 404, { ok: false, error: `未在本机检测到 ${target.name}` });
        try {
          if (process.platform === 'darwin') {
            try { execFileSync('pbcopy', [], { input: target.extUrl }); } catch (e) {}
            let tabOpened = false;
            // 优先通过 AppleScript 在已运行的浏览器中直接新建扩展页标签
            try {
              const script = [
                `tell application "${target.appName}"`,
                '  activate',
                '  if (count of windows) = 0 then make new window',
                `  make new tab at end of tabs of front window with properties {URL:"${target.extUrl}"}`,
                'end tell',
              ].join('\n');
              execFileSync('osascript', ['-e', script], { timeout: 4000 });
              tabOpened = true;
            } catch (e) {}
            if (!tabOpened) {
              spawn('open', ['-a', appPath, '--args', target.extUrl], { detached: true, stdio: 'ignore' }).unref();
            }
            // 用 open -R 选中 extension 文件夹本身，方便直接整包拖入浏览器扩展页
            spawn('open', ['-R', extDir], { detached: true, stdio: 'ignore' }).unref();
          }
        } catch (e) {}
        return sendJson(res, 200, { ok: true, browserName: target.name, extUrl: target.extUrl, extensionPath: extDir });
      }

      if (req.method === 'GET' && pathname === '/api/extension/download') {
        const tmpZip = path.join(os.tmpdir(), `keygraph-extension-${Date.now()}.zip`);
        try {
          execFileSync('zip', ['-r', '-q', tmpZip, '.'], { cwd: extDir });
          const buf = fs.readFileSync(tmpZip);
          fs.unlinkSync(tmpZip);
          res.writeHead(200, {
            'Content-Type': 'application/zip',
            'Content-Disposition': 'attachment; filename="keygraph-chrome-extension.zip"',
            'Content-Length': buf.length,
          });
          res.end(buf);
          return;
        } catch (err) {
          return sendJson(res, 500, { error: 'ZIP_PACK_FAILED: ' + err.message });
        }
      }

      if (req.method === 'POST' && pathname === '/api/vault/init') {
        const body = await readBody(req);
        if (!body.masterPassword || String(body.masterPassword).length < 4) {
          return sendJson(res, 400, { error: '主密码至少需要 4 位字符' });
        }
        const mp = String(body.masterPassword);
        const customSk = body.secretKey !== undefined ? String(body.secretKey) : undefined;
        const { secretKey } = vault.initVault(mp, customSk);
        if (body.seedDemo !== false) seedDemoGraph(vault);
        // 首次创建时不直接写钥匙串，等用户主动验证指纹后再加入
        pendingEnrollCreds = { masterPassword: mp, secretKey };
        return sendJson(res, 200, {
          ok: true,
          secretKey,
          biometricAvailable: false,
          canEnrollBiometric: (process.platform === 'darwin' || process.platform === 'win32'),
        });
      }

      if (req.method === 'POST' && pathname === '/api/vault/unlock') {
        const body = await readBody(req);
        const mp = String(body.masterPassword || '');
        let sk = String(body.secretKey || '');
        try {
          vault.unlock(mp, sk);
        } catch (firstErr) {
          if (!sk) {
            const kc = loadKeychainCredentials(vaultPath);
            if (kc && kc.secretKey) {
              sk = kc.secretKey;
              vault.unlock(mp, sk);
            } else {
              throw firstErr;
            }
          } else {
            throw firstErr;
          }
        }
        pendingEnrollCreds = { masterPassword: mp, secretKey: sk };
        const alreadyBound = hasKeychainCredentials(vaultPath);
        if (alreadyBound) {
          // 若此前已开启指纹但修改/重验了密码，同步刷新钥匙串并清零失败计数
          saveKeychainCredentials(vaultPath, pendingEnrollCreds);
        }
        return sendJson(res, 200, {
          ok: true,
          biometricAvailable: alreadyBound,
          canEnrollBiometric: (process.platform === 'darwin' || process.platform === 'win32') && !alreadyBound,
        });
      }

      // 首次密码登录后主动验证真实指纹加入快捷解锁（若用户不验证则绝不写入钥匙串，坚持使用密码！）
      if (req.method === 'POST' && pathname === '/api/vault/biometric-enroll') {
        if (!vault.isUnlocked() || !pendingEnrollCreds) {
          return sendJson(res, 401, { error: '请先使用总密码解锁后再验证录入指纹' });
        }
        const bioRes = await promptMacBiometric('请验证 Touch ID 指纹以开启灵钥快捷解锁', 'enroll');
        if (!bioRes.ok) {
          const msg = bioRes.reason === 'unavailable'
            ? '本机未开启或未录入系统 Touch ID 指纹，将继续使用总密码保护'
            : '未完成指纹验证，将继续使用总密码保护';
          return sendJson(res, 400, { ok: false, reason: bioRes.reason, error: msg });
        }
        const saved = saveKeychainCredentials(vaultPath, pendingEnrollCreds);
        if (!saved) return sendJson(res, 500, { error: '写入 macOS 系统钥匙串失败' });
        vault.appendAudit({ agentId: 'touch_id', action: 'biometric_enroll', decision: 'enrolled_biometric' });
        return sendJson(res, 200, { ok: true, biometricAvailable: true });
      }

      if (req.method === 'POST' && pathname === '/api/vault/biometric-disable') {
        if (!vault.isUnlocked()) return sendJson(res, 401, { error: 'VAULT_LOCKED' });
        deleteKeychainCredentials(vaultPath);
        vault.appendAudit({ agentId: 'touch_id', action: 'biometric_disable', decision: 'revoked_by_user' });
        return sendJson(res, 200, { ok: true, biometricAvailable: false });
      }

      // 已加入指纹后的默认纯指纹解锁；连续错次自动从钥匙串彻底删除指纹凭据并强制回退输入总密码！
      if (req.method === 'POST' && pathname === '/api/vault/biometric-unlock') {
        if (!vault.exists()) return sendJson(res, 404, { error: 'VAULT_NOT_FOUND' });
        if (vault.isUnlocked()) return sendJson(res, 200, { ok: true, alreadyUnlocked: true });
        const creds = loadKeychainCredentials(vaultPath);
        if (!creds) {
          return sendJson(res, 404, {
            ok: false,
            biometricAvailable: false,
            error: '尚未开启指纹快捷解锁，请输入总密码登录',
          });
        }

        const bioRes = await promptMacBiometric('请验证 Touch ID 指纹解锁灵钥 KeyGraph', 'unlock');
        if (bioRes.ok) {
          resetBioFailures(vaultPath);
          vault.unlock(creds.masterPassword, creds.secretKey);
          pendingEnrollCreds = creds;
          vault.appendAudit({ agentId: 'touch_id', action: 'biometric_unlock', decision: 'approved_biometric' });
          return sendJson(res, 200, { ok: true });
        }

        // 错次熔断清除：
        // - auth_failed: macOS Touch ID 弹窗内已连续 3 次指纹不匹配 (weight=3)
        // - biometry_lockout / unavailable: 指纹硬件锁定或系统指纹已被移除 (weight=3)
        if (bioRes.reason === 'auth_failed' || bioRes.reason === 'biometry_lockout' || bioRes.reason === 'unavailable') {
          const fails = recordBioFailure(vaultPath, 3);
          if (fails >= 3) {
            deleteKeychainCredentials(vaultPath);
            return sendJson(res, 403, {
              ok: false,
              revoked: true,
              biometricAvailable: false,
              reason: bioRes.reason,
              error: '指纹连续多次验证不匹配，已自动删除指纹快捷授权！请输入总密码重新验证（登录后可重新绑定指纹）。',
            });
          }
        }

        if (bioRes.reason === 'fallback_password') {
          return sendJson(res, 401, {
            ok: false,
            fallbackPassword: true,
            biometricAvailable: true,
            reason: 'fallback_password',
            error: '已切换为总密码验证',
          });
        }

        return sendJson(res, 401, {
          ok: false,
          cancelled: true,
          biometricAvailable: true,
          reason: bioRes.reason || 'cancelled',
          error: '指纹验证已取消，可点击重试指纹或改用总密码解锁',
        });
      }

      // 复制密码前的二次验证：默认走 Touch ID；选择「改用总密码」时校验总密码
      if (req.method === 'POST' && pathname === '/api/vault/verify') {
        if (!vault.isUnlocked()) return sendJson(res, 401, { error: 'VAULT_LOCKED' });
        const body = await readBody(req);
        if (body.masterPassword) {
          let ok = false;
          if (pendingEnrollCreds) {
            ok = String(body.masterPassword) === pendingEnrollCreds.masterPassword;
          } else {
            const creds = loadKeychainCredentials(vaultPath);
            if (creds) {
              try { vault.unlock(String(body.masterPassword), creds.secretKey); ok = true; } catch (e) {}
            }
          }
          if (!ok) return sendJson(res, 401, { ok: false, error: '总密码不正确' });
          return sendJson(res, 200, { ok: true });
        }
        const bioRes = await promptMacBiometric('请验证 Touch ID 指纹以授权查看与复制密码', 'verify');
        if (bioRes.ok) return sendJson(res, 200, { ok: true });
        return sendJson(res, 401, {
          ok: false,
          reason: bioRes.reason || 'cancelled',
          fallbackPassword: bioRes.reason === 'fallback_password',
          error: bioRes.reason === 'fallback_password' ? '请输入总密码验证' : '指纹验证未完成或已取消',
        });
      }

      if (req.method === 'POST' && pathname === '/api/vault/lock') {
        pendingEnrollCreds = null;
        vault.lock();
        return sendJson(res, 200, { ok: true });
      }

      if (!vault.isUnlocked()) {
        return sendJson(res, 401, { error: 'VAULT_LOCKED' });
      }

      if (req.method === 'GET' && pathname === '/api/graph') {
        const unmask = urlObj.searchParams.get('unmask') === '1';
        return sendJson(res, 200, {
          graph: vault.getGraph({ unmask }),
          blacklist: vault.getBlacklist(),
          canUndoCount: lastDeletedBatch.length,
          audit: vault.securityAudit(),
          drafts: vault.listDrafts(),
          pendingFills: fillBroker.listPending(),
          leases: leaseMgr.listLeases(),
          aiConfig: vault.getAiConfig(true),
          logs: vault.getAuditLogs(30),
        });
      }

      // 万能对话框入口：一句话自动判断是「碎片记录/增量合并」还是「提问整理输出」
      if (req.method === 'POST' && pathname === '/api/smart/command') {
        const body = await readBody(req);
        const text = String(body.text || '').trim();
        if (!text) return sendJson(res, 400, { error: '请输入内容' });
        const aiCfg = vault.getAiConfig(false);
        const mode = body.mode === 'ingest' || body.mode === 'query' ? body.mode : detectIntent(text);
        const result = mode === 'ingest'
          ? await ingestSmartFragments(vault, text, aiCfg)
          : await answerSmartQuery(vault, text, aiCfg);
        return sendJson(res, 200, { ok: true, result });
      }

      // 内置 AI 模型配置（加密保存在本地金库）
      if (req.method === 'GET' && pathname === '/api/ai/config') {
        const unmask = urlObj.searchParams.get('unmask') === '1';
        return sendJson(res, 200, { ok: true, config: vault.getAiConfig(!unmask) });
      }
      if (req.method === 'POST' && pathname === '/api/ai/config') {
        const body = await readBody(req);
        const config = vault.saveAiConfig(body);
        return sendJson(res, 200, { ok: true, config });
      }

      // 外部 AI 限时/限次凭证借用租约管理
      if (req.method === 'GET' && pathname === '/api/leases') {
        return sendJson(res, 200, { ok: true, leases: leaseMgr.listLeases() });
      }
      if (req.method === 'POST' && pathname === '/api/leases') {
        const body = await readBody(req);
        const lease = leaseMgr.createLease(vault, body);
        return sendJson(res, 200, { ok: true, lease });
      }
      if (req.method === 'POST' && pathname.startsWith('/api/leases/') && pathname.endsWith('/revoke')) {
        const id = pathname.slice('/api/leases/'.length, -'/revoke'.length);
        return sendJson(res, 200, { ok: leaseMgr.revokeLease(vault, id) });
      }
      if (req.method === 'POST' && pathname === '/api/leases/consume') {
        const body = await readBody(req);
        const out = leaseMgr.consumeLease(vault, body);
        return sendJson(res, 200, out);
      }

      // AI 智能分类与垃圾/工作号清理中心
      if (req.method === 'POST' && pathname === '/api/ai/clean/scan') {
        const body = await readBody(req);
        const plan = scanVaultForCleanup(vault, body.instruction || '');
        return sendJson(res, 200, { ok: true, plan, canUndoCount: lastDeletedBatch.length });
      }
      if (req.method === 'POST' && pathname === '/api/ai/clean/apply') {
        const body = await readBody(req);
        const ids = Array.isArray(body.nodeIds) ? body.nodeIds : [];
        if (body.action === 'delete') {
          const out = vault.batchDelete(ids);
          if (out.deletedIds.length > 0) lastDeletedBatch = out.deletedIds;
          return sendJson(res, 200, { ok: true, out, canUndoCount: lastDeletedBatch.length });
        }
        if (body.action === 'categorize') {
          const out = vault.batchCategorize(ids, body.category || 'work');
          return sendJson(res, 200, { ok: true, out });
        }
        return sendJson(res, 400, { error: 'UNKNOWN_CLEAN_ACTION' });
      }
      if (req.method === 'POST' && pathname === '/api/ai/clean/undo') {
        if (!lastDeletedBatch.length) return sendJson(res, 400, { error: '暂无可撤销的清理记录' });
        const out = vault.batchRestore(lastDeletedBatch);
        lastDeletedBatch = [];
        return sendJson(res, 200, { ok: true, out });
      }

      if (req.method === 'GET' && pathname.startsWith('/api/totp/')) {
        const id = pathname.slice('/api/totp/'.length);
        const sec = vault.revealSecretForBroker(id, { agentId: 'human_console', action: 'generate_totp', decision: 'approved_human' });
        if (!sec || !sec.totpSeed) return sendJson(res, 404, { error: 'NO_TOTP_SEED' });
        return sendJson(res, 200, { ok: true, totp: generateTOTP(sec.totpSeed) });
      }

      if (req.method === 'POST' && pathname === '/api/bridge/request') {
        const body = await readBody(req);
        const reqObj = fillBroker.requestFill(vault, { agentId: body.agentId || 'mcp_agent', nodeId: body.nodeId, targetUrl: body.targetUrl });
        return sendJson(res, 200, { ok: true, request: reqObj });
      }

      if (req.method === 'POST' && pathname.startsWith('/api/bridge/resolve/')) {
        const id = pathname.slice('/api/bridge/resolve/'.length);
        const body = await readBody(req);
        const out = fillBroker.resolveRequest(vault, id, !!body.approve);
        return sendJson(res, 200, { ok: true, out });
      }

      if (req.method === 'POST' && pathname === '/api/bridge/consume') {
        const body = await readBody(req);
        const ticket = fillBroker.consumeTicketForOrigin(vault, body.originUrl || '');
        return sendJson(res, 200, { ok: true, ticket });
      }

      if (req.method === 'POST' && pathname === '/api/import/csv') {
        const body = await readBody(req);
        const entries = parseBrowserCsv(body.csv || '', 'manual_csv');
        const summary = syncAndDedupePasswords(vault, entries);
        return sendJson(res, 200, { ok: true, summary });
      }

      // 检测 ~/Downloads 中最近导出的 Chrome / Safari / Edge 密码 CSV
      if (req.method === 'GET' && pathname === '/api/browser-sync/detect') {
        return sendJson(res, 200, { ok: true, files: scanDownloadsForBrowserCsv() });
      }

      // 一键直连读取本机 Chrome / Edge / Arc / Brave 已保存密码（通过系统钥匙串授权）
      if (req.method === 'POST' && pathname === '/api/browser-sync/local') {
        try {
          const out = syncLocalChromiumBrowsers(vault);
          return sendJson(res, 200, { ok: true, ...out });
        } catch (e) {
          return sendJson(res, 400, { ok: false, error: e.message || '读取本地浏览器失败' });
        }
      }

      // 一键同步浏览器密码（支持：自动读取下载目录CSV / 粘贴CSV / Chrome插件实测登录实时同步）+ AI 多密码冲突裁决
      if (req.method === 'POST' && pathname === '/api/browser-sync/import') {
        const body = await readBody(req);
        let entries = [];
        if (Array.isArray(body.entries)) {
          entries = body.entries;
        } else if (body.filePath) {
          // 仅允许读取 ~/Downloads 下的 CSV 文件（防越权路径遍历）
          const dlDir = path.resolve(os.homedir(), 'Downloads');
          const target = path.resolve(String(body.filePath));
          if (!target.startsWith(dlDir + path.sep) || !/\.csv$/i.test(target)) {
            return sendJson(res, 403, { error: '仅允许同步下载目录中的浏览器导出 CSV 文件' });
          }
          const csvText = fs.readFileSync(target, 'utf8');
          entries = parseBrowserCsv(csvText, path.basename(target));
          if (body.shredAfterImport) {
            try { fs.unlinkSync(target); } catch (e) {}
          }
        } else if (body.csv) {
          entries = parseBrowserCsv(body.csv, 'browser_csv');
        }
        const summary = syncAndDedupePasswords(vault, entries);
        return sendJson(res, 200, { ok: true, summary });
      }

      if (req.method === 'POST' && pathname === '/api/sync') {
        const body = await readBody(req);
        const result = await syncVaultWithRelay(vault, body.relayUrl || relayUrl);
        return sendJson(res, 200, { ok: true, result });
      }

      // 近场同步（零公网 · 局域网/热点 Bonjour 自动发现 + 拉取预览 + 双向 CRDT 合并）
      if (req.method === 'GET' && pathname === '/api/nearby/discover') {
        const peers = await discoverNearbyPeers(vault, Array.from(manualNearbyPeers.values()));
        return sendJson(res, 200, {
          ok: true,
          peers,
          lanAddresses: getLanAddresses(),
          port,
          macPairCode: macResponder ? macResponder.pairCode : '',
          macLanPort: macResponder ? macResponder.lanPort : 4178,
        });
      }
      if (req.method === 'POST' && pathname === '/api/nearby/register') {
        const body = await readBody(req);
        if (!body.host || !body.port) return sendJson(res, 400, { error: 'MISSING_PEER_ADDRESS' });
        const devId = String(body.deviceId || `lan_${body.host}_${body.port}`);
        manualNearbyPeers.set(devId, {
          deviceId: devId,
          name: String(body.name || '附近手机'),
          platform: String(body.platform || 'mobile'),
          host: String(body.host).trim(),
          port: Number(body.port),
          via: 'lan',
        });
        return sendJson(res, 200, { ok: true, deviceId: devId });
      }
      if (req.method === 'POST' && pathname === '/api/nearby/pair') {
        const body = await readBody(req);
        const out = await pairNearbyPeer(vault, body);
        return sendJson(res, 200, out);
      }
      if (req.method === 'POST' && pathname === '/api/nearby/pull') {
        const body = await readBody(req);
        const out = await pullNearbyPreview(vault, body);
        return sendJson(res, 200, out);
      }
      if (req.method === 'POST' && pathname === '/api/nearby/merge') {
        const body = await readBody(req);
        const out = await mergeNearbyPeer(vault, body);
        return sendJson(res, 200, out);
      }
      if (req.method === 'GET' && pathname === '/api/nearby/pending-pair') {
        const list = macResponder ? macResponder.getPendingPairs() : [];
        return sendJson(res, 200, { ok: true, pending: list });
      }
      if (req.method === 'POST' && pathname === '/api/nearby/pair-decision') {
        const body = await readBody(req);
        const out = macResponder ? macResponder.decidePendingPair(body.reqId, !!body.approve) : { ok: false, error: 'NOT_READY' };
        return sendJson(res, 200, out);
      }
      if (req.method === 'POST' && pathname === '/api/nearby/remove') {
        const body = await readBody(req);
        const id = String(body.deviceId || '');
        manualNearbyPeers.delete(id);
        const out = removeTrustedPeer(vault, id);
        return sendJson(res, 200, { ok: true, ...out });
      }

      if (req.method === 'GET' && pathname === '/api/accounts/lookup') {
        const out = vault.findNodesByAccount(urlObj.searchParams.get('q') || '');
        return sendJson(res, 200, { ok: true, ...out });
      }

      if (req.method === 'POST' && pathname === '/api/nodes') {
        const body = await readBody(req);
        const node = vault.addNode(body);
        if (node && node.kind === 'account') {
          const rawUser = String((body.secret && body.secret.username) || body.identifierHint || '').trim();
          vault._ensureIdentityForAccount(node.id, rawUser);
        }
        return sendJson(res, 200, { ok: true, node });
      }

      // 单条/多条直接删除（支持同时拉黑域名，且全部可一键撤销！）
      if (req.method === 'POST' && pathname === '/api/nodes/delete') {
        const body = await readBody(req);
        const ids = Array.isArray(body.nodeIds) ? body.nodeIds : (body.nodeId ? [body.nodeId] : []);
        const delOut = ids.length ? vault.batchDelete(ids) : { deletedCount: 0, deletedIds: [] };
        let blockOut = null;
        if (body.addToBlacklist && body.patterns) {
          blockOut = vault.addBlacklist(body.patterns, {
            purgeExisting: body.purgeExisting !== false,
            note: body.note || '浏览时拉黑',
          });
        }
        const combinedDeleted = Array.from(new Set([
          ...(delOut.deletedIds || []),
          ...((blockOut && blockOut.purgedIds) || []),
        ]));
        if (combinedDeleted.length > 0) lastDeletedBatch = combinedDeleted;
        return sendJson(res, 200, {
          ok: true,
          deletedCount: combinedDeleted.length,
          deletedIds: combinedDeleted,
          canUndoCount: lastDeletedBatch.length,
          blacklist: blockOut ? blockOut.blacklist : vault.getBlacklist(),
        });
      }

      // 屏蔽网址黑名单管理接口
      if (req.method === 'GET' && pathname === '/api/blacklist') {
        return sendJson(res, 200, { ok: true, blacklist: vault.getBlacklist() });
      }
      if (req.method === 'POST' && pathname === '/api/blacklist') {
        const body = await readBody(req);
        const out = vault.addBlacklist(body.patterns || body.pattern || [], {
          purgeExisting: body.purgeExisting !== false,
          note: body.note || '',
        });
        if (out.purgedIds && out.purgedIds.length > 0) lastDeletedBatch = out.purgedIds;
        return sendJson(res, 200, { ok: true, out, canUndoCount: lastDeletedBatch.length });
      }
      if (req.method === 'POST' && pathname === '/api/blacklist/remove') {
        const body = await readBody(req);
        const out = vault.removeBlacklist(body.pattern || '');
        return sendJson(res, 200, { ok: true, out });
      }

      if (req.method === 'POST' && pathname === '/api/nodes/update-notes') {
        const body = await readBody(req);
        return sendJson(res, 200, vault.updateNodeNotes(body.id, body.notes));
      }

      if (req.method === 'DELETE' && pathname.startsWith('/api/nodes/')) {
        const id = pathname.slice('/api/nodes/'.length);
        const out = vault.batchDelete([id]);
        if (out.deletedIds.length > 0) lastDeletedBatch = out.deletedIds;
        return sendJson(res, 200, { ok: out.deletedCount > 0, canUndoCount: lastDeletedBatch.length });
      }

      if (req.method === 'POST' && pathname === '/api/edges') {
        const body = await readBody(req);
        const edge = vault.addEdge(body);
        return sendJson(res, 200, { ok: true, edge });
      }

      if (req.method === 'GET' && pathname.startsWith('/api/blast/')) {
        const id = pathname.slice('/api/blast/'.length);
        return sendJson(res, 200, { ok: true, result: vault.blastRadius(id) });
      }

      if (req.method === 'POST' && pathname.startsWith('/api/reveal/')) {
        const id = pathname.slice('/api/reveal/'.length);
        const body = await readBody(req);
        const secret = vault.revealSecretForBroker(id, { agentId: 'human_console', action: 'reveal_secret', decision: 'approved_human' });
        let copied = false;
        if (body && body.copyField && secret) {
          const val = body.copyField === 'primary'
            ? (secret.password || secret.apiKey || secret.username || '')
            : (secret[body.copyField] || '');
          if (val) copied = copyToSystemClipboard(val);
        }
        return sendJson(res, 200, { ok: true, secret, copied });
      }

      if (req.method === 'POST' && pathname === '/api/drafts') {
        const body = await readBody(req);
        const draft = vault.proposeDraft(body.agentId || 'quick_note', body.note || '');
        return sendJson(res, 200, { ok: true, draft });
      }

      if (req.method === 'POST' && pathname.startsWith('/api/drafts/')) {
        const id = pathname.slice('/api/drafts/'.length);
        const body = await readBody(req);
        const out = vault.resolveDraft(id, !!body.approve, body.secret || null);
        return sendJson(res, 200, { ok: true, out });
      }

      if (req.method === 'POST' && pathname === '/api/broker/exec-demo') {
        const body = await readBody(req);
        const result = execWithEnv(vault, { agentId: 'console_broker_test', command: body.command, secretNodeIds: body.secretNodeIds || [] });
        return sendJson(res, 200, { ok: true, result });
      }

      sendJson(res, 404, { error: 'NOT_FOUND' });
    } catch (err) {
      sendJson(res, 400, { error: err.message || 'SERVER_ERROR' });
    }
  });

  server.on('close', () => {
    if (macResponder) macResponder.close();
  });

  return { server, port, host, vault };
}

if (require.main === module) {
  const { server, port, host } = createKeyGraphServer();
  server.listen(port, host, () => {
    console.log(`KeyGraph（灵钥）本地主控台已启动：http://${host}:${port}（移动端：/mobile）`);
  });
}

module.exports = { createKeyGraphServer };
