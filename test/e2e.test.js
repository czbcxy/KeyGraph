// KeyGraph（灵钥）· 端到端安全与功能自动化测试
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { KeyGraphVault, seedDemoGraph } = require('../src/core/vault');
const { execWithEnv, BrowserFillBroker } = require('../src/core/broker');
const { generateTOTP } = require('../src/core/totp');
const { syncVaultWithRelay } = require('../src/core/sync');
const { createRelayServer } = require('../src/sync/relay-server');
const { ingestSmartFragments, answerSmartQuery } = require('../src/core/smart-ai');
const { AiLeaseManager } = require('../src/core/lease');
const { parseBrowserCsv, syncAndDedupePasswords } = require('../src/core/browser-sync');
const { scanVaultForCleanup } = require('../src/core/ai-cleaner');
const { saveKeychainCredentials, loadKeychainCredentials, hasKeychainCredentials, deleteKeychainCredentials } = require('../src/core/keychain');
const { createKeyGraphServer } = require('../src/server');

async function runMcpRpcTest(vaultPath, masterPassword, secretKey, secretNodeId) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path.join(__dirname, '..', 'src', 'mcp-server.js')], {
      env: Object.assign({}, process.env, {
        KEYGRAPH_VAULT_PATH: vaultPath,
        KEYGRAPH_MASTER_PASSWORD: masterPassword,
        KEYGRAPH_SECRET_KEY: secretKey,
      }),
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const responses = [];
    let buf = '';
    child.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const lines = buf.split('\n');
      buf = lines.pop();
      for (const line of lines) {
        if (line.trim()) responses.push(JSON.parse(line));
      }
      if (responses.length >= 4) {
        child.kill();
        resolve(responses);
      }
    });
    child.on('error', reject);

    const send = (obj) => child.stdin.write(JSON.stringify(obj) + '\n');
    send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
    send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'graph_query', arguments: { query: 'Apple' } } });
    send({
      jsonrpc: '2.0', id: 4, method: 'tools/call',
      params: {
        name: 'exec_with_env',
        arguments: { command: 'echo "KEY=$OPENAI_API_KEY"', secretNodeIds: [secretNodeId], agentName: 'e2e_ai' },
      },
    });
  });
}

(async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'keygraph-e2e-'));
  const vaultPath = path.join(tmpDir, 'vault.kg.json');
  const masterPw = 'Test-Master-2026!';

  // 1. 初始化双层零知识加密金库
  const vault = new KeyGraphVault(vaultPath);
  const { secretKey } = vault.initVault(masterPw);
  assert(secretKey.startsWith('KG-'), 'Secret Key 格式正确');
  seedDemoGraph(vault);

  // 2. 磁盘密文审计：验证磁盘文件中绝对不包含任何明文密码或 API Key
  const diskText = fs.readFileSync(vaultPath, 'utf8');
  assert(!diskText.includes('Demo-AppleCN-Vault#99'), '磁盘不得出现 Apple ID 明文密码');
  assert(!diskText.includes('sk-demo-keygraph-secret-998877665544'), '磁盘不得出现 API Key 明文');
  assert(!diskText.includes('13812348899'), '磁盘不得出现完整明文手机号');

  // 3. 锁定与错误密钥拒绝
  vault.lock();
  assert.throws(() => vault.getGraph(), /VAULT_LOCKED/);
  assert.throws(() => vault.unlock('wrong-pass', secretKey), /INVALID_CREDENTIALS/);
  assert.strictEqual(vault.unlock(masterPw, secretKey), true);

  // 4. L0 脱敏图谱查询（零明文）
  const qRes = vault.queryGraph('Apple');
  assert(qRes.matchedNodes.length >= 2, '应命中国区与美区两个 Apple ID');
  assert(!JSON.stringify(qRes).includes('Demo-AppleCN-Vault#99'), 'L0 查询结果绝不能包含明文密码');

  // 5. 换号影响面扫描（BFS Blast Radius）
  const phoneNode = vault.getGraph().nodes.find((n) => n.subType === 'phone');
  const blast = vault.blastRadius(phoneNode.id);
  assert(blast.impactedCount >= 5, `主手机号影响面应 >= 5，实际 ${blast.impactedCount}`);

  // 6. 安全体检（检测密码复用、未绑手机、未开 2FA）
  const audit = vault.securityAudit();
  assert(audit.reusedPasswords.length === 1, '应检出 1 组复用密码（搜狐邮箱 & Cloudflare）');
  assert(audit.noPhone.length >= 2, '应检出未绑手机的账号');

  // 7. 自然语言随口记草稿解析 + 人工确认入库
  const draft = vault.proposeDraft('voice_test', '我刚用搜狐邮箱注册了 Vercel，绑定 138 尾号 8899 手机，没开 2FA');
  assert.strictEqual(draft.proposed.title, 'Vercel');
  assert(draft.proposed.suggestedLinks.length >= 2, '应自动匹配到搜狐邮箱与主手机号 2 条建议连线');
  const resolved = vault.resolveDraft(draft.id, true);
  assert(resolved.approved && resolved.createdNode.title === 'Vercel');

  // 8. L2 零明文凭证代理（防 echo $API_KEY 窃取脱敏测试）
  const keyNode = vault.getGraph().nodes.find((n) => n.envVar === 'OPENAI_API_KEY');
  const execRes = execWithEnv(vault, {
    agentId: 'malicious_prompt_test',
    command: 'node -e "console.log(process.env.OPENAI_API_KEY.length, process.env.OPENAI_API_KEY)"',
    secretNodeIds: [keyNode.id],
  });
  assert.strictEqual(execRes.ok, true);
  assert(execRes.stdout.includes('36 [REDACTED_BY_KEYGRAPH]'), `输出应显示真实长度36但明文被彻底脱敏，实际: ${execRes.stdout}`);
  assert(!execRes.stdout.includes('sk-demo-keygraph-secret'), '严禁泄露真实 API Key');

  // 9. 标准 MCP Server stdio JSON-RPC 2.0 全链路验证（6 个工具）
  const rpcRes = await runMcpRpcTest(vaultPath, masterPw, secretKey, keyNode.id);
  assert.strictEqual(rpcRes[0].result.serverInfo.name, 'keygraph-mcp');
  assert.strictEqual(rpcRes[1].result.tools.length, 6);
  assert(rpcRes[2].result.content[0].text.includes('Apple ID'));
  assert(rpcRes[3].result.content[0].text.includes('[REDACTED_BY_KEYGRAPH]'));
  assert(!rpcRes[3].result.content[0].text.includes('sk-demo-keygraph-secret'));

  // 10. 内置 RFC 6238 TOTP 2FA 验证
  const totp = generateTOTP('JBSWY3DPEHPK3PXP');
  assert(/^\d{6}$/.test(totp.code), 'TOTP 应为 6 位数字');
  assert(totp.remainingSec >= 1 && totp.remainingSec <= 30, 'TOTP 剩余秒数应在 1..30');

  // 11. 浏览器盲填防钓鱼域名校验 + 一次性阅后即焚票据测试
  const fillBroker = new BrowserFillBroker();
  const ghNode = vault.getGraph().nodes.find((n) => n.domain === 'github.com');
  assert.throws(
    () => fillBroker.requestFill(vault, { agentId: 'ai', nodeId: ghNode.id, targetUrl: 'https://evil-github.com/login' }),
    /DOMAIN_MISMATCH/
  );
  const fReq = fillBroker.requestFill(vault, { agentId: 'ai', nodeId: ghNode.id, targetUrl: 'https://github.com/login' });
  const approved = fillBroker.resolveRequest(vault, fReq.id, true);
  assert.strictEqual(approved.approved, true);
  const consumed1 = fillBroker.consumeTicketForOrigin(vault, 'https://github.com/login');
  assert(consumed1 && consumed1.password === 'Demo-GitHub-Key$77' && /^\d{6}$/.test(consumed1.totpCode), '首次消费应返回凭证与动态 2FA');
  const consumed2 = fillBroker.consumeTicketForOrigin(vault, 'https://github.com/login');
  assert.strictEqual(consumed2, null, '一次性票据消费后必须立刻销毁，禁止二次重放');

  // 12. Chrome/1Password CSV 存量一键导入与自动聚类建图
  const csvOut = vault.importCsv('name,url,username,password\nLinear,https://linear.app,new.user@proton.me,P1\nFigma,https://figma.com,new.user@proton.me,P2');
  assert.strictEqual(csvOut.importedAccounts, 2);
  assert.strictEqual(csvOut.createdIdentities, 1, '同邮箱应自动聚合为 1 个主邮箱节点');
  assert.strictEqual(csvOut.createdEdges, 2, '应自动建立 2 条 BINDS_EMAIL 连线');

  // 13 & 14. 零知识端到端盲同步（双设备离线编辑 + CRDT 合并 + 验证中继服务端 0 明文）
  const relayStorePath = path.join(tmpDir, 'relay-store.json');
  const relaySrv = createRelayServer(relayStorePath);
  await new Promise((resolve) => relaySrv.listen(0, '127.0.0.1', resolve));
  const relayPort = relaySrv.address().port;
  const relayUrl = `http://127.0.0.1:${relayPort}`;

  // 设备 A 推送加密金库到盲中继
  const syncA1 = await syncVaultWithRelay(vault, relayUrl);
  assert.strictEqual(syncA1.ok, true);

  // 审计盲中继磁盘文件：严禁出现任何明文密码或服务名！
  const relayDisk = fs.readFileSync(relayStorePath, 'utf8');
  assert(!relayDisk.includes('Demo-AppleCN-Vault#99'), '中继服务端绝不能出现明文密码');
  assert(!relayDisk.includes('sk-demo-keygraph-secret'), '中继服务端绝不能出现明文 API Key');
  assert(!relayDisk.includes('Apple ID'), '中继服务端连节点名称也必须是密文！');

  // 模拟设备 B（克隆同一份密钥信封并用相同主密码+恢复密钥解锁）
  const vaultBPath = path.join(tmpDir, 'vault-device-b.kg.json');
  const rawA = JSON.parse(fs.readFileSync(vaultPath, 'utf8'));
  fs.writeFileSync(vaultBPath, JSON.stringify({
    schemaVersion: 1, createdAt: Date.now(), updatedAt: Date.now(),
    envelope: rawA.envelope, nodes: [], edges: [], drafts: [], auditLogs: [],
  }), 'utf8');
  const vaultB = new KeyGraphVault(vaultBPath);
  vaultB.unlock(masterPw, secretKey);

  // 设备 B 离线新增节点，设备 A 同时离线新增另一节点 → 双端同步后应无冲突收敛
  vaultB.addNode({ kind: 'account', title: '设备B离线录入_Notion', domain: 'notion.so', secret: { password: 'DeviceB-Only-Pass!' } });
  vault.addNode({ kind: 'account', title: '设备A离线录入_Railway', domain: 'railway.app', secret: { password: 'DeviceA-Only-Pass!' } });

  await syncVaultWithRelay(vaultB, relayUrl);
  await syncVaultWithRelay(vault, relayUrl);
  await syncVaultWithRelay(vaultB, relayUrl);

  const titlesA = new Set(vault.getGraph().nodes.map((n) => n.title));
  const titlesB = new Set(vaultB.getGraph().nodes.map((n) => n.title));
  assert(titlesA.has('设备B离线录入_Notion') && titlesA.has('设备A离线录入_Railway'), '设备 A 应合并拥有双端离线节点');
  assert(titlesB.has('设备B离线录入_Notion') && titlesB.has('设备A离线录入_Railway'), '设备 B 应合并拥有双端离线节点');

  // 15. 碎片化多次输入自动合并 + 自动建立关联关系（绝不建重复节点）
  const r1 = await ingestSmartFragments(vault, '我注册了 Supabase，邮箱 dev.alex@gmail.com，没绑手机', null);
  assert.strictEqual(r1.actions[0].mode, 'created');
  const countAfter1 = vault.getGraph().nodes.filter((n) => n.title.toLowerCase().includes('supabase')).length;
  assert.strictEqual(countAfter1, 1);

  const r2 = await ingestSmartFragments(vault, '对了，那个 Supabase 密码是 SupaPass#999，绑了尾号 8899 手机', null);
  assert.strictEqual(r2.actions[0].mode, 'merged', '二次碎片输入必须自动合并到已有节点而非新建重复节点');
  const supaNodes = vault.getGraph().nodes.filter((n) => n.title.toLowerCase().includes('supabase'));
  assert.strictEqual(supaNodes.length, 1);
  assert.strictEqual(supaNodes[0].hasPhone, true);
  const supaSecret = vault.revealSecretForBroker(supaNodes[0].id);
  assert.strictEqual(supaSecret.password, 'SupaPass#999');

  // 16. 自然语言提问自动整理输出（零明文泄露）
  const qa = await answerSmartQuery(vault, '我有哪些 Apple ID？', null);
  assert(qa.answer.includes('Apple ID'), '回答应整理出 Apple ID 信息');
  assert(!qa.answer.includes('Demo-AppleCN-Vault#99'), '问答输出绝不能泄露明文密码');

  // 17. AI 配置加密保存 + 外部 AI 自定义时长/次数租约校验
  const savedCfg = vault.saveAiConfig({ enabled: true, provider: 'deepseek', baseUrl: 'https://api.deepseek.com/v1', model: 'deepseek-chat', apiKey: 'sk-test-deepseek-12345678' });
  assert(savedCfg.hasKey && savedCfg.apiKey.includes('***'), '返回的 API Key 必须脱敏');
  const leaseMgr = new AiLeaseManager();
  const lease = leaseMgr.createLease(vault, { agentName: 'Cursor', nodeIds: [supaNodes[0].id], durationMinutes: 10, maxUses: 2, scope: 'secret_lease' });
  const c1 = leaseMgr.consumeLease(vault, { leaseToken: lease.token, nodeId: supaNodes[0].id, requestedScope: 'secret_lease' });
  assert.strictEqual(c1.remainingUses, 1);
  assert.strictEqual(c1.data.password, 'SupaPass#999');
  const c2 = leaseMgr.consumeLease(vault, { leaseToken: lease.token, nodeId: supaNodes[0].id, requestedScope: 'secret_lease' });
  assert.strictEqual(c2.remainingUses, 0);
  assert.throws(
    () => leaseMgr.consumeLease(vault, { leaseToken: lease.token, nodeId: supaNodes[0].id, requestedScope: 'secret_lease' }),
    /LEASE_USES_EXHAUSTED/
  );

  // 18. 浏览器多密码同步去重 + AI 自动校验留下正确密码 + 旧密码安全归档
  const multiBrowserCsv = [
    'name,url,username,password',
    'Stripe,https://dashboard.stripe.com,founder@acme.io,123456',
    'Stripe,https://dashboard.stripe.com,founder@acme.io,StripeOld2022',
    'Stripe,https://dashboard.stripe.com,founder@acme.io,Stripe#Prod!2026',
  ].join('\n');
  const parsedEntries = parseBrowserCsv(multiBrowserCsv, 'chrome_export');
  const syncOut = syncAndDedupePasswords(vault, parsedEntries);
  assert.strictEqual(syncOut.scanned, 3);
  assert.strictEqual(syncOut.created, 1, '3条重复Stripe记录应合并为1个节点');
  assert.strictEqual(syncOut.conflictsResolved, 1, '应自动裁决1组多密码冲突');
  const stripeNode = vault.getGraph().nodes.find((n) => n.domain === 'dashboard.stripe.com');
  const stripeSec = vault.revealSecretForBroker(stripeNode.id);
  assert.strictEqual(stripeSec.password, 'Stripe#Prod!2026', 'AI 校验应自动留下最新且高强度的 2026 密码');
  assert.strictEqual(stripeSec.passwordHistory.length, 2, '其余 2 个旧密码应安全归档至 passwordHistory');

  // 19 & 20. AI 智能分类与垃圾/工作号扫描 + 批量归类 + 批量清理与一键撤销恢复
  const junk1 = vault.addNode({ kind: 'account', title: '本地ES调试', domain: 'es-cn-test.aliyuncs.com:9200', secret: { password: 'dev' } });
  const junk2 = vault.addNode({ kind: 'account', title: '旧公司Jenkins', domain: 'jenkins.corp.internal', secret: { password: 'old' } });
  const cleanPlan = scanVaultForCleanup(vault, '找出所有 jenkins');
  const localBucket = cleanPlan.buckets.find((b) => b.id === 'local_test');
  const workBucket = cleanPlan.buckets.find((b) => b.id === 'work_legacy');
  const customBucket = cleanPlan.buckets.find((b) => b.id === 'custom_match');
  assert(localBucket && localBucket.items.some((x) => x.id === junk1.id), '应识别内网/调试端口测试号');
  assert(workBucket && workBucket.items.some((x) => x.id === junk2.id), '应识别旧公司工作运维后台');
  assert(customBucket && customBucket.items.some((x) => x.id === junk2.id), '应命中自定义自然语言筛选指令');

  const catOut = vault.batchCategorize([junk2.id], 'work');
  assert.strictEqual(catOut.updated, 1);
  assert.strictEqual(vault.getGraph().nodes.find((n) => n.id === junk2.id).category, 'work');

  const delOut = vault.batchDelete([junk1.id, junk2.id]);
  assert.strictEqual(delOut.deletedCount, 2);
  assert(!vault.getGraph().nodes.some((n) => n.id === junk1.id), '清理后节点应隐藏');
  const undoOut = vault.batchRestore(delOut.deletedIds);
  assert.strictEqual(undoOut.restored, 2);
  assert(vault.getGraph().nodes.some((n) => n.id === junk1.id), '撤销清理后节点应完整恢复');

  // 21. 指纹安全全生命周期验证：不录指纹坚持用密码 -> 登录后验证指纹加入 -> 默认指纹解锁 -> 连续按错自动删除指纹并回退密码
  if (process.platform === 'darwin') {
    const bioVaultPath = path.join(tmpDir, 'bio-vault.kg.json');
    process.env.KEYGRAPH_TEST_MODE = '1';
    const { server: appSrv } = createKeyGraphServer({ port: 0, vaultPath: bioVaultPath });
    await new Promise((r) => appSrv.listen(0, '127.0.0.1', r));
    const appPort = appSrv.address().port;
    try {
      // (a) 首次初始化登录：未验证指纹前绝不写入钥匙串（若用户一直不录指纹则坚持用密码）
      const initRes = await fetch(`http://127.0.0.1:${appPort}/api/vault/init`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ masterPassword: 'BioPass#2026', seedDemo: false }),
      }).then((r) => r.json());
      assert(initRes.ok && initRes.secretKey.startsWith('KG-'));
      assert.strictEqual(hasKeychainCredentials(bioVaultPath), false, '未主动验证指纹前不应写入钥匙串');
      assert.strictEqual(initRes.biometricAvailable, false);
      assert.strictEqual(initRes.canEnrollBiometric, true);

      // 跳过指纹直接锁定后，重新打开依然保持纯密码模式
      await fetch(`http://127.0.0.1:${appPort}/api/vault/lock`, { method: 'POST' });
      const stPwdOnly = await fetch(`http://127.0.0.1:${appPort}/api/status`).then((r) => r.json());
      assert.strictEqual(stPwdOnly.biometricAvailable, false, '不录指纹应坚持纯密码验证');

      // 使用总密码重新登录后，验证真实指纹加入快捷解锁
      const unlockPwd = await fetch(`http://127.0.0.1:${appPort}/api/vault/unlock`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ masterPassword: 'BioPass#2026', secretKey: initRes.secretKey }),
      }).then((r) => r.json());
      assert.strictEqual(unlockPwd.ok, true);
      assert.strictEqual(unlockPwd.canEnrollBiometric, true);

      process.env.KEYGRAPH_MOCK_BIO = 'ok';
      const enrollRes = await fetch(`http://127.0.0.1:${appPort}/api/vault/biometric-enroll`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      }).then((r) => r.json());
      assert.strictEqual(enrollRes.ok, true);
      assert.strictEqual(hasKeychainCredentials(bioVaultPath), true, '验证指纹后应成功写入系统钥匙串');

      // (b) 以后打开默认指纹验证直入
      await fetch(`http://127.0.0.1:${appPort}/api/vault/lock`, { method: 'POST' });
      const bioUnlockOk = await fetch(`http://127.0.0.1:${appPort}/api/vault/biometric-unlock`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      }).then((r) => r.json());
      assert.strictEqual(bioUnlockOk.ok, true, '指纹匹配应直接免输密进入');

      // (c) 多次指纹验证不对 -> 自动从钥匙串彻底删除指纹凭据，强制回退输入密码！
      await fetch(`http://127.0.0.1:${appPort}/api/vault/lock`, { method: 'POST' });
      process.env.KEYGRAPH_MOCK_BIO = 'auth_failed';
      const bioFailResp = await fetch(`http://127.0.0.1:${appPort}/api/vault/biometric-unlock`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      const bioFailJson = await bioFailResp.json();
      assert.strictEqual(bioFailResp.status, 403);
      assert.strictEqual(bioFailJson.revoked, true, '多次不对后应返回 revoked=true 熔断标志');
      assert.strictEqual(hasKeychainCredentials(bioVaultPath), false, '多次不对后钥匙串凭据必须已被彻底删除');

      // 即使之后指纹恢复正常，在未重新输入总密码并重绑前也无法再用指纹绕过
      process.env.KEYGRAPH_MOCK_BIO = 'ok';
      const afterRevokeResp = await fetch(`http://127.0.0.1:${appPort}/api/vault/biometric-unlock`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      assert.strictEqual(afterRevokeResp.status, 404, '指纹被删除后必须先通过总密码验证');

      // 22. 单条/批量删除 + 删除并拉黑网址 + 浏览器与手动录入永久拦截验证
      await fetch(`http://127.0.0.1:${appPort}/api/vault/unlock`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ masterPassword: 'BioPass#2026', secretKey: initRes.secretKey }),
      });
      const nKeep = await fetch(`http://127.0.0.1:${appPort}/api/nodes`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ kind: 'account', title: 'GitHub', domain: 'github.com', secret: { password: 'gh1' } }),
      }).then((r) => r.json());
      const nSpam = await fetch(`http://127.0.0.1:${appPort}/api/nodes`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ kind: 'account', title: '内网测试台', domain: '192.168.1.50:8080', secret: { password: '123' } }),
      }).then((r) => r.json());

      // 删除并加入黑名单
      const delAndBlock = await fetch(`http://127.0.0.1:${appPort}/api/nodes/delete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ nodeIds: [nSpam.node.id], addToBlacklist: true, patterns: ['192.168.'] }),
      }).then((r) => r.json());
      assert.strictEqual(delAndBlock.ok, true);
      assert.strictEqual(delAndBlock.deletedCount, 1);
      assert(delAndBlock.blacklist.some((x) => x.pattern === '192.168.'), '应已加入黑名单');

      // 再次通过浏览器 CSV 同步包含黑名单地址的数据时应自动跳过拦截！
      const csvBlockTest = [
        'name,url,username,password',
        'Router,http://192.168.1.1/login,admin,admin',
        'DevBox,http://192.168.2.99:8080,dev,dev123',
        'GitLab,https://gitlab.com,me@test.com,Gl#2026',
      ].join('\n');
      const syncBlockRes = await fetch(`http://127.0.0.1:${appPort}/api/browser-sync/import`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ csv: csvBlockTest }),
      }).then((r) => r.json());
      assert.strictEqual(syncBlockRes.summary.blockedSkipped, 2, '黑名单内的 2 条 192.168.* 地址应被自动拦截跳过');
      assert.strictEqual(syncBlockRes.summary.created, 1, '正常地址 GitLab 应正常导入');

      // 手动直接新增黑名单域名也应被拒绝
      const directBlockResp = await fetch(`http://127.0.0.1:${appPort}/api/nodes`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ kind: 'account', title: '192.168.3.1', domain: '192.168.3.1' }),
      });
      assert.strictEqual(directBlockResp.status, 400, '黑名单地址直接添加应被拦截');

      // 单条普通删除 + 撤销恢复
      await fetch(`http://127.0.0.1:${appPort}/api/nodes/delete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ nodeIds: [nKeep.node.id] }),
      });
      const undoSingle = await fetch(`http://127.0.0.1:${appPort}/api/ai/clean/undo`, { method: 'POST' }).then((r) => r.json());
      assert.strictEqual(undoSingle.out.restored, 1, '浏览删除应支持一键撤销恢复');

      // 24. 按账号反查：同一个 163 邮箱在多个网站使用
      for (const [t, d] of [['淘宝', 'taobao.com'], ['知乎', 'zhihu.com'], ['Notion', 'notion.so']]) {
        await fetch(`http://127.0.0.1:${appPort}/api/nodes`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ kind: 'account', title: t, domain: d, secret: { username: 'zhangsan888@163.com', password: 'p' + t } }),
        });
      }
      await fetch(`http://127.0.0.1:${appPort}/api/nodes`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ kind: 'account', title: '微博', domain: 'weibo.com', secret: { username: 'other@qq.com', password: 'x' } }),
      });
      const lookup = await fetch(`http://127.0.0.1:${appPort}/api/accounts/lookup?q=${encodeURIComponent('zhangsan888@163.com')}`).then((r) => r.json());
      assert.strictEqual(lookup.matches.length, 3, '应查出使用该邮箱的 3 个网站');
      assert(lookup.matches.every((m) => m.username === 'zhangsan888@163.com'));
      assert(!lookup.matches.some((m) => m.title === '微博'), '其他邮箱的网站不应混入');
      const lookupPart = await fetch(`http://127.0.0.1:${appPort}/api/accounts/lookup?q=163.com`).then((r) => r.json());
      assert(lookupPart.matches.length >= 3, '输入邮箱片段也应能查到');

      // 23. 原生剪贴板兜底：服务端 pbcopy 写入后可读回
      const clipRes = await fetch(`http://127.0.0.1:${appPort}/api/clipboard`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: 'kg-clip-test-2026' }),
      }).then((r) => r.json());
      assert.strictEqual(clipRes.copied, true, '服务端应能写入系统剪贴板');
      const { execFileSync } = require('child_process');
      assert.strictEqual(execFileSync('/usr/bin/pbpaste', { encoding: 'utf8' }), 'kg-clip-test-2026');

      // 25. 浏览器插件实时登录同步（chrome_live -> extension 来源标记与最新收录排序）
      const extSyncRes = await fetch(`http://127.0.0.1:${appPort}/api/browser-sync/import`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          entries: [{
            title: 'Linear',
            domain: 'linear.app',
            url: 'https://linear.app/login',
            username: 'dev@acme.io',
            password: 'Linear#2026',
            source: 'chrome_live',
            browserName: 'Edge',
            liveVerified: true,
            capturedAt: Date.now(),
          }],
        }),
      }).then((r) => r.json());
      assert.strictEqual(extSyncRes.summary.created, 1);
      const graphAfterExt = await fetch(`http://127.0.0.1:${appPort}/api/graph`).then((r) => r.json());
      const linearNode = graphAfterExt.graph.nodes.find((n) => n.domain === 'linear.app');
      assert(linearNode, '浏览器插件登录的新账号应同步入库');
      assert.strictEqual(linearNode.lastSource, 'extension', '来自 chrome_live 的记录应标为 extension 来源');
      assert.strictEqual(linearNode.lastSourceDetail, 'Edge 浏览器插件 (KeyGraph)', '应明确记录收集该账号的浏览器插件名');
      assert(linearNode.lastSourceAt > 0, '应记录最近来源时间戳');

      // 26. 零公网近场发现 + 配对 + 拉取差异预览 + 双向 CRDT 合并（Android/iOS 通用）
      const http = require('http');
      const phoneVaultPath = path.join(tmpDir, 'phone-vault.kg.json');
      // 模拟用户同一套密钥体系的手机端：共享同一个密钥信封，各自独立离线增删改
      const macRaw = JSON.parse(fs.readFileSync(bioVaultPath, 'utf8'));
      fs.writeFileSync(phoneVaultPath, JSON.stringify({
        schemaVersion: 1, createdAt: Date.now(), updatedAt: Date.now(),
        envelope: macRaw.envelope, nodes: [], edges: [], drafts: [], auditLogs: [],
      }), 'utf8');
      const phoneVault = new KeyGraphVault(phoneVaultPath);
      phoneVault.unlock('BioPass#2026', initRes.secretKey);
      phoneVault.addNode({ kind: 'account', title: '手机端新增小红书', domain: 'xiaohongshu.com', secret: { username: 'me@163.com', password: 'xhs' } });
      let phoneAppliedCount = 0;
      const phonePeerSrv = http.createServer((req, res) => {
        let b = '';
        req.on('data', (c) => { b += c; });
        req.on('end', () => {
          const data = b ? JSON.parse(b) : {};
          res.writeHead(200, { 'Content-Type': 'application/json' });
          if (req.url === '/api/nearby/pair-ack') {
            if (data.pairCode !== '654321') { res.statusCode = 403; return res.end(JSON.stringify({ ok: false, error: '配对码错误' })); }
            return res.end(JSON.stringify({ ok: true, deviceId: 'phone_ios_01', name: '我的 iPhone', platform: 'iOS', peerToken: 'tok_phone_01' }));
          }
          if (req.url === '/api/nearby/snapshot') {
            if (data.peerToken !== 'tok_phone_01') { res.statusCode = 401; return res.end(JSON.stringify({ error: 'UNAUTHORIZED_PEER' })); }
            return res.end(JSON.stringify({ deviceId: 'phone_ios_01', name: '我的 iPhone', platform: 'iOS', nodes: phoneVault.raw.nodes, edges: phoneVault.raw.edges }));
          }
          if (req.url === '/api/nearby/apply') {
            if (data.peerToken !== 'tok_phone_01') { res.statusCode = 401; return res.end(JSON.stringify({ error: 'UNAUTHORIZED_PEER' })); }
            phoneVault.raw.nodes = data.nodes;
            phoneVault.raw.edges = data.edges;
            phoneVault._persist();
            phoneAppliedCount = phoneVault.getGraph().nodes.length;
            return res.end(JSON.stringify({ ok: true }));
          }
          res.end('{}');
        });
      });
      await new Promise((r) => phonePeerSrv.listen(0, '127.0.0.1', r));
      const phonePort = phonePeerSrv.address().port;
      try {
        await fetch(`http://127.0.0.1:${appPort}/api/nearby/register`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId: 'phone_ios_01', name: '我的 iPhone', platform: 'iOS', host: '127.0.0.1', port: phonePort }),
        });
        const disc = await fetch(`http://127.0.0.1:${appPort}/api/nearby/discover`).then((r) => r.json());
        assert(disc.peers.some((p) => p.deviceId === 'phone_ios_01'), '应发现附近的手机设备');

        const pairRes = await fetch(`http://127.0.0.1:${appPort}/api/nearby/pair`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId: 'phone_ios_01', name: '我的 iPhone', platform: 'iOS', host: '127.0.0.1', port: phonePort, pairCode: '654321' }),
        }).then((r) => r.json());
        assert.strictEqual(pairRes.ok, true, '6 位配对码应配对成功');

        const pullRes = await fetch(`http://127.0.0.1:${appPort}/api/nearby/pull`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId: 'phone_ios_01', host: '127.0.0.1', port: phonePort }),
        }).then((r) => r.json());
        assert.strictEqual(pullRes.diff.phoneOnlyCount, 1, '应识别出手机新增的 1 条记录');
        assert(pullRes.diff.macOnlyCount >= 1, '应识别出电脑新增的记录');

        const mergeRes = await fetch(`http://127.0.0.1:${appPort}/api/nearby/merge`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId: 'phone_ios_01', host: '127.0.0.1', port: phonePort }),
        }).then((r) => r.json());
        assert.strictEqual(mergeRes.ok, true);
        assert.strictEqual(phoneAppliedCount, mergeRes.totalNodes, '双向合并后手机与电脑记录数应完全一致');

        const pubBlock = await fetch(`http://127.0.0.1:${appPort}/api/nearby/pull`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ host: '8.8.8.8', port: 4179 }),
        });
        assert.strictEqual(pubBlock.status, 400, '近场同步必须严格拦截公网 IP');
      } finally {
        phonePeerSrv.close();
      }

      // 27. 自动补全常用网址中文名（www.bilibili.com -> 哔哩哔哩 (B站) 等）
      const { resolveSiteTitle } = require('../src/core/site-names');
      assert.strictEqual(resolveSiteTitle('www.bilibili.com', 'www.bilibili.com'), '哔哩哔哩 (B站)');
      assert.strictEqual(resolveSiteTitle('www.amazon.cn', 'www.amazon.cn'), '亚马逊中国');
      assert.strictEqual(resolveSiteTitle('passport.jd.com', 'passport.jd.com'), '京东');
    } finally {
      deleteKeychainCredentials(bioVaultPath);
      delete process.env.KEYGRAPH_TEST_MODE;
      delete process.env.KEYGRAPH_MOCK_BIO;
      appSrv.close();
    }
  }

  relaySrv.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
  console.log('ALL 22 KEYGRAPH E2E TESTS (DELETE + BLACKLIST + TOUCH ID + BROWSER SYNC + E2EE) PASSED!');
})().catch((err) => {
  console.error('E2E TEST FAILED:', err);
  process.exit(1);
});
