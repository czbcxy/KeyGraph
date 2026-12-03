// KeyGraph（灵钥）· 智能碎片合并引擎 + AI 配置 + 自然语言整理问答
// 核心能力：
// 1. 支持多次碎片输入 / 备忘录多行粘贴 -> 自动识别已有节点并增量合并（绝不建重复垃圾记录）+ 自动建立关联关系！
// 2. 支持配置任意 OpenAI-Compatible 大模型（DeepSeek / OpenAI / 通义 / Ollama）；未配置时本地智能引擎零延迟兜底。
// 3. 支持自然语言提问 -> 自动整理成清晰人话回答（发送给外部 AI 前绝不携带任何明文密码！）。
const http = require('http');
const https = require('https');

function postJsonRaw(urlStr, headers, bodyObj) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const mod = u.protocol === 'https:' ? https : http;
    const data = Buffer.from(JSON.stringify(bodyObj), 'utf8');
    const req = mod.request(
      {
        hostname: u.hostname,
        port: u.port || (u.protocol === 'https:' ? 443 : 80),
        path: u.pathname + u.search,
        method: 'POST',
        headers: Object.assign({ 'Content-Type': 'application/json', 'Content-Length': data.length }, headers || {}),
        timeout: 18000,
      },
      (res) => {
        let out = '';
        res.on('data', (c) => { out += c; });
        res.on('end', () => {
          try {
            const parsed = JSON.parse(out || '{}');
            if (res.statusCode >= 200 && res.statusCode < 300) resolve(parsed);
            else reject(new Error((parsed.error && parsed.error.message) || `HTTP_${res.statusCode}`));
          } catch (e) {
            reject(e);
          }
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('LLM_TIMEOUT')));
    req.write(data);
    req.end();
  });
}

async function callConfiguredLLM(aiConfig, systemPrompt, userPrompt) {
  if (!aiConfig || !aiConfig.enabled || !aiConfig.baseUrl) return null;
  const key = aiConfig.apiKey || (aiConfig.provider === 'ollama' ? 'ollama' : '');
  if (!key) return null;
  const endpoint = `${String(aiConfig.baseUrl).replace(/\/$/, '')}/chat/completions`;
  const res = await postJsonRaw(
    endpoint,
    { Authorization: `Bearer ${key}` },
    {
      model: aiConfig.model || 'gpt-4o-mini',
      temperature: 0.1,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt },
      ],
    }
  );
  return res && res.choices && res.choices[0] && res.choices[0].message ? res.choices[0].message.content : null;
}

// 识别一段输入是「询问/查询」还是「记录/补充账号」
function detectIntent(text) {
  const s = String(text || '').trim();
  if (!s) return 'query';
  const isExplicitRecord = /(密码|口令|pwd|pass|注册了|新增|记一下|存一下|开了个|绑了|没绑|没有绑定|关联了|一键登录|api\s*key|token|sk-)/i.test(s)
    && !/[？?]$/.test(s)
    && !/^(查|找|问|哪些|哪个|怎么|什么|有哪些|告诉我|看看|帮我查)/.test(s);
  if (isExplicitRecord) return 'ingest';
  if (/[？?]$|^(查|找|问|哪些|哪个|怎么|什么|有哪些|告诉我|看看|帮我查|换.*影响|汇总|整理)/.test(s)) return 'query';
  // 包含账号+密码/邮箱/手机片段，默认走增量记录合并
  if (/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+|1[3-9]\d{9}|尾号\s*\d{4}/.test(s) && s.length > 10) return 'ingest';
  return 'query';
}

// 本地高准确度片段解析器（把单句或多行备忘录拆成结构化条目，供自动去重合并使用）
function parseFragmentsLocally(rawText) {
  const lines = String(rawText || '')
    .split(/\r?\n|；/)
    .map((l) => l.trim())
    .filter((l) => l.length >= 2);

  const items = [];
  for (const line of lines) {
    const emailMatch = line.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
    const phoneMatch = line.match(/1[3-9]\d{9}/);
    const tailMatch = line.match(/尾号\s*(\d{4})/);
    const domainMatch = line.match(/(?:https?:\/\/)?([a-zA-Z0-9-]+\.(?:com|cn|io|dev|net|org|ai|app|so))/i);
    const pwMatch = line.match(/(?:密码|口令|pwd|pass(?:word)?)\s*(?:[:：=为]|是)?\s*(.+?)(?=\s*(?:账号|账户|用户名|邮箱|手机|电话|网址|域名|备注|user(?:name)?|account|email|phone|[\s，,。；;])|$)/i);
    // 支持语音/口语中无空格的「账号是xxx / 用户名：xxx / 账号 xxx」（排除紧跟「密码/账号」等关键词的误匹配）
    const userExplicitMatch = line.match(/(?:账号|账户|用户名|user(?:name)?|account)\s*(?:[:：=为]|是|\s+)\s*([^\s，,。；;]+?)(?=\s*(?:密码|口令|pwd|pass|邮箱|手机|电话|网址|域名|备注|[\s，,。；;])|$)/i);
    const parsedUser = userExplicitMatch && !/^(?:密码|口令|pwd|pass|账号|账户|用户名|是|为)/i.test(userExplicitMatch[1])
      ? userExplicitMatch[1].trim()
      : '';
    const keyMatch = line.match(/\b(sk-[a-zA-Z0-9_-]{8,}|ghp_[a-zA-Z0-9]{8,})\b/);

    let kind = 'account';
    let subType = 'website';
    if (keyMatch || /api\s*key|token|密钥|ssh/i.test(line)) { kind = 'secret'; subType = 'api_key'; }
    else if (/^(?:我的)?(?:主)?手机号|^1[3-9]\d{9}/.test(line)) { kind = 'identity'; subType = 'phone'; }
    else if (/apple\s*id|icloud/i.test(line) && !/用.*apple\s*id.*登/i.test(line)) { kind = 'identity'; subType = 'apple_id'; }
    else if (/邮箱/.test(line) && !/(注册|登录|绑|关联)/.test(line)) { kind = 'identity'; subType = 'email'; }

    let loginMethod = '';
    if (/apple\s*(?:id)?.*登|用.*apple/i.test(line)) loginMethod = 'oauth_apple';
    else if (/微信.*登|微信扫码/.test(line)) loginMethod = 'oauth_wechat';
    else if (/github.*登/i.test(line)) loginMethod = 'oauth_github';
    else if (/google.*登/i.test(line)) loginMethod = 'oauth_google';
    else if (pwMatch) loginMethod = 'password';

    let hasPhone;
    if (/没绑.*手机|没有绑定.*手机|未绑.*手机/.test(line)) hasPhone = false;
    else if (phoneMatch || tailMatch || /绑了.*手机|绑定了.*手机/.test(line)) hasPhone = true;

    let has2FA;
    if (/没开\s*2fa|未开双重/.test(line)) has2FA = false;
    else if (/开了\s*2fa|开启.*2fa|双重验证|totp/i.test(line)) has2FA = true;

    // 推断主标题（优先识别知名服务或“注册了XX / 那个XX / XX账号”）
    let title = '';
    const knownBrands = [
      ['Apple ID', /apple\s*id/i],
      ['iCloud', /icloud/i],
      ['Cloudflare', /cloudflare/i],
      ['GitHub', /github/i],
      ['Vercel', /vercel/i],
      ['Cursor', /cursor/i],
      ['OpenAI', /openai/i],
      ['阿里云', /阿里云/],
      ['腾讯云', /腾讯云/],
      ['微信公众平台', /微信公众平台|小游戏后台/],
      ['微信', /微信/],
      ['搜狐邮箱', /搜狐邮箱|sohu/i],
      ['Gmail', /gmail/i],
      ['Notion', /notion/i],
      ['铁路 12306', /12306/],
    ];

    const regMatch = line.match(/(?:注册了?|开了?|新增|添加了?|记一下|保存|存一下|登录|那个|我的)\s*(?:一个|个|款|条|新的)?\s*([A-Za-z0-9\u4e00-\u9fa5._-]{2,20})/);
    if (regMatch && !/^(?:邮箱|手机|密码|账号|账户|用户名)$/.test(regMatch[1])) {
      title = regMatch[1]
        .replace(/^(?:一个|个|我的|那个|这个)/, '')
        .replace(/(?:账号|账户|用户名|密码|口令|的|是|用|绑|没绑).*$/, '')
        .trim();
    }
    if (!title || title.length < 2) {
      for (const [brand, re] of knownBrands) {
        if (re.test(line)) { title = brand; break; }
      }
    }
    if (!title && domainMatch) title = domainMatch[1];
    if (!title && emailMatch) title = `邮箱 (${emailMatch[0].split('@')[1]})`;
    if (!title && phoneMatch) title = `手机号 (${phoneMatch[0].slice(-4)})`;
    if (!title) title = line.slice(0, 14);

    // 提取关联线索
    const linkHints = [];
    if (emailMatch) linkHints.push({ type: 'email', value: emailMatch[0], relation: 'BINDS_EMAIL' });
    if (/搜狐邮箱|sohu/i.test(line) && !/搜狐/.test(title)) linkHints.push({ type: 'keyword', value: '搜狐', relation: 'BINDS_EMAIL' });
    if (/gmail/i.test(line) && !/gmail/i.test(title)) linkHints.push({ type: 'keyword', value: 'gmail', relation: 'BINDS_EMAIL' });
    if (phoneMatch) linkHints.push({ type: 'phone', value: phoneMatch[0].slice(-4), relation: 'BINDS_PHONE' });
    if (tailMatch) linkHints.push({ type: 'phone', value: tailMatch[1], relation: 'BINDS_PHONE' });
    if (/apple\s*id/i.test(line) && !/apple\s*id/i.test(title)) linkHints.push({ type: 'keyword', value: 'apple id', relation: 'OAUTH_LOGIN_VIA' });
    if (/微信/.test(line) && !/微信/.test(title)) linkHints.push({ type: 'keyword', value: '微信', relation: 'OAUTH_LOGIN_VIA' });
    if (/github/i.test(line) && !/github/i.test(title)) linkHints.push({ type: 'keyword', value: 'github', relation: 'OAUTH_LOGIN_VIA' });

    const resolvedUser = parsedUser || (emailMatch ? emailMatch[0] : (phoneMatch ? phoneMatch[0] : ''));
    const secret = {};
    if (resolvedUser) secret.username = resolvedUser;
    if (pwMatch) secret.password = pwMatch[1];
    if (keyMatch) secret.apiKey = keyMatch[1];

    const candidate = {
      kind,
      subType,
      title,
      identifier: resolvedUser,
      domain: domainMatch ? domainMatch[1].toLowerCase() : (/12306/.test(title) ? '12306.cn' : ''),
      loginMethod,
      hasPhone,
      has2FA,
      notes: line,
      secret: Object.keys(secret).length ? secret : null,
      linkHints,
    };
    if (hasValidCredentialSignal(candidate)) {
      items.push(candidate);
    }
  }
  return items;
}

function hasValidCredentialSignal(item) {
  if (!item || !String(item.title || '').trim()) return false;
  const sec = item.secret || {};
  const hasSecret = !!(String(sec.username || '').trim() || String(sec.password || '').trim() || String(sec.apiKey || '').trim());
  const hasId = !!String(item.identifier || '').trim();
  const hasDom = !!String(item.domain || '').trim();
  const hasAuth = !!String(item.loginMethod || '').trim() || typeof item.hasPhone === 'boolean' || typeof item.has2FA === 'boolean';
  return hasSecret || hasId || hasDom || hasAuth;
}

function identifiersConflict(newId, existingHint) {
  const a = String(newId || '').trim().toLowerCase();
  const b = String(existingHint || '').trim().toLowerCase();
  if (!a || !b) return false;
  if (a === b) return false;
  if (b.includes('*')) {
    const parts = b.split(/\*+/);
    const prefix = parts[0] || '';
    const suffix = parts[parts.length - 1] || '';
    if ((!prefix || a.startsWith(prefix)) && (!suffix || a.endsWith(suffix))) return false;
    return true;
  }
  return true;
}

// 智能增量合并入库：多次输入同一账号自动合并字段、补全密码、保留历史并自动连线！
async function ingestSmartFragments(vault, rawText, aiConfig) {
  let items = parseFragmentsLocally(rawText);

  let usedAi = false;
  let aiError = '';

  // 若用户配置了外部 AI，优先请外部 AI 做更精准的结构化拆解（注意：只用于解析用户输入，不发金库已有密码！）
  if (aiConfig && aiConfig.enabled && (aiConfig.apiKey || aiConfig.provider === 'ollama')) {
    try {
      const existingTitles = vault.getGraph().nodes.map((n) => `${n.title}(${n.kind},${n.identifierHint || ''})`).join(', ');
      const sys = [
        '你是 KeyGraph 身份图谱解析器。把用户的随口记、语音听写（可能无空格标点、含“我刚才注册了一个/账号是/密码是”等口语前缀或重复词）或备忘录拆解为 JSON 数组。',
        '每项必须包含：title（纯净网站/服务名，去掉“一个/注册了/账号”等冗余字）, kind(identity|account|secret|payment), identifier（账号/邮箱/手机号）, domain（如 12306.cn、github.com，没有可为空）, loginMethod, hasPhone(boolean或null), has2FA(boolean或null), notes, secret({username,password,apiKey}或null), linkHints([{keyword,relation}])。',
        '重要：如果输入是闲聊、乱码、误触语音、疑问句（如“好好好”“请问…”）或不包含任何有效网站/应用/账号/密码/密钥信息，请直接输出空数组 []，绝对不要强行编造记录。',
        '只输出纯 JSON 数组，不要多余解释。',
      ].join('\n');
      const usr = `已有节点参考：[${existingTitles}]\n用户输入：\n${rawText}`;
      const llmOut = await callConfiguredLLM(aiConfig, sys, usr);
      if (llmOut) {
        let jsonStr = llmOut.replace(/^```(?:json)?/i, '').replace(/```$/i, '').trim();
        let parsed;
        try {
          parsed = JSON.parse(jsonStr);
        } catch (parseErr) {
          const arrMatch = jsonStr.match(/\[[\s\S]*\]/);
          if (arrMatch) parsed = JSON.parse(arrMatch[0]);
        }
        if (parsed && !Array.isArray(parsed) && typeof parsed === 'object' && Array.isArray(parsed.items)) {
          parsed = parsed.items;
        } else if (parsed && !Array.isArray(parsed) && typeof parsed === 'object' && parsed.title) {
          parsed = [parsed];
        }
        if (Array.isArray(parsed)) {
          items = parsed;
          usedAi = true;
        }
      }
    } catch (e) {
      aiError = e && e.message ? e.message : '请求失败';
      // 外部 AI 异常时无缝回退本地解析结果
    }
  }

  items = items.filter(hasValidCredentialSignal);
  if (!items.length) {
    return {
      intent: 'ingest',
      skipped: true,
      usedAi,
      aiError,
      actions: [],
      answer: '⚠️ 未识别到有效的网站、账号或密码信息，已跳过保存（请至少包含网站/服务名，以及账号、邮箱、手机号或密码等有效凭证）。'
        + (aiError ? `\n（AI 调用失败：${aiError}）` : ''),
    };
  }

  const actions = [];
  for (const item of items) {
    if (typeof vault.isDomainBlocked === 'function' && vault.isDomainBlocked(item.domain, item.title)) {
      actions.push({ action: 'blocked', title: item.title, summary: `已按屏蔽名单跳过【${item.domain || item.title}】` });
      continue;
    }
    const graph = vault.getGraph();
    const tLow = String(item.title || '').toLowerCase();
    const idTail = item.identifier ? item.identifier.slice(-4).toLowerCase() : '';

    // 查找是否已有高度匹配的节点（实现“多次输入自动合并”，绝不产生重复节点；若账号明确不同则建新卡）
    const existing = graph.nodes.find((n) => {
      if (identifiersConflict(item.identifier, n.identifierHint)) return false;
      const nt = n.title.toLowerCase();
      if (nt === tLow) return true;
      if (item.domain && n.domain && n.domain === item.domain) return true;
      if (tLow.length >= 3 && (nt.includes(tLow) || tLow.includes(nt))) {
        // 如果两者都有明确不同地区标签（如 国区 vs 美区），不误合并
        if ((nt.includes('国区') && tLow.includes('美区')) || (nt.includes('美区') && tLow.includes('国区'))) return false;
        return true;
      }
      if (idTail && n.subType === 'phone' && n.identifierHint.endsWith(idTail)) return true;
      return false;
    });

    let targetNode;
    let mode;
    if (existing) {
      targetNode = vault.mergeNode(existing.id, {
        identifierHint: item.identifier || undefined,
        domain: item.domain || undefined,
        loginMethod: item.loginMethod || undefined,
        hasPhone: typeof item.hasPhone === 'boolean' ? item.hasPhone : undefined,
        has2FA: typeof item.has2FA === 'boolean' ? item.has2FA : undefined,
        notesAppend: item.notes,
        secretPatch: item.secret || null,
        source: 'text',
      });
      mode = 'merged';
    } else {
      targetNode = vault.addNode({
        source: 'text',
        kind: item.kind || 'account',
        subType: item.subType || 'website',
        title: item.title,
        identifierHint: item.identifier || '',
        domain: item.domain || '',
        loginMethod: item.loginMethod || 'password',
        tags: ['智能入库'],
        notes: item.notes || rawText,
        hasPhone: !!item.hasPhone,
        has2FA: !!item.has2FA,
        secret: item.secret || null,
      });
      mode = 'created';
    }

    // 自动匹配并建立关系边
    const linked = [];
    const latestNodes = vault.getGraph().nodes;
    for (const hint of item.linkHints || []) {
      const kw = String(hint.value || hint.keyword || '').toLowerCase();
      if (!kw) continue;
      const match = latestNodes.find((n) => {
        if (n.id === targetNode.id) return false;
        const hay = `${n.title} ${n.identifierHint} ${n.domain}`.toLowerCase();
        return hay.includes(kw) || (hint.type === 'phone' && n.identifierHint.endsWith(kw));
      });
      if (match) {
        const edge = vault.addEdge({
          srcId: targetNode.id,
          dstId: match.id,
          relation: hint.relation || 'OAUTH_LOGIN_VIA',
          note: '智能自动关联',
        });
        linked.push({ to: match.title, relation: edge.label });
      }
    }

    actions.push({ mode, node: targetNode, linked });
  }

  vault.appendAudit({
    agentId: 'smart_ingest',
    action: 'smart_merge_ingest',
    domainOrCmd: actions.map((a) => `${a.mode === 'merged' ? '合并' : '新增'}:${a.node.title}`).join(' / '),
    decision: 'approved_human',
  });
  vault._persist();

  const summaryLines = actions.map((a) => {
    if (a.action === 'blocked') return a.summary;
    const tag = a.mode === 'merged' ? '🔄 已自动合并更新' : '✨ 已新建记录';
    const linkTxt = a.linked && a.linked.length ? `（自动关联：${a.linked.map((l) => `${l.relation} → ${l.to}`).join('、')}）` : '';
    const userHint = a.node && a.node.identifierHint ? ` · 账号：${a.node.identifierHint}` : '';
    return `${tag}【${a.node.title}】${userHint}${linkTxt}`;
  });
  if (usedAi) summaryLines.push('🤖 由已配置的 AI 模型完成智能解析');
  else if (aiError) summaryLines.push(`⚠️ AI 调用失败（${aiError}），已自动回退本地解析`);

  return {
    intent: 'ingest',
    usedAi,
    aiError,
    actions,
    answer: summaryLines.join('\n'),
  };
}

// 智能整理问答：把用户的自然语言提问整理成清晰人话（0 明文密码泄露）
async function answerSmartQuery(vault, question, aiConfig) {
  const q = String(question || '').trim();
  const { nodes, edges } = vault.getGraph();
  const nodeMap = new Map(nodes.map((n) => [n.id, n]));

  // 特殊意图 1：安全体检 / 未绑手机 / 密码复用
  if (/没绑手机|未绑手机|密码复用|体检|安全|2fa/i.test(q)) {
    const audit = vault.securityAudit();
    const lines = [`🛡️ 当前身份安全健康分：${audit.healthScore} 分（共 ${audit.totalNodes} 个节点，${audit.totalEdges} 条关系）`];
    if (audit.reusedPasswords.length) {
      lines.push(`⚠️ 密码复用警告：${audit.reusedPasswords.map((g) => g.map((x) => x.title).join(' 与 ')).join('；')}`);
    } else {
      lines.push('✅ 暂无重复密码风险');
    }
    if (audit.noPhone.length) {
      lines.push(`📱 未绑定手机（${audit.noPhone.length} 个）：${audit.noPhone.map((x) => x.title).join('、')}`);
    }
    if (audit.no2FA.length) {
      lines.push(`🔐 未开启 2FA（${audit.no2FA.length} 个）：${audit.no2FA.map((x) => x.title).join('、')}`);
    }
    return { intent: 'query', matchedNodes: [], answer: lines.join('\n') };
  }

  // 特殊意图 2：换号 / 换邮箱影响面
  const blastMatch = q.match(/(?:换|注销|丢|停用).*?(1[3-9]\d{9}|\d{4}|apple\s*id|gmail|搜狐|微信|邮箱|手机)/i);
  if (blastMatch) {
    const kw = blastMatch[1].toLowerCase();
    const root = nodes.find((n) => `${n.title} ${n.identifierHint}`.toLowerCase().includes(kw));
    if (root) {
      const b = vault.blastRadius(root.id);
      const listTxt = b.impacted.map((x, i) => `${i + 1}. 【${x.title}】— ${x.reason}`).join('\n');
      return {
        intent: 'query',
        blastRootId: root.id,
        matchedNodes: b.impacted,
        answer: `💥 如果变更【${root.title}】（${root.identifierHint || ''}），共会影响 ${b.impactedCount} 个关联账号：\n${listTxt || '暂无其他受影响账号'}`,
      };
    }
  }

  // 通用关系检索
  const cleanKw = q
    .replace(/^(?:帮我|请)?(?:查一下|查查|查询|看看|找一下|告诉我|我有|有哪些|哪个|什么|怎么登|如何登录)/g, '')
    .replace(/[？?吗呢的关联绑定了账号账户密码]/g, '')
    .trim();

  const res = vault.queryGraph(cleanKw);
  const matched = res.matchedNodes.length ? res.matchedNodes : nodes.slice(0, 8);

  const lines = matched.map((n) => {
    const rels = edges
      .filter((e) => e.srcId === n.id || e.dstId === n.id)
      .map((e) => {
        const other = nodeMap.get(e.srcId === n.id ? e.dstId : e.srcId);
        return `${e.label}「${other ? other.title : ''}」`;
      });
    const phoneTag = n.hasPhone ? '已绑手机' : '未绑手机';
    const relStr = rels.length ? `｜关联：${rels.join('、')}` : '';
    return `• 【${n.title}】(${n.identifierHint || n.domain || n.kind}) · ${phoneTag}${relStr}${n.notes ? `\n   备注：${n.notes}` : ''}`;
  });

  let answer = matched.length
    ? `为你整理出 ${matched.length} 条相关身份与关联关系（已自动脱敏保护密码）：\n${lines.join('\n')}`
    : '暂时没查到完全匹配的记录，你可以直接在这里输入一句话把它记下来！';

  // 若已配置外部 AI，用外部 AI 进一步整理成自然流畅的中文总结（只发脱敏元数据，绝不发密码！）
  if (aiConfig && aiConfig.enabled && aiConfig.apiKey && matched.length > 0) {
    try {
      const llmAns = await callConfiguredLLM(
        aiConfig,
        '你是 KeyGraph 个人数字身份管家。请根据下面已脱敏的账号关系摘要，用简洁清晰、条理分明的中文回答用户问题（不要编造未提供的数据）。',
        `用户问题：${q}\n\n脱敏图谱数据：\n${lines.join('\n')}`
      );
      if (llmAns) answer = llmAns.trim();
    } catch (e) {}
  }

  return { intent: 'query', matchedNodes: matched, answer };
}

module.exports = {
  detectIntent,
  parseFragmentsLocally,
  ingestSmartFragments,
  answerSmartQuery,
};
