// KeyGraph（灵钥）· AI 智能分类与数据清理引擎（零明文外泄）
// 专门解决浏览器导入上千条密码后常见的：
// 1. 本地调试 / 内网 IP / 端口号测试号（localhost / 192.168 / :8080 / :9200 / :5601 / dev. / test.）
// 2. 误存的短信验证码 / 空密码残缺记录 / 无效网址
// 3. 工作运维后台 / 旧公司内部系统（jenkins / kibana / grafana / jira / nacos / oa / erp）
// 4. 同域名冗余重复记录
// 5. 支持用户输入任意自然语言筛选指令（配置外部 AI 时仅发送脱敏元数据做语义增强）

function normalizeHost(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return '';
  try {
    return new URL(s.startsWith('http') ? s : `https://${s}`).hostname.replace(/^www\./, '');
  } catch (e) {
    return s.replace(/^https?:\/\//, '').replace(/^www\./, '').split('/')[0];
  }
}

function suggestSmartCategory(n) {
  if (n.category) return n.category;
  if (n.kind === 'identity') return 'identity';
  if (n.kind === 'payment') return 'pay';
  const hay = `${n.title || ''} ${n.domain || ''} ${n.notes || ''} ${(n.tags || []).join(' ')}`.toLowerCase();
  if (n.kind === 'secret' || /openai|claude|chatgpt|cursor|deepseek|anthropic|midjourney|notion|figma|linear|coze|kimi|moonshot|gemini|ai\./i.test(hay)) return 'ai';
  if (/github|gitlab|gitee|cloudflare|aliyun|aliyuncs|tencent|qcloud|aws|azure|vercel|netlify|supabase|docker|npm|pypi|heroku|railway|es-cn-|localhost|127\.0|192\.168|10\.\d|:\d{4}/.test(hay)) return 'dev';
  if (/mp\.weixin|dingtalk|feishu|lark|jira|confluence|oa\.|erp|admin|console|portal|work\.weixin|qiye|jenkins|kibana|grafana|nacos|zentao|tapd|办公|后台|小游戏/.test(hay)) return 'work';
  if (/weixin|wechat|weibo|zhihu|bilibili|douyin|xiaohongshu|twitter|x\.com|discord|telegram|reddit|youtube|instagram|facebook/.test(hay)) return 'social';
  if (/taobao|tmall|jd\.com|alipay|meituan|pinduoduo|stripe|paypal|bank|icbc|cmb|ccb|boc|unionpay|amazon|apple\.com|icloud|订阅|支付/.test(hay)) return 'pay';
  return 'other';
}

function scanVaultForCleanup(vault, customInstruction) {
  const { nodes, edges } = vault.getGraph();
  const edgeCountMap = {};
  for (const e of edges) {
    edgeCountMap[e.srcId] = (edgeCountMap[e.srcId] || 0) + 1;
    edgeCountMap[e.dstId] = (edgeCountMap[e.dstId] || 0) + 1;
  }

  const buckets = {
    orphan_identities: {
      id: 'orphan_identities',
      title: '🔗 没有关联任何域名的账号',
      desc: '账号归类中未关联任何网站域名的孤立账号（可直接批量清理）',
      suggestedAction: 'delete',
      items: [],
    },
    orphan_domains: {
      id: 'orphan_domains',
      title: '🌐 没有关联任何账号的域名',
      desc: '未关联任何主身份邮箱、手机号或同账号关系的孤立域名记录',
      suggestedAction: 'delete',
      items: [],
    },
    local_test: {
      id: 'local_test',
      title: '🧪 本地调试 / 内网 / 测试环境',
      desc: 'localhost、内网 IP、带非标端口（如 :8080/:9200/:5601）或 dev/test/staging 临时站点，通常可以直接清理',
      suggestedAction: 'delete',
      items: [],
    },
    broken_junk: {
      id: 'broken_junk',
      title: '❌ 疑似错误 / 误存 / 残缺记录',
      desc: '无密码无关联的空壳记录、疑似浏览器误存的纯数字验证码或无效标题',
      suggestedAction: 'delete',
      items: [],
    },
    work_legacy: {
      id: 'work_legacy',
      title: '🏢 工作 / 公司运维与管理后台',
      desc: 'Jenkins、Kibana、Grafana、Jira、OA、ERP、内网控制台等工作系统（可一键归入「办公与后台」或离职批量清理）',
      suggestedAction: 'categorize:work',
      items: [],
    },
    duplicates: {
      id: 'duplicates',
      title: '♻️ 同域名多余重复项',
      desc: '同一域名下存在多条相似/重复记录，建议清理多余旧项',
      suggestedAction: 'delete',
      items: [],
    },
    custom_match: {
      id: 'custom_match',
      title: '✨ 按你的自定义指令命中',
      desc: customInstruction ? `指令：「${customInstruction}」` : '',
      suggestedAction: 'review',
      items: [],
    },
  };

  // 统计同域名出现次数
  const domainGroups = new Map();
  for (const n of nodes) {
    if (n.kind !== 'account') continue;
    const h = normalizeHost(n.domain || n.title);
    if (!h) continue;
    if (!domainGroups.has(h)) domainGroups.set(h, []);
    domainGroups.get(h).push(n);
  }

  // 解析自定义指令关键词
  const inst = String(customInstruction || '').trim().toLowerCase();
  const customKeywords = inst
    ? inst
        .replace(/(把|所有|包含|带有|清理|删除|找出|归类|到|的|账号|密码|记录|全部|帮我)/g, ' ')
        .split(/[\s,，、；;]+/)
        .map((s) => s.trim())
        .filter((s) => s.length >= 2)
    : [];

  for (const n of nodes) {
    const links = edgeCountMap[n.id] || 0;
    const brief = {
      id: n.id,
      title: n.title,
      domain: n.domain || '',
      identifierHint: n.identifierHint || '',
      category: suggestSmartCategory(n),
      links,
      reason: '',
    };

    if (n.kind === 'identity') {
      if (links === 0) {
        buckets.orphan_identities.items.push(Object.assign({}, brief, { reason: '未关联任何域名' }));
      }
      continue;
    }

    const hay = `${n.title || ''} ${n.domain || ''} ${n.identifierHint || ''} ${n.notes || ''}`.toLowerCase();

    if (links === 0) {
      buckets.orphan_domains.items.push(Object.assign({}, brief, { reason: '未关联任何账号/身份' }));
    }

    // 1. 本地调试 / 内网 / 端口 / 测试环境
    if (/(localhost|127\.0\.0\.1|192\.168\.|10\.\d+\.\d+\.|172\.(1[6-9]|2\d|3[01])\.|:\d{4,5}\b|\b(dev|test|sit|uat|staging|sandbox|qa)\.|es-cn-)/.test(hay)) {
      buckets.local_test.items.push(Object.assign({}, brief, { reason: '内网/调试端口或测试环境' }));
    }

    // 2. 疑似错误/误存/残缺记录
    const looksLikePureDigits = /^\d{4,6}$/.test(String(n.identifierHint || '').trim());
    if ((!n.hasSecret && links === 0 && n.kind === 'account') || looksLikePureDigits || (!n.domain && !n.identifierHint && n.title.length <= 3)) {
      buckets.broken_junk.items.push(Object.assign({}, brief, {
        reason: looksLikePureDigits ? '疑似误存验证码/短数字' : '无密码且无任何关联的空记录',
      }));
    }

    // 3. 工作 / 运维 / 公司内部系统
    if (/(jenkins|kibana|grafana|prometheus|nacos|apollo|xxl-job|harbor|rancher|jira|confluence|gitlab|zentao|tapd|sonar|oa\.|erp|crm|admin\.|ops\.|corp\.|internal|work\.weixin|dingtalk|feishu|运维|管理后台|内网)/.test(hay)) {
      buckets.work_legacy.items.push(Object.assign({}, brief, { reason: '工作/公司内部运维或办公后台' }));
    }

    // 4. 自定义自然语言指令命中
    if (customKeywords.length > 0 && customKeywords.some((kw) => hay.includes(kw))) {
      buckets.custom_match.items.push(Object.assign({}, brief, { reason: `命中关键词：${customKeywords.find((kw) => hay.includes(kw))}` }));
    }
  }

  // 5. 同域名重复项（每组保留最完整的第一条，其余列为待清理重复项）
  for (const [dom, list] of domainGroups.entries()) {
    if (list.length < 2) continue;
    const sorted = list.slice().sort((a, b) => {
      const scoreA = (a.hasSecret ? 2 : 0) + (a.identifierHint ? 1 : 0) + (edgeCountMap[a.id] || 0);
      const scoreB = (b.hasSecret ? 2 : 0) + (b.identifierHint ? 1 : 0) + (edgeCountMap[b.id] || 0);
      return scoreB - scoreA;
    });
    for (let i = 1; i < sorted.length; i++) {
      const dup = sorted[i];
      buckets.duplicates.items.push({
        id: dup.id,
        title: dup.title,
        domain: dup.domain || dom,
        identifierHint: dup.identifierHint || '',
        category: suggestSmartCategory(dup),
        links: edgeCountMap[dup.id] || 0,
        reason: `与「${sorted[0].title}」同域名重复（共 ${list.length} 条）`,
      });
    }
  }

  const bucketList = Object.values(buckets).filter((b) => b.items.length > 0);
  const totalFlagged = new Set(bucketList.flatMap((b) => b.items.map((x) => x.id))).size;

  return {
    totalNodes: nodes.length,
    totalFlagged,
    buckets: bucketList,
  };
}

module.exports = { scanVaultForCleanup, suggestSmartCategory };
