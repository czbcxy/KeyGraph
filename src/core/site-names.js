// KeyGraph（灵钥）· 常用网站域名 -> 中文品牌名自动识别与补全引擎
// 1. 写入/同步/插件采集时，若标题只是裸域名或“登录/Login”等泛化词，自动补全为易懂的中文网站名
// 2. 解锁已有金库时，自动为历史裸域名记录补全品牌名（不覆盖用户自己改过的自定义名称）

const EXACT_HOST_MAP = {
  'pan.baidu.com': '百度网盘',
  'yiyan.baidu.com': '文心一言',
  'wenku.baidu.com': '百度文库',
  'bce.baidu.com': '百度智能云',
  'login.bce.baidu.com': '百度智能云',
  'union.baidu.com': '百度联盟',
  'map.baidu.com': '百度地图',
  'mp.weixin.qq.com': '微信公众平台',
  'work.weixin.qq.com': '企业微信',
  'wx.qq.com': '微信网页版',
  'mail.qq.com': 'QQ 邮箱',
  'mail.163.com': '网易 163 邮箱',
  'mail.126.com': '网易 126 邮箱',
  'mail.sina.com.cn': '新浪邮箱',
  'mail.sohu.com': '搜狐邮箱',
  'mail.google.com': 'Gmail 邮箱',
  'console.cloud.tencent.com': '腾讯云控制台',
  'cloud.tencent.com': '腾讯云',
  'console.aliyun.com': '阿里云控制台',
  'account.aliyun.com': '阿里云',
  'id1.cloud.huawei.com': '华为云',
  'uniportal.huawei.com': '华为 UniPortal',
  'hwid1.vmall.com': '华为商城',
  'account.chsi.com.cn': '学信网',
  'bj.122.gov.cn': '北京交管 12123',
  '122.gov.cn': '交管 12123',
  'trains.ctrip.com': '携程火车票',
  'dashboard.stripe.com': 'Stripe 控制台',
  'console.oray.com': '向日葵 / 花生壳 (Oray)',
  'console.faceplusplus.com': '旷视 Face++',
  'docs.qq.com': '腾讯文档',
  'meeting.tencent.com': '腾讯会议',
};

const ROOT_DOMAIN_MAP = {
  'bilibili.com': '哔哩哔哩 (B站)',
  'amazon.cn': '亚马逊中国',
  'amazon.com': 'Amazon 亚马逊',
  'baidu.com': '百度',
  'taobao.com': '淘宝',
  'tmall.com': '天猫',
  'jd.com': '京东',
  'pinduoduo.com': '拼多多',
  'yangkeduo.com': '拼多多',
  'alipay.com': '支付宝',
  'meituan.com': '美团',
  'ele.me': '饿了么',
  'dianping.com': '大众点评',
  'zhihu.com': '知乎',
  'weibo.com': '微博',
  'xiaohongshu.com': '小红书',
  'douyin.com': '抖音',
  'kuaishou.com': '快手',
  'douban.com': '豆瓣',
  'qq.com': '腾讯 QQ',
  '163.com': '网易 163',
  '126.com': '网易 126',
  'yeah.net': '网易 Yeah 邮箱',
  'sina.com.cn': '新浪',
  'sohu.com': '搜狐',
  'github.com': 'GitHub',
  'gitlab.com': 'GitLab',
  'gitee.com': 'Gitee 码云',
  'vercel.com': 'Vercel',
  'netlify.com': 'Netlify',
  'cloudflare.com': 'Cloudflare',
  'supabase.com': 'Supabase',
  'docker.com': 'Docker',
  'npmjs.com': 'npm',
  'pypi.org': 'PyPI',
  'aliyun.com': '阿里云',
  'aliyuncs.com': '阿里云服务',
  'tencent.com': '腾讯',
  'huawei.com': '华为',
  'xiaomi.com': '小米',
  'mi.com': '小米商城',
  'openai.com': 'OpenAI',
  'chatgpt.com': 'ChatGPT',
  'claude.ai': 'Claude',
  'anthropic.com': 'Anthropic',
  'deepseek.com': 'DeepSeek',
  'moonshot.cn': 'Kimi 智能助手',
  'notion.so': 'Notion',
  'figma.com': 'Figma',
  'linear.app': 'Linear',
  'cursor.com': 'Cursor',
  'feishu.cn': '飞书',
  'larksuite.com': 'Lark 飞书海外',
  'dingtalk.com': '钉钉',
  'apple.com': 'Apple',
  'icloud.com': 'iCloud',
  'google.com': 'Google',
  'youtube.com': 'YouTube',
  'x.com': 'X (Twitter)',
  'twitter.com': 'Twitter',
  'discord.com': 'Discord',
  'reddit.com': 'Reddit',
  'telegram.org': 'Telegram',
  'netflix.com': 'Netflix',
  'spotify.com': 'Spotify',
  'steampowered.com': 'Steam',
  'steamcommunity.com': 'Steam 社区',
  '12306.cn': '铁路 12306',
  'zhipin.com': 'BOSS 直聘',
  'lagou.com': '拉勾招聘',
  'liepin.com': '猎聘',
  'ctrip.com': '携程旅行',
  'qunar.com': '去哪儿',
  'csdn.net': 'CSDN',
  'juejin.cn': '稀土掘金',
  'cnblogs.com': '博客园',
  'segmentfault.com': 'SegmentFault 思否',
  'iconfont.cn': 'Iconfont 阿里图标',
  'apicloud.com': 'APICloud',
  'juhe.cn': '聚合数据',
  '360.cn': '360',
  '360.com': '360',
  'zoom.com.cn': 'Zoom 视频会议',
  'zoom.us': 'Zoom',
  'microsoft.com': 'Microsoft 微软',
  'live.com': 'Microsoft Live',
  'outlook.com': 'Outlook 邮箱',
  'office.com': 'Microsoft 365',
  'paypal.com': 'PayPal',
  'stripe.com': 'Stripe',
  'shopify.com': 'Shopify',
  'wordpress.org': 'WordPress',
  'wordpress.com': 'WordPress',
  'jetbrains.com': 'JetBrains',
  'atlassian.com': 'Atlassian / Jira',
  'postman.com': 'Postman',
  'mongodb.com': 'MongoDB',
  'digitalocean.com': 'DigitalOcean',
  'heroku.com': 'Heroku',
  'railway.app': 'Railway',
  'bing.com': '必应 Bing',
  'yahoo.com': 'Yahoo 雅虎',
  'linkedin.com': 'LinkedIn 领英',
  'instagram.com': 'Instagram',
  'facebook.com': 'Facebook',
  'twitch.tv': 'Twitch',
  'coursera.org': 'Coursera',
  'udemy.com': 'Udemy',
  'leetcode.cn': '力扣 LeetCode',
  'leetcode.com': 'LeetCode',
  'kaggle.com': 'Kaggle',
  'huggingface.co': 'Hugging Face',
  'modelscope.cn': '魔搭 ModelScope',
  'volcengine.com': '火山引擎',
  'byteDance.com': '字节跳动',
  'coding.net': 'CODING 研发管理',
  'tapd.cn': '腾讯 TAPD',
  'yuque.com': '语雀',
  'shimo.im': '石墨文档',
  'wps.cn': 'WPS 办公',
  'kdocs.cn': '金山文档',
  'chsi.com.cn': '学信网',
  'icbc.com.cn': '中国工商银行',
  'cmbchina.com': '招商银行',
  'ccb.com': '中国建设银行',
  'boc.cn': '中国银行',
  'abchina.com': '中国农业银行',
  '10086.cn': '中国移动',
  '10010.com': '中国联通',
  '189.cn': '中国电信',
  'sf-express.com': '顺丰速运',
  'cainiao.com': '菜鸟',
  'iqiyi.com': '爱奇艺',
  'youku.com': '优酷',
  'v.qq.com': '腾讯视频',
  'mgtv.com': '芒果 TV',
  'music.163.com': '网易云音乐',
  'y.qq.com': 'QQ 音乐',
};

function cleanHost(raw) {
  if (!raw) return '';
  let s = String(raw).trim().toLowerCase();
  s = s.replace(/^[a-z]+:\/\//i, '');
  const slash = s.indexOf('/');
  if (slash >= 0) s = s.slice(0, slash);
  const colon = s.indexOf(':');
  if (colon >= 0) s = s.slice(0, colon);
  return s.replace(/^www\./i, '');
}

function isRawOrGenericTitle(title, domain) {
  const t = String(title || '').trim();
  if (!t) return true;
  if (/^(登录|登陆|注册|Sign\s*in|Log\s*in|Login|Register|Home|Index|未命名.*)$/i.test(t)) return true;
  if (/^https?:\/\//i.test(t)) return true;
  const ct = cleanHost(t);
  const cd = cleanHost(domain);
  if (cd && ct === cd) return true;
  // 形如 passport.jd.com / www.bilibili.com / 101.42.14.209 这类纯域名或 IP
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(t) || /^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(t)) return true;
  return false;
}

function lookupFriendlySiteName(domainOrUrl) {
  const host = cleanHost(domainOrUrl);
  if (!host) return '';
  if (EXACT_HOST_MAP[host]) return EXACT_HOST_MAP[host];

  // 逐级剥离前缀匹配根域名（如 passport.jd.com -> jd.com -> 京东）
  const parts = host.split('.');
  for (let i = 0; i <= parts.length - 2; i++) {
    const sub = parts.slice(i).join('.');
    if (ROOT_DOMAIN_MAP[sub]) {
      // 若带有特殊业务子域，尽量保留业务含义
      const prefix = parts.slice(0, i).join('.');
      if (prefix && !/^(www|login|passport|sso|auth|account|accounts|id|my|user|m)$/i.test(prefix)) {
        if (/mail/i.test(prefix)) return `${ROOT_DOMAIN_MAP[sub]} 邮箱`;
        if (/console|admin|manage/i.test(prefix)) return `${ROOT_DOMAIN_MAP[sub]} 控制台`;
        if (/open|dev|developer/i.test(prefix)) return `${ROOT_DOMAIN_MAP[sub]} 开放平台`;
        if (/pay|bill/i.test(prefix)) return `${ROOT_DOMAIN_MAP[sub]} 支付`;
      }
      return ROOT_DOMAIN_MAP[sub];
    }
  }

  // 内网 / 本地服务友好提示
  if (host === 'localhost' || /^127\.|^192\.168\.|^10\./.test(host)) {
    return `本地/内网服务 (${host})`;
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    return `服务器后台 (${host})`;
  }
  return '';
}

function resolveSiteTitle(domainOrUrl, rawTitle) {
  const friendly = lookupFriendlySiteName(domainOrUrl);
  const t = String(rawTitle || '').trim();
  if (isRawOrGenericTitle(t, domainOrUrl)) {
    return friendly || t || cleanHost(domainOrUrl) || '未命名节点';
  }
  // 清理浏览器标题里多余的 “ - 登录 / _Login” 后缀
  const cleaned = t.replace(/\s*[-_|–—]\s*(登录|登陆|统一身份认证|Sign\s*in|Log\s*in|Login).*$/i, '').trim();
  return cleaned || friendly || t;
}

module.exports = {
  lookupFriendlySiteName,
  resolveSiteTitle,
  isRawOrGenericTitle,
};
