// KeyGraph Content Script — 零明文 DOM 盲填 + 登录行为无感捕获
function setNativeValue(el, value) {
  if (!el || value === undefined || value === null) return;
  const proto = Object.getPrototypeOf(el);
  const desc = Object.getOwnPropertyDescriptor(proto, 'value');
  if (desc && desc.set) desc.set.call(el, value);
  else el.value = value;
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
}

function showBadgeToast(text) {
  const el = document.createElement('div');
  el.textContent = text;
  Object.assign(el.style, {
    position: 'fixed', top: '18px', right: '18px', zIndex: '2147483647',
    background: '#111933', color: '#e2e8f0', border: '1px solid #10b981',
    padding: '10px 14px', borderRadius: '10px', fontSize: '12.5px', fontWeight: '600',
    boxShadow: '0 10px 30px rgba(0,0,0,0.45)', fontFamily: 'sans-serif',
  });
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 3200);
}

// 接收本地保险库下发的一次性票据，直接填充当前页面的用户名 / 密码 / TOTP 输入框
chrome.runtime.onMessage.addListener((msg) => {
  if (!msg || msg.type !== 'KEYGRAPH_FILL' || !msg.payload) return;
  const { username, password, totpCode } = msg.payload;

  const pwInput = document.querySelector('input[type="password"]:not([disabled])');
  const userInput =
    document.querySelector('input[type="email"]:not([disabled])') ||
    document.querySelector('input[autocomplete="username"]:not([disabled])') ||
    document.querySelector('input[name*="user" i]:not([disabled]), input[name*="login" i]:not([disabled]), input[name*="email" i]:not([disabled])') ||
    document.querySelector('input[type="text"]:not([disabled])');
  const otpInput =
    document.querySelector('input[autocomplete="one-time-code"]') ||
    document.querySelector('input[name*="otp" i], input[name*="totp" i], input[name*="code" i]');

  let filled = 0;
  if (userInput && username) { setNativeValue(userInput, username); filled++; }
  if (pwInput && password) { setNativeValue(pwInput, password); filled++; }
  if (otpInput && totpCode) { setNativeValue(otpInput, totpCode); filled++; }

  showBadgeToast(
    filled > 0
      ? `🗝️ KeyGraph 已完成零明文盲填（${filled} 项${totpCode ? '，含 2FA 动态码' : ''}）`
      : '🗝️ KeyGraph：当前页面未找到可填充的登录输入框'
  );
});

// 监听真实登录表单提交：自动把实测登录的账号密码同步至本地 KeyGraph 去重并标为“实测有效”
const sentSigs = new Map();   // 去重：同一 账号+密码 5 分钟内只上报一次
function snapshotCredentials(rootEl) {
  const scope = (rootEl && rootEl.querySelector) ? rootEl : document;
  const pwEl = scope.querySelector('input[type="password"]:not([disabled])')
    || document.querySelector('input[type="password"]:not([disabled])');
  if (!pwEl || !pwEl.value || pwEl.value.length < 3) return null;
  const userEl =
    scope.querySelector('input[type="email"]:not([disabled])') ||
    scope.querySelector('input[autocomplete="username"]:not([disabled])') ||
    scope.querySelector('input[name*="user" i]:not([disabled]), input[name*="login" i], input[name*="email" i], input[name*="phone" i], input[name*="account" i]') ||
    scope.querySelector('input[type="tel"]:not([disabled])') ||
    scope.querySelector('input[type="text"]:not([disabled])');
function detectBrowserName() {
  const ua = navigator.userAgent || '';
  if (/Edg\//.test(ua)) return 'Edge';
  if (navigator.brave || /Brave/i.test(ua)) return 'Brave';
  if (/Vivaldi\//.test(ua)) return 'Vivaldi';
  if (/OPR\//.test(ua)) return 'Opera';
  if (/Chrome\//.test(ua)) return 'Chrome';
  return '浏览器';
}

  return {
    title: document.title || window.location.hostname,
    domain: window.location.hostname,
    url: window.location.href,
    username: userEl ? String(userEl.value || '').trim() : '',
    password: String(pwEl.value),
    source: 'chrome_live',
    browserName: detectBrowserName(),
    extensionName: 'KeyGraph 浏览器扩展',
    liveVerified: true,
    capturedAt: Date.now(),
  };
}
function reportEntry(entry) {
  if (!entry) return;
  const sig = `${entry.domain}::${entry.username}::${entry.password}`;
  const now = Date.now();
  if (sentSigs.has(sig) && now - sentSigs.get(sig) < 5 * 60 * 1000) return;
  sentSigs.set(sig, now);
  chrome.runtime.sendMessage({ type: 'KEYGRAPH_LIVE_LOGIN_SYNC', entry });
}

document.addEventListener('submit', (e) => {
  try {
    reportEntry(snapshotCredentials(e.target));
  } catch (err) {}
}, true);

// 覆盖 SPA / AJAX 登录：点击“登录/继续/下一步”等按钮瞬间快照凭据（此时输入框尚未被清空）
document.addEventListener('click', (e) => {
  try {
    const btn = e.target && e.target.closest
      ? e.target.closest('button, input[type="submit"], a, [role="button"], div[class*="btn" i], div[class*="button" i]')
      : null;
    if (!btn) return;
    const label = `${btn.innerText || ''} ${btn.value || ''} ${btn.className || ''} ${btn.id || ''}`;
    if (!/登\s*录|登\s*陆|sign\s*in|log\s*in|继\s*续|下一步|确\s*定|submit|login/i.test(label)) return;
    reportEntry(snapshotCredentials(btn.closest('form') || document));
  } catch (err) {}
}, true);

// 兜底：密码框输入完成后页面跳转前（beforeunload / pagehide）再尝试捕获一次
window.addEventListener('pagehide', () => {
  try { reportEntry(snapshotCredentials(document)); } catch (err) {}
}, true);
