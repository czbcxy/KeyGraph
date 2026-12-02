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
document.addEventListener('submit', (e) => {
  try {
    const form = e.target;
    if (!form || !form.querySelector) return;
    const pwEl = form.querySelector('input[type="password"]');
    if (!pwEl || !pwEl.value || pwEl.value.length < 3) return;
    const userEl =
      form.querySelector('input[type="email"]') ||
      form.querySelector('input[autocomplete="username"]') ||
      form.querySelector('input[name*="user" i], input[name*="login" i], input[name*="email" i]') ||
      form.querySelector('input[type="text"]');
    const entry = {
      title: document.title || window.location.hostname,
      domain: window.location.hostname,
      url: window.location.href,
      username: userEl ? String(userEl.value || '').trim() : '',
      password: String(pwEl.value),
      source: 'chrome_live',
      liveVerified: true,
      capturedAt: Date.now(),
    };
    chrome.runtime.sendMessage({ type: 'KEYGRAPH_LIVE_LOGIN_SYNC', entry });
  } catch (err) {}
}, true);
