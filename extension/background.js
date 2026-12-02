// KeyGraph 浏览器扩展后台服务（严格仅与本地 127.0.0.1:4177 保险库通信）
const DAEMON = 'http://127.0.0.1:4177';

async function pollAndFillActiveTab() {
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const tab = tabs && tabs[0];
    if (!tab || !tab.id || !tab.url || !tab.url.startsWith('http')) return;

    const res = await fetch(`${DAEMON}/api/bridge/consume`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ originUrl: tab.url }),
    });
    if (!res.ok) return;
    const data = await res.json();
    if (data && data.ticket) {
      chrome.tabs.sendMessage(tab.id, { type: 'KEYGRAPH_FILL', payload: data.ticket });
    }
  } catch (e) {
    // 本地守护进程未启动时静默忽略
  }
}

// 每 2 秒轮询一次已审批的 30s 一次性盲填票据（仅当用户在主控台点击批准时才存在票据）
chrome.alarms.create('kg_poll', { periodInMinutes: 0.05 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'kg_poll') pollAndFillActiveTab();
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.type === 'KEYGRAPH_POLL_NOW') {
    pollAndFillActiveTab().then(() => sendResponse({ ok: true }));
    return true;
  }
  if (msg && msg.type === 'KEYGRAPH_LIVE_LOGIN_SYNC') {
    fetch(`${DAEMON}/api/browser-sync/import`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ entries: [msg.entry] }),
    })
      .then((r) => r.json())
      .then((d) => sendResponse({ ok: true, data: d }))
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }
  if (msg && msg.type === 'KEYGRAPH_CAPTURE_DRAFT') {
    fetch(`${DAEMON}/api/drafts`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ agentId: 'chrome_extension', note: msg.note }),
    })
      .then((r) => r.json())
      .then((d) => sendResponse({ ok: true, data: d }))
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }
});
