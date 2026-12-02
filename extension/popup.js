const DAEMON = 'http://127.0.0.1:4177';
let currentTab = null;

async function init() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTab = tabs && tabs[0];
  if (currentTab && currentTab.url) {
    try {
      const host = new URL(currentTab.url).hostname;
      document.getElementById('site').textContent = `当前站点：${host}`;
    } catch (e) {}
  }

  try {
    const res = await fetch(`${DAEMON}/api/status`);
    const data = await res.json();
    const st = document.getElementById('st');
    if (data.unlocked) { st.textContent = '已解锁'; st.className = 'status ok'; }
    else { st.textContent = '已锁定'; }
  } catch (e) {
    document.getElementById('st').textContent = '未启动';
  }
}

document.getElementById('btnFill').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'KEYGRAPH_POLL_NOW' }, () => {
    document.getElementById('msg').textContent = '已检查并触发当前站点的一次性盲填票据。';
  });
});

document.getElementById('btnCapture').addEventListener('click', () => {
  if (!currentTab || !currentTab.url) return;
  const host = new URL(currentTab.url).hostname;
  const note = `登录 ${currentTab.title || host} (${host})`;
  chrome.runtime.sendMessage({ type: 'KEYGRAPH_CAPTURE_DRAFT', note }, (res) => {
    document.getElementById('msg').textContent = res && res.ok
      ? '已发送至 KeyGraph 草稿箱，请在主控台确认入库！'
      : '发送失败：请确认本地主控台已启动并解锁。';
  });
});

document.getElementById('btnOpen').addEventListener('click', () => {
  chrome.tabs.create({ url: DAEMON });
});

init();
