// KeyGraph（灵钥）· 跨平台原生桌面应用主进程（macOS / Windows / Linux）
const fs = require('fs');
const path = require('path');
const { app, BrowserWindow, Tray, Menu, globalShortcut, nativeImage, shell } = require('electron');
const { createKeyGraphServer } = require('../src/server');
const { createRelayServer } = require('../src/sync/relay-server');

let mainWindow = null;
let spotlightWindow = null;
let tray = null;
let kgServer = null;
let relayServer = null;
let activePort = 4177;
let isQuiting = false;

function startEmbeddedServers() {
  return new Promise((resolve) => {
    const userDataDir = app.getPath('userData');
    const vaultPath = path.join(userDataDir, 'vault.kg.json');
    const relayStorePath = path.join(userDataDir, 'relay-store.json');

    // 打包后 extension 位于 resources/extension，开发时位于 ../extension
    const extDir = app.isPackaged
      ? path.join(process.resourcesPath, 'extension')
      : path.join(__dirname, '..', 'extension');

    // 1. 启动内嵌本地盲同步中继（4188，端口被占用则自动忽略）
    try {
      relayServer = createRelayServer(relayStorePath);
      relayServer.on('error', () => {});
      relayServer.listen(4188, '127.0.0.1');
    } catch (e) {}

    // 2. 启动内嵌 KeyGraph 核心服务（优先 4177 以兼容 Chrome 插件，若占用则回落随机端口）
    const { server } = createKeyGraphServer({
      port: 4177,
      host: '127.0.0.1',
      vaultPath,
      extDir,
    });
    kgServer = server;

    server.on('error', (err) => {
      if (err && err.code === 'EADDRINUSE') {
        server.listen(0, '127.0.0.1', () => {
          activePort = server.address().port;
          resolve(activePort);
        });
      }
    });

    server.listen(4177, '127.0.0.1', () => {
      activePort = 4177;
      resolve(activePort);
    });
  });
}

function createWindow(port) {
  mainWindow = new BrowserWindow({
    width: 1340,
    height: 860,
    minWidth: 1024,
    minHeight: 680,
    title: 'KeyGraph（灵钥）— 零知识身份关系图谱 & AI 凭证网关',
    backgroundColor: '#fef6ee',
    autoHideMenuBar: true,
    titleBarStyle: process.platform === 'darwin' ? 'hiddenInset' : 'default',
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
    },
  });

  mainWindow.loadURL(`http://127.0.0.1:${port}`);

  // 外部链接在系统默认浏览器打开
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith(`http://127.0.0.1:${port}/mobile`)) {
      return { action: 'allow', overrideBrowserWindowOptions: { width: 430, height: 820, backgroundColor: '#080d1c' } };
    }
    shell.openExternal(url);
    return { action: 'deny' };
  });

  mainWindow.on('close', (e) => {
    if (!isQuiting && tray) {
      e.preventDefault();
      mainWindow.hide();
    }
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

function toggleSpotlight() {
  if (spotlightWindow && !spotlightWindow.isDestroyed()) {
    if (spotlightWindow.isVisible()) {
      spotlightWindow.hide();
    } else {
      spotlightWindow.show();
      spotlightWindow.focus();
    }
    return;
  }
  spotlightWindow = new BrowserWindow({
    width: 620,
    height: 460,
    frame: false,
    resizable: false,
    alwaysOnTop: true,
    skipTaskbar: true,
    transparent: true,
    backgroundColor: '#00000000',
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
    },
  });
  spotlightWindow.loadURL(`http://127.0.0.1:${activePort}/spotlight.html`);
  spotlightWindow.on('blur', () => {
    if (spotlightWindow && !spotlightWindow.isDestroyed()) spotlightWindow.hide();
  });
}

function setupTray() {
  try {
    const iconCandidates = [
      path.join(__dirname, '..', 'build', 'icon.png'),
      path.join(__dirname, '..', 'macos', 'AppIcon.png'),
    ];
    const iconPath = iconCandidates.find((p) => fs.existsSync(p));
    const img = iconPath ? nativeImage.createFromPath(iconPath).resize({ width: 18, height: 18 }) : nativeImage.createEmpty();
    tray = new Tray(img);
    tray.setToolTip('灵钥 KeyGraph');
    const menu = Menu.buildFromTemplate([
      {
        label: '打开灵钥主界面',
        click: () => {
          if (!mainWindow) createWindow(activePort);
          else { mainWindow.show(); mainWindow.focus(); }
        },
      },
      {
        label: '快捷呼出搜索 (Ctrl+Shift+Space)',
        click: () => toggleSpotlight(),
      },
      { type: 'separator' },
      {
        label: '退出灵钥',
        click: () => { isQuiting = true; app.quit(); },
      },
    ]);
    tray.setContextMenu(menu);
    tray.on('double-click', () => {
      if (!mainWindow) createWindow(activePort);
      else { mainWindow.show(); mainWindow.focus(); }
    });
  } catch (e) {}
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });
}

app.whenReady().then(async () => {
  const port = await startEmbeddedServers();
  createWindow(port);
  setupTray();
  try {
    globalShortcut.register('CommandOrControl+Shift+Space', () => toggleSpotlight());
  } catch (e) {}

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow(activePort);
    else if (mainWindow) { mainWindow.show(); mainWindow.focus(); }
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin' && !tray) app.quit();
});

app.on('will-quit', () => {
  try { globalShortcut.unregisterAll(); } catch (e) {}
});

app.on('before-quit', () => {
  isQuiting = true;
  try { if (kgServer) kgServer.close(); } catch (e) {}
  try { if (relayServer) relayServer.close(); } catch (e) {}
});
