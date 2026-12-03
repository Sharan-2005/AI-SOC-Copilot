const { app, BrowserWindow, ipcMain, dialog, shell, Tray, Menu, safeStorage, nativeImage } = require('electron');
const path = require('path');
const fs = require('fs');
const http = require('http');
const net = require('net');
const { spawn, execSync } = require('child_process');

// Single instance enforcement
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
}

let mainWindow = null;
let tray = null;
let uiServer = null;
let uiPort = null;
let backendProcess = null;
let backendPort = null;
let backendRunning = false;
let backendError = null;
let backendLogs = [];
let isQuitting = false;
let backgroundMonitoring = true;

const SECRET_KEYS = [
  'DATABASE_URL',
  'GEMINI_API_KEY',
  'VIRUSTOTAL_API_KEY',
  'ABUSEIPDB_API_KEY',
  'JWT_SECRET',
];

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
};

function getUserDataDir() {
  return app.getPath('userData');
}

function getConfigPath() {
  return path.join(getUserDataDir(), 'soc-desktop-config.json');
}

function getIconPath() {
  const packagedPath = path.join(process.resourcesPath || '', 'app.asar', 'build', 'icon.png');
  const devPath = path.join(__dirname, '..', 'build', 'icon.png');
  return fs.existsSync(devPath) ? devPath : packagedPath;
}

function appendLog(line) {
  const msg = String(line || '').trim();
  if (!msg) return;
  // Redact secret values if ever echoed
  const redacted = msg.replace(/(postgresql:\/\/[^\s@]+@|AIza[0-9A-Za-z_-]{10,}|AQ\.[0-9A-Za-z._-]{10,})/g, '[REDACTED]');
  backendLogs.push(`[${new Date().toISOString()}] ${redacted}`);
  if (backendLogs.length > 100) backendLogs.shift();
}

function loadRawConfigRecord() {
  const cfgPath = getConfigPath();
  if (!fs.existsSync(cfgPath)) {
    return { secrets: {}, settings: { GEMINI_MODEL: 'gemini-3.5-flash-lite', PROTECTED_TARGET_IPS: '127.0.0.1' }, backgroundMonitoring: true };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf-8'));
    return {
      secrets: parsed.secrets || {},
      settings: parsed.settings || { GEMINI_MODEL: 'gemini-3.5-flash-lite', PROTECTED_TARGET_IPS: '127.0.0.1' },
      backgroundMonitoring: parsed.backgroundMonitoring !== undefined ? Boolean(parsed.backgroundMonitoring) : true,
    };
  } catch {
    return { secrets: {}, settings: { GEMINI_MODEL: 'gemini-3.5-flash-lite', PROTECTED_TARGET_IPS: '127.0.0.1' }, backgroundMonitoring: true };
  }
}

function decryptSecret(val) {
  if (!val || typeof val !== 'object') return '';
  if (val.encrypted && safeStorage.isEncryptionAvailable()) {
    try {
      return safeStorage.decryptString(Buffer.from(val.data, 'base64'));
    } catch {
      return '';
    }
  }
  return val.plain || '';
}

function encryptSecret(plain) {
  if (safeStorage.isEncryptionAvailable()) {
    const buf = safeStorage.encryptString(String(plain));
    return { encrypted: true, data: buf.toString('base64') };
  }
  return { encrypted: false, plain: String(plain) };
}

function getEffectiveRuntimeEnv() {
  const rec = loadRawConfigRecord();
  const env = { ...process.env };

  // In non-packaged development only, seed defaults from root .env if userData has not been configured yet
  if (!app.isPackaged) {
    const devEnvPath = path.join(__dirname, '..', '..', '.env');
    if (fs.existsSync(devEnvPath)) {
      const lines = fs.readFileSync(devEnvPath, 'utf-8').split(/\r?\n/);
      for (const line of lines) {
        const m = line.match(/^([A-Za-z0-9_]+)=(.*)$/);
        if (m && !env[m[1]]) {
          env[m[1]] = m[2].trim();
        }
      }
    }
  }

  for (const key of SECRET_KEYS) {
    const dec = decryptSecret(rec.secrets[key]);
    if (dec) env[key] = dec;
  }

  for (const [k, v] of Object.entries(rec.settings || {})) {
    if (v !== undefined && v !== null && String(v).trim() !== '') {
      env[k] = String(v).trim();
    }
  }

  backgroundMonitoring = rec.backgroundMonitoring;

  env.DESKTOP_MODE = 'true';
  env.ENVIRONMENT = env.ENVIRONMENT || 'production';
  env.DEBUG = 'False';
  env.SOC_DATA_DIR = getUserDataDir();
  return env;
}

function getConfigStatus() {
  const runtime = getEffectiveRuntimeEnv();
  return {
    hasDatabaseUrl: Boolean((runtime.DATABASE_URL || '').trim() && !runtime.DATABASE_URL.includes('localhost:5432/soc_copilot') ? true : Boolean((runtime.DATABASE_URL || '').trim())),
    hasGeminiKey: Boolean((runtime.GEMINI_API_KEY || '').trim()),
    hasVirusTotalKey: Boolean((runtime.VIRUSTOTAL_API_KEY || '').trim()),
    hasAbuseIpdbKey: Boolean((runtime.ABUSEIPDB_API_KEY || '').trim()),
    geminiModel: runtime.GEMINI_MODEL || 'gemini-3.5-flash-lite',
    protectedTargetIps: runtime.PROTECTED_TARGET_IPS || '127.0.0.1',
    configDir: getUserDataDir(),
  };
}

function saveConfigPayload(payload) {
  const rec = loadRawConfigRecord();
  for (const key of SECRET_KEYS) {
    if (payload[key] && String(payload[key]).trim()) {
      rec.secrets[key] = encryptSecret(String(payload[key]).trim());
    }
  }
  if (payload.GEMINI_MODEL) rec.settings.GEMINI_MODEL = String(payload.GEMINI_MODEL).trim();
  if (payload.PROTECTED_TARGET_IPS !== undefined) {
    rec.settings.PROTECTED_TARGET_IPS = String(payload.PROTECTED_TARGET_IPS).trim();
  }
  rec.backgroundMonitoring = backgroundMonitoring;

  fs.mkdirSync(getUserDataDir(), { recursive: true });
  fs.writeFileSync(getConfigPath(), JSON.stringify(rec, null, 2), 'utf-8');
}

function checkNpcapInstalled() {
  if (process.platform !== 'win32') {
    return { installed: false, winpcapMode: false, message: 'Windows only' };
  }
  const sysRoot = process.env.SystemRoot || 'C:\\Windows';
  const npcapDll = path.join(sysRoot, 'System32', 'Npcap', 'wpcap.dll');
  const npcapDll64 = path.join(sysRoot, 'SysWOW64', 'Npcap', 'wpcap.dll');
  const winpcapCompatDll = path.join(sysRoot, 'System32', 'wpcap.dll');

  const dllFound = fs.existsSync(npcapDll) || fs.existsSync(npcapDll64);
  const winpcapMode = fs.existsSync(winpcapCompatDll);

  let serviceFound = false;
  try {
    execSync('reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\npcap', { stdio: 'ignore' });
    serviceFound = true;
  } catch {
    serviceFound = false;
  }

  const installed = dllFound || serviceFound;
  return {
    installed,
    winpcapMode,
    downloadUrl: 'https://npcap.com/#download',
    message: installed
      ? (winpcapMode ? 'Npcap installed with WinPcap API-compatible mode.' : 'Npcap detected.')
      : 'Npcap is not installed. Install Npcap (WinPcap API-compatible mode) for live packet capture.',
  };
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function getFrontendDistDir() {
  if (app.isPackaged) {
    return path.join(process.resourcesPath, 'frontend-dist');
  }
  return path.join(__dirname, '..', '..', 'frontend', 'dist');
}

function startLocalUiServer() {
  return new Promise((resolve, reject) => {
    const distDir = getFrontendDistDir();
    uiServer = http.createServer((req, res) => {
      const reqUrl = (req.url || '/').split('?')[0];

      // Proxy /api/* to local Python backend
      if (reqUrl.startsWith('/api')) {
        if (!backendPort) {
          res.writeHead(503, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ detail: 'Backend service is starting or unavailable.' }));
          return;
        }
        const proxyReq = http.request(
          {
            hostname: '127.0.0.1',
            port: backendPort,
            path: req.url,
            method: req.method,
            headers: { ...req.headers, host: `127.0.0.1:${backendPort}` },
          },
          (proxyRes) => {
            res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
            proxyRes.pipe(res, { end: true });
          }
        );
        proxyReq.on('error', (err) => {
          res.writeHead(502, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ detail: `Backend proxy error: ${err.message}` }));
        });
        req.pipe(proxyReq, { end: true });
        return;
      }

      // Serve static React bundle
      let targetPath = path.join(distDir, reqUrl === '/' ? 'index.html' : reqUrl);
      if (!targetPath.startsWith(distDir) || !fs.existsSync(targetPath) || fs.statSync(targetPath).isDirectory()) {
        targetPath = path.join(distDir, 'index.html');
      }
      if (!fs.existsSync(targetPath)) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Frontend build not found. Run npm run build:frontend first.');
        return;
      }
      const ext = path.extname(targetPath).toLowerCase();
      res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
      fs.createReadStream(targetPath).pipe(res);
    });

    uiServer.on('error', reject);
    uiServer.listen(0, '127.0.0.1', () => {
      uiPort = uiServer.address().port;
      resolve(uiPort);
    });
  });
}

function waitForBackendHealth(port, timeoutMs = 40000) {
  const started = Date.now();
  return new Promise((resolve) => {
    const attempt = () => {
      const req = http.get(`http://127.0.0.1:${port}/`, (res) => {
        res.resume();
        if (res.statusCode === 200) {
          resolve(true);
        } else if (Date.now() - started < timeoutMs) {
          setTimeout(attempt, 400);
        } else {
          resolve(false);
        }
      });
      req.on('error', () => {
        if (Date.now() - started < timeoutMs) {
          setTimeout(attempt, 400);
        } else {
          resolve(false);
        }
      });
      req.setTimeout(3000, () => req.destroy());
    };
    attempt();
  });
}

async function stopBackend() {
  if (!backendProcess) return;
  const proc = backendProcess;
  backendProcess = null;
  backendRunning = false;

  // Ask backend endpoint monitors to stop cleanly first
  if (backendPort) {
    try {
      await new Promise((resolve) => {
        const r = http.request(
          { hostname: '127.0.0.1', port: backendPort, path: '/api/endpoint/stop-all', method: 'POST', timeout: 1500 },
          () => resolve()
        );
        r.on('error', () => resolve());
        r.on('timeout', () => { r.destroy(); resolve(); });
        r.end();
      });
    } catch {
      // ignore
    }
  }

  try {
    if (process.platform === 'win32' && proc.pid) {
      execSync(`taskkill /PID ${proc.pid} /T /F`, { stdio: 'ignore' });
    } else {
      proc.kill('SIGTERM');
    }
  } catch {
    // already exited
  }
}

async function startBackend() {
  await stopBackend();
  backendError = null;
  backendPort = await getFreePort();

  const runtimeEnv = getEffectiveRuntimeEnv();
  runtimeEnv.HOST = '127.0.0.1';
  runtimeEnv.PORT = String(backendPort);
  runtimeEnv.CORS_ORIGINS = `http://127.0.0.1:${uiPort},http://localhost:${uiPort}`;

  const packagedExe = path.join(process.resourcesPath || '', 'backend', 'ai-soc-backend.exe');
  const devBuiltExe = path.join(__dirname, '..', 'resources', 'backend', 'ai-soc-backend.exe');

  let cmd;
  let args;
  let cwd;

  if (app.isPackaged) {
    cmd = packagedExe;
    args = ['--host', '127.0.0.1', '--port', String(backendPort)];
    cwd = path.dirname(packagedExe);
  } else if (fs.existsSync(devBuiltExe)) {
    cmd = devBuiltExe;
    args = ['--host', '127.0.0.1', '--port', String(backendPort)];
    cwd = path.dirname(devBuiltExe);
  } else {
    cmd = 'python';
    args = [path.join(__dirname, '..', '..', 'backend', 'desktop_entry.py'), '--host', '127.0.0.1', '--port', String(backendPort)];
    cwd = path.join(__dirname, '..', '..', 'backend');
  }

  if ((app.isPackaged || cmd.endsWith('.exe')) && !fs.existsSync(cmd)) {
    backendError = `Packaged backend executable missing at ${cmd}`;
    appendLog(backendError);
    return false;
  }

  try {
    backendProcess = spawn(cmd, args, {
      cwd,
      env: runtimeEnv,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    backendProcess.stdout.on('data', (d) => appendLog(d.toString()));
    backendProcess.stderr.on('data', (d) => appendLog(d.toString()));
    backendProcess.on('exit', (code) => {
      backendRunning = false;
      if (!isQuitting && code !== 0) {
        backendError = `Backend process exited with code ${code}`;
        appendLog(backendError);
      }
    });

    const healthy = await waitForBackendHealth(backendPort, 40000);
    backendRunning = healthy;
    if (!healthy && !backendError) {
      backendError = 'Backend did not respond to health probe within 40 seconds.';
    }
    return healthy;
  } catch (err) {
    backendError = err.message;
    backendRunning = false;
    return false;
  }
}

function createTray() {
  try {
    const icon = nativeImage.createFromPath(getIconPath());
    tray = new Tray(icon.isEmpty() ? nativeImage.createEmpty() : icon);
    const rebuildMenu = () => {
      const menu = Menu.buildFromTemplate([
        {
          label: 'Open AI SOC Copilot',
          click: () => {
            if (mainWindow) {
              mainWindow.show();
              mainWindow.focus();
            }
          },
        },
        {
          label: `Background Monitoring: ${backgroundMonitoring ? 'ON' : 'OFF'}`,
          click: () => {
            backgroundMonitoring = !backgroundMonitoring;
            const rec = loadRawConfigRecord();
            rec.backgroundMonitoring = backgroundMonitoring;
            fs.mkdirSync(getUserDataDir(), { recursive: true });
            fs.writeFileSync(getConfigPath(), JSON.stringify(rec, null, 2), 'utf-8');
            rebuildMenu();
          },
        },
        { type: 'separator' },
        {
          label: 'Quit AI SOC Copilot',
          click: async () => {
            isQuitting = true;
            await stopBackend();
            app.quit();
          },
        },
      ]);
      tray.setContextMenu(menu);
    };
    tray.setToolTip('AI SOC Copilot — Local Endpoint Monitor');
    tray.on('double-click', () => {
      if (mainWindow) {
        mainWindow.show();
        mainWindow.focus();
      }
    });
    rebuildMenu();
  } catch (err) {
    appendLog(`Tray initialization skipped: ${err.message}`);
  }
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1360,
    height: 860,
    minWidth: 960,
    minHeight: 640,
    show: !process.argv.includes('--smoke-test'),
    title: 'AI SOC Copilot',
    icon: getIconPath(),
    backgroundColor: '#0B0F19',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
    },
  });

  mainWindow.setMenuBarVisibility(false);

  // Restrict external navigation inside the desktop shell
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith('https://')) {
      shell.openExternal(url);
    }
    return { action: 'deny' };
  });

  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (!url.startsWith(`http://127.0.0.1:${uiPort}`)) {
      event.preventDefault();
    }
  });

  mainWindow.on('close', (event) => {
    if (!isQuitting && backgroundMonitoring) {
      event.preventDefault();
      mainWindow.hide();
    }
  });

  mainWindow.loadURL(`http://127.0.0.1:${uiPort}/`);
}

// ============================================================================
// IPC HANDLERS (Strictly validated, secrets never returned to renderer)
// ============================================================================
ipcMain.handle('desktop:get-app-info', () => ({
  version: app.getVersion(),
  packaged: app.isPackaged,
  platform: process.platform,
  userDataDir: getUserDataDir(),
}));

ipcMain.handle('desktop:get-config-status', () => getConfigStatus());

ipcMain.handle('desktop:save-config', async (_evt, payload) => {
  try {
    saveConfigPayload(payload || {});
    const ok = await startBackend();
    return { ok, error: ok ? null : backendError };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('desktop:get-backend-status', () => ({
  running: backendRunning,
  port: backendPort,
  error: backendError,
  logs: backendLogs.slice(-20),
}));

ipcMain.handle('desktop:restart-backend', async () => {
  const ok = await startBackend();
  return { ok, error: ok ? null : backendError };
});

ipcMain.handle('desktop:check-npcap', () => checkNpcapInstalled());

ipcMain.handle('desktop:open-external', (_evt, url) => {
  if (typeof url === 'string' && (url.startsWith('https://npcap.com') || url.startsWith('https://attack.mitre.org'))) {
    shell.openExternal(url);
    return true;
  }
  return false;
});

ipcMain.handle('desktop:select-paths', async (_evt, mode) => {
  const properties = mode === 'directory'
    ? ['openDirectory', 'multiSelections']
    : ['openFile', 'multiSelections'];
  const res = await dialog.showOpenDialog(mainWindow, {
    title: mode === 'directory' ? 'Select Log Directory to Monitor' : 'Select Log File(s) to Monitor',
    properties,
    filters: mode === 'directory' ? undefined : [
      { name: 'Security Logs', extensions: ['log', 'txt', 'json', 'ndjson', 'csv', 'xml'] },
      { name: 'All Files', extensions: ['*'] },
    ],
  });
  return res.canceled ? [] : res.filePaths;
});

ipcMain.handle('desktop:get-bg-monitoring', () => backgroundMonitoring);

ipcMain.handle('desktop:set-bg-monitoring', (_evt, enabled) => {
  backgroundMonitoring = Boolean(enabled);
  const rec = loadRawConfigRecord();
  rec.backgroundMonitoring = backgroundMonitoring;
  fs.mkdirSync(getUserDataDir(), { recursive: true });
  fs.writeFileSync(getConfigPath(), JSON.stringify(rec, null, 2), 'utf-8');
  return backgroundMonitoring;
});

app.on('second-instance', () => {
  if (mainWindow) {
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.show();
    mainWindow.focus();
  }
});

app.whenReady().then(async () => {
  await startLocalUiServer();
  createTray();
  createWindow();
  const backendOk = await startBackend();

  if (process.argv.includes('--smoke-test')) {
    const fetchJson = (urlPath) =>
      new Promise((resolve, reject) => {
        http
          .get(`http://127.0.0.1:${uiPort}${urlPath}`, (res) => {
            let body = '';
            res.on('data', (c) => { body += c; });
            res.on('end', () => resolve({ status: res.statusCode, body }));
          })
          .on('error', reject);
      });

    try {
      const uiRes = await fetchJson('/');
      const healthRes = await fetchJson('/api/health');
      const endpointRes = await fetchJson('/api/endpoint/status');
      const npcap = checkNpcapInstalled();
      const summary = {
        backendOk,
        uiStatus: uiRes.status,
        uiHasRoot: uiRes.body.includes('id="root"'),
        healthStatus: healthRes.status,
        healthBody: JSON.parse(healthRes.body || '{}'),
        endpointStatus: endpointRes.status,
        endpointBody: JSON.parse(endpointRes.body || '{}'),
        npcap,
        backendPort,
        uiPort,
      };
      fs.writeFileSync(
        path.join(require('os').tmpdir(), 'ai-soc-electron-smoke.json'),
        JSON.stringify(summary, null, 2),
        'utf-8'
      );

      const ok = backendOk && uiRes.status === 200 && healthRes.status === 200 && endpointRes.status === 200;
      isQuitting = true;
      await stopBackend();
      if (uiServer) uiServer.close();
      app.exit(ok ? 0 : 1);
    } catch (err) {
      fs.writeFileSync(
        path.join(require('os').tmpdir(), 'ai-soc-electron-smoke.json'),
        JSON.stringify({ error: err.message, backendError }, null, 2),
        'utf-8'
      );
      isQuitting = true;
      await stopBackend();
      if (uiServer) uiServer.close();
      app.exit(1);
    }
  }
});

app.on('before-quit', async (event) => {
  if (!isQuitting) {
    isQuitting = true;
    event.preventDefault();
    await stopBackend();
    if (uiServer) uiServer.close();
    app.exit(0);
  }
});

app.on('window-all-closed', () => {
  if (!backgroundMonitoring) {
    isQuitting = true;
    app.quit();
  }
});
