// Desktop shell: starts the Python core on a free local port and shows its page in a locked-down window.
const { app, BrowserWindow, dialog, ipcMain, powerSaveBlocker } = require('electron');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Packed (see pack.py): Python, its packages, the core and Trivy are all inside the app. Otherwise we run from the repo.
const res = process.resourcesPath, packed = fs.existsSync(path.join(res, 'python'));
const root = packed ? res : path.join(__dirname, '..');
const trivy = process.platform === 'win32' ? 'trivy.exe' : 'trivy';
let core, win, origin, quitting = false;

function startCore() {
  return new Promise((resolve, reject) => {
    const own = path.join(root, '.venv', 'bin', 'python'); // made by `uv sync`: the packages the app needs, each checked against its hash
    const python = packed ? path.join(res, 'python', 'bin', 'python3') : process.env.AFVURE_PYTHON || (fs.existsSync(own) ? own : 'python3.12');
    // Opened from Finder, an app does not get the shell's PATH, so add the usual homes of Claude Code.
    // ponytail: a fixed list; ask the login shell for its PATH if users report "Claude Code not found".
    const PATH = [process.env.PATH, path.join(os.homedir(), '.local', 'bin'), path.join(os.homedir(), '.claude', 'local'), '/opt/homebrew/bin', '/usr/local/bin'].join(path.delimiter);
    core = spawn(python, ['-m', 'afvure.web'], {
      cwd: root,
      env: packed
        ? { ...process.env, PATH, PYTHONPATH: [path.join(res, 'core'), path.join(res, 'site')].join(path.delimiter), PYTHONDONTWRITEBYTECODE: '1', PYTHONNOUSERSITE: '1',
            AFVURE_TRIVY: path.join(res, 'trivy', trivy) } // the app never writes inside itself
        : { ...process.env, PATH, PYTHONPATH: path.join(root, 'src'), AFVURE_TRIVY: path.join(__dirname, 'vendor', 'trivy', trivy) },
      stdio: ['pipe', 'pipe', 'inherit'], // the core stops by itself when our end of stdin closes
    });
    core.once('error', reject);
    core.once('exit', code => {
      reject(new Error(`the core stopped (exit code ${code})`));
      if (win && !quitting) {
        dialog.showErrorBox('AFVURE stopped', 'The scanner core stopped unexpectedly. Please reopen the app.');
        app.quit();
      }
    });
    core.stdout.on('data', chunk => {
      const m = /PORT (\d+)/.exec(chunk);
      if (m) resolve(Number(m[1]));
    });
  });
}

app.whenReady().then(async () => {
  try {
    origin = `http://127.0.0.1:${await startCore()}`;
  } catch (err) {
    dialog.showErrorBox('AFVURE could not start', String(err.message));
    return app.quit();
  }
  win = new BrowserWindow({
    width: 1280, height: 860, title: 'AFVURE', backgroundColor: '#090a09',
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
  // The window only ever shows our own local page.
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', (event, url) => { if (!url.startsWith(origin + '/')) event.preventDefault(); });
  win.webContents.on('did-finish-load', () => {
    console.log('window loaded', origin);
    win.show();
    app.focus({ steal: true }); // started from a terminal, macOS otherwise leaves the window behind the others
  });
  win.loadURL(origin + '/');
  // A scan or a look for a path stops while the computer sleeps, so keep it awake only while one is running.
  let awake = null;
  setInterval(async () => {
    const s = await fetch(origin + '/api/state').then(r => r.json()).catch(() => null);
    const busy = !!s && (s.looking || Object.values(s.jobs ?? {}).some(j => j?.running));
    if (busy && awake === null) awake = powerSaveBlocker.start('prevent-app-suspension');
    if (!busy && awake !== null) { powerSaveBlocker.stop(awake); awake = null; }
  }, 10000);
});

ipcMain.handle('pick-folder', async event => {
  if (!event.senderFrame?.url.startsWith(origin + '/')) return null;
  const result = await dialog.showOpenDialog(win, { properties: ['openDirectory'] });
  return result.canceled ? null : result.filePaths[0];
});

app.on('window-all-closed', () => app.quit());
app.on('before-quit', () => { quitting = true; });
app.on('quit', () => core?.kill());
