// Client for src/daemon.js: finds the running daemon through daemon.json or starts one.
import { spawn } from 'node:child_process';
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, rmSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { HOME } from './config.js';
import { VaultError } from './format.js';

const DAEMON_JS = join(dirname(fileURLToPath(import.meta.url)), 'daemon.js');
const DAEMON_FILE = join(HOME, 'daemon.json');
const LOCK_FILE = join(HOME, 'daemon.lock');

async function post(info, body, timeoutMs) {
  const res = await fetch(`http://127.0.0.1:${info.port}/rpc`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${info.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  return res.json();
}

async function alive() {
  if (!existsSync(DAEMON_FILE)) return null;
  try {
    const info = JSON.parse(readFileSync(DAEMON_FILE, 'utf8'));
    const r = await post(info, { method: 'ping' }, 3000);
    return r.ok ? info : null;
  } catch {
    return null;
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function daemon({ start = true } = {}) {
  let info = await alive();
  if (info || !start) return info;
  mkdirSync(HOME, { recursive: true });
  const deadline = Date.now() + 30000;
  for (;;) {
    let fd;
    try {
      fd = openSync(LOCK_FILE, 'wx');
    } catch {
      // someone else is starting it; a lock older than 60 s is left over from a crash
      try {
        if (Date.now() - statSync(LOCK_FILE).mtimeMs > 60000) rmSync(LOCK_FILE, { force: true });
      } catch {}
      await sleep(300);
      if ((info = await alive())) return info;
      if (Date.now() > deadline) throw new VaultError('Timed out waiting for the vault daemon to start (see ~/.vaultwarden-agent/daemon.log).');
      continue;
    }
    try {
      if ((info = await alive())) return info;
      rmSync(DAEMON_FILE, { force: true });
      spawn(process.execPath, [DAEMON_JS], { detached: true, stdio: 'ignore', windowsHide: true, env: process.env }).unref();
      while (Date.now() < deadline) {
        await sleep(200);
        if ((info = await alive())) return info;
      }
      throw new VaultError('The vault daemon did not start (see ~/.vaultwarden-agent/daemon.log).');
    } finally {
      closeSync(fd);
      rmSync(LOCK_FILE, { force: true });
    }
  }
}

// Calls a Vault method in the daemon. client: { name, command } for the usage log.
export async function rpc(method, args = [], client = {}) {
  const info = await daemon();
  let r;
  try {
    r = await post(info, { method, args, client }, 300000);
  } catch (e) {
    throw new VaultError(`The vault daemon did not answer: ${e.message}`);
  }
  if (!r.ok) throw r.vault ? new VaultError(r.error) : new Error(r.error);
  return r.result;
}

// Stops the daemon, which locks the vault. Returns false if none was running.
export async function stopDaemon() {
  const info = await daemon({ start: false });
  if (!info) return false;
  await post(info, { method: 'shutdown' }, 60000).catch(() => {});
  // wait until the process is gone; it locks the vault on the way out
  for (let i = 0; i < 150; i++) {
    try {
      process.kill(info.pid, 0);
    } catch {
      return true;
    }
    await sleep(200);
  }
  throw new VaultError(`The vault daemon (pid ${info.pid}) did not stop within 30 s.`);
}
