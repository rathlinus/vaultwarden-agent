import { execFile, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { createServer } from 'node:net';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { BW_DATA_DIR, HOME } from './config.js';
import { VaultError, mask } from './format.js';

const require = createRequire(import.meta.url);
const BW_JS = join(dirname(require.resolve('@bitwarden/cli/package.json')), 'build', 'bw.js');
const GUARD_JS = join(dirname(fileURLToPath(import.meta.url)), 'serve-guard.js');
const API_DEVICE_FILE = join(HOME, 'api-device.json');

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

// Talks to the vault through `bw serve` (everything that needs encryption) and, for the few things
// bw has no command for (groups), straight to the Vaultwarden API with the agent's own token.
export class Bw {
  constructor(creds, { log = () => {} } = {}) {
    this.creds = creds;
    this.log = log;
    this.secrets = [creds.masterPassword, creds.clientSecret];
    this.ready = null;
    this.guard = null;
    this.port = null;
    this.apiToken = null;
  }

  env(extra = {}) {
    mkdirSync(BW_DATA_DIR, { recursive: true });
    const env = { ...process.env, BITWARDENCLI_APPDATA_DIR: BW_DATA_DIR, BW_NOINTERACTION: 'true', ...extra };
    delete env.BW_SESSION;
    return env;
  }

  cli(args, extraEnv = {}) {
    return new Promise((resolve) => {
      execFile(process.execPath, [BW_JS, ...args, '--nointeraction'], { env: this.env(extraEnv), windowsHide: true, timeout: 120000 }, (err, stdout, stderr) => {
        resolve({ ok: !err, stdout: String(stdout).trim(), stderr: mask(String(stderr).trim(), this.secrets) });
      });
    });
  }

  async start() {
    const { serverUrl, clientId, clientSecret, masterPassword } = this.creds;
    let status = JSON.parse((await this.cli(['status'])).stdout || '{}');

    if (status.serverUrl !== serverUrl) {
      if (status.status && status.status !== 'unauthenticated') await this.cli(['logout']);
      const r = await this.cli(['config', 'server', serverUrl]);
      if (!r.ok) throw new VaultError(`Could not point bw at ${serverUrl}: ${r.stderr}`);
      status = { status: 'unauthenticated' };
    }
    if (status.status === 'unauthenticated') {
      this.log('logging in with the API key');
      const r = await this.cli(['login', '--apikey'], { BW_CLIENTID: clientId, BW_CLIENTSECRET: clientSecret });
      if (!r.ok) throw new VaultError(`Login with the agent's API key failed: ${r.stderr || r.stdout}. If the key was rotated, update the credentials file (README "Rotate the API key").`);
    }
    const unlock = await this.cli(['unlock', '--passwordenv', 'VWA_MP', '--raw'], { VWA_MP: masterPassword });
    const session = unlock.stdout;
    if (!unlock.ok || !session) throw new VaultError(`Could not unlock the agent vault: ${unlock.stderr || 'no session returned'}. Check the master password in the credentials file.`);
    this.secrets.push(session);

    this.port = await freePort();
    const guard = spawn(process.execPath, [GUARD_JS, BW_JS, String(this.port)], {
      env: this.env({ BW_SESSION: session }),
      stdio: ['pipe', 'ignore', 'pipe'],
      windowsHide: true,
    });
    guard.stderr.on('data', (d) => this.log(`bw serve: ${mask(String(d).trim(), this.secrets)}`));
    guard.on('exit', () => {
      if (this.guard === guard) {
        this.guard = null;
        this.ready = null;
      }
    });
    this.guard = guard;

    const deadline = Date.now() + 60000;
    for (;;) {
      if (this.guard !== guard) throw new VaultError('bw serve exited during startup.');
      try {
        const res = await fetch(`http://127.0.0.1:${this.port}/status`);
        if (res.ok) break;
      } catch {}
      if (Date.now() > deadline) throw new VaultError('bw serve did not come up within 60 s.');
      await new Promise((r) => setTimeout(r, 300));
    }
    await this.raw('POST', '/sync');
    this.log(`ready on 127.0.0.1:${this.port}`);
  }

  ensure() {
    if (!this.ready) {
      this.ready = this.start().catch((e) => {
        this.ready = null;
        this.stop();
        throw e;
      });
    }
    return this.ready;
  }

  async raw(method, path, { query, body } = {}) {
    const url = new URL(`http://127.0.0.1:${this.port}${path}`);
    for (const [k, v] of Object.entries(query || {})) if (v != null && v !== '') url.searchParams.set(k, v);
    let res;
    try {
      res = await fetch(url, {
        method,
        headers: body !== undefined ? { 'Content-Type': 'application/json' } : {},
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
    } catch {
      this.ready = null;
      throw new VaultError('Lost the connection to bw serve; it will be restarted on the next call.');
    }
    const text = await res.text();
    let json;
    try {
      json = JSON.parse(text);
    } catch {
      json = { success: res.ok, message: text };
    }
    return json;
  }

  // Calls bw serve and returns `data`. Unlocks once more if the vault got locked meanwhile.
  async call(method, path, opts = {}) {
    await this.ensure();
    let r = await this.raw(method, path, opts);
    if (!r.success && /locked/i.test(r.message || '')) {
      await this.raw('POST', '/unlock', { body: { password: this.creds.masterPassword } });
      r = await this.raw(method, path, opts);
    }
    if (!r.success && /rate limit/i.test(r.message || ''))
      throw new VaultError('Vaultwarden is rate-limiting logins from this IP (about 10 per minute; bw logs in again on each sync after a change). Wait a minute and try again.');
    if (!r.success) throw new VaultError(mask(r.message || `bw serve answered ${method} ${path} without success`, this.secrets));
    return r.data?.object === 'list' ? r.data.data : r.data;
  }

  // Forced: an unforced sync compares revision dates and can skip right after bw's own write, which
  // leaves items created in the organization out of the local copy. With scripts/patch-bw.mjs a
  // forced sync costs no login.
  sync() {
    return this.call('POST', '/sync', { query: { force: 'true' } });
  }

  // ---- direct Vaultwarden API (groups) ----

  apiDevice() {
    if (existsSync(API_DEVICE_FILE)) return JSON.parse(readFileSync(API_DEVICE_FILE, 'utf8')).id;
    const id = randomUUID();
    mkdirSync(HOME, { recursive: true });
    writeFileSync(API_DEVICE_FILE, JSON.stringify({ id }));
    return id;
  }

  async token() {
    if (this.apiToken && this.apiToken.expires > Date.now() + 30000) return this.apiToken.value;
    const { serverUrl, clientId, clientSecret } = this.creds;
    const form = new URLSearchParams({
      grant_type: 'client_credentials',
      scope: 'api',
      client_id: clientId,
      client_secret: clientSecret,
      device_identifier: this.apiDevice(),
      device_name: 'vaultwarden-agent',
      device_type: '23',
    });
    let res;
    // Vaultwarden allows about 10 logins per minute and IP, and bw's syncs count too: wait it out.
    for (let attempt = 0; ; attempt++) {
      res = await fetch(`${serverUrl}/identity/connect/token`, { method: 'POST', body: form });
      if (res.status !== 429 || attempt >= 4) break;
      await new Promise((r) => setTimeout(r, 15000));
    }
    const j = await res.json().catch(() => ({}));
    if (!res.ok || !j.access_token) throw new VaultError(`Vaultwarden refused the agent's API key: ${mask(j.message || j.error_description || res.statusText, this.secrets)}`);
    this.apiToken = { value: j.access_token, expires: Date.now() + (j.expires_in || 3600) * 1000 };
    return this.apiToken.value;
  }

  async api(method, path) {
    for (let attempt = 0; attempt < 2; attempt++) {
      const res = await fetch(`${this.creds.serverUrl}/api${path}`, { method, headers: { Authorization: `Bearer ${await this.token()}` } });
      if (res.status === 401 && attempt === 0) {
        this.apiToken = null;
        continue;
      }
      const j = await res.json().catch(() => ({}));
      if (!res.ok) throw new VaultError(`Vaultwarden: ${j.message || res.statusText}`);
      return j;
    }
  }

  async stop() {
    const guard = this.guard;
    this.guard = null;
    this.ready = null;
    if (!guard) return;
    await new Promise((resolve) => {
      guard.once('exit', resolve);
      guard.stdin.end();
      setTimeout(() => {
        guard.kill();
        resolve();
      }, 25000).unref();
    });
  }
}
