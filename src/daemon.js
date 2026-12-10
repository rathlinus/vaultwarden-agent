// The one process that holds the unlocked agent vault. The MCP server and the `vw` command are
// clients. Started on demand by src/rpc.js, it listens on 127.0.0.1 on a random port, accepts only
// requests with the token from daemon.json (readable by this Windows user only) and exits after
// VW_AGENT_IDLE_MIN minutes without requests (default 15), locking the vault.
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { appendFileSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { Bw } from './bw.js';
import { HOME, loadCredentials } from './config.js';
import { VaultError, argSecrets, mask } from './format.js';
import { Vault } from './vault.js';

export const DAEMON_FILE = join(HOME, 'daemon.json');
const LOG_FILE = join(HOME, 'daemon.log');
const USAGE_FILE = join(HOME, 'usage.log');
const IDLE_MS = Number(process.env.VW_AGENT_IDLE_MIN || 15) * 60000;

const METHODS = new Set([
  'search', 'get', 'reveal', 'generate', 'createLogin', 'update', 'share', 'delete', 'restore',
  'membersAndGroups', 'listCollections', 'createCollection', 'updateCollection', 'resolveRefs', 'storeValue',
  'scanSecrets', 'cleanNotes',
]);
// Calls that hand out or take in secret values are written to usage.log (names, never values).
const AUDITED = new Set(['cleanNotes', 'reveal', 'resolveRefs', 'storeValue', 'createLogin', 'update', 'share', 'delete', 'restore', 'createCollection', 'updateCollection']);

mkdirSync(HOME, { recursive: true });
const log = (msg) => appendFileSync(LOG_FILE, `${new Date().toISOString()} ${msg}\n`);

let bw = null;
let vault = null;
// Credential problems are reported to the caller instead of crashing before daemon.json exists.
const init = loadCredentials().then((creds) => {
  bw = new Bw(creds, { log });
  vault = new Vault(bw);
});
init.catch(() => {});
const token = randomBytes(32).toString('hex');
let idleTimer;
let stopping = false;

function audit(method, args, result, client) {
  if (!AUDITED.has(method)) return;
  let what;
  if (method === 'resolveRefs') what = result.map((r) => `${r.name} / ${args[0].find((a) => a.ref === r.ref)?.what}`);
  else if (method === 'reveal') what = [`${args[0]} / ${args[1]}${args[2] ? `:${args[2]}` : ''}`];
  else if (method === 'storeValue') what = [`${args[0].item} / ${args[0].what}`];
  else what = [typeof args[0] === 'string' ? args[0] : args[0]?.name ?? args[0]?.id ?? ''];
  appendFileSync(USAGE_FILE, JSON.stringify({ time: new Date().toISOString(), client: client?.name, command: client?.command, method, what }) + '\n');
}

async function shutdown(reason) {
  if (stopping) return;
  stopping = true;
  log(`stopping: ${reason}`);
  rmSync(DAEMON_FILE, { force: true });
  await bw?.stop();
  process.exit(0);
}

function touch() {
  clearTimeout(idleTimer);
  idleTimer = setTimeout(() => shutdown('idle'), IDLE_MS);
}

const server = createServer((req, res) => {
  const send = (code, body) => {
    res.writeHead(code, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  };
  const given = Buffer.from(String(req.headers.authorization || '').replace(/^Bearer /, ''));
  const want = Buffer.from(token);
  if (req.headers.origin || given.length !== want.length || !timingSafeEqual(given, want)) return send(403, { ok: false, error: 'forbidden' });
  if (req.method !== 'POST' || req.url !== '/rpc') return send(404, { ok: false, error: 'not found' });

  let body = '';
  req.on('data', (d) => (body += d));
  req.on('end', async () => {
    touch();
    let method, args, client;
    try {
      ({ method, args = [], client } = JSON.parse(body));
    } catch {
      return send(400, { ok: false, error: 'bad request' });
    }
    if (method === 'ping') return send(200, { ok: true, result: { pid: process.pid } });
    if (method === 'shutdown') {
      send(200, { ok: true, result: 'locked' });
      return shutdown('requested');
    }
    if (!METHODS.has(method)) return send(400, { ok: false, error: `unknown method ${method}` });
    try {
      await init;
    } catch (e) {
      send(200, { ok: false, vault: true, error: e.message });
      return shutdown(`credentials: ${e.message}`);
    }
    try {
      // JSON has no undefined: turn null arguments back into "not given" so defaults apply
      const result = await vault[method](...args.map((a) => (a === null ? undefined : a)));
      audit(method, args, result, client);
      send(200, { ok: true, result });
    } catch (e) {
      // errors never show secrets: the vault's own, the call's arguments, or anything secret-looking
      const secrets = [...(bw?.secrets || []), ...argSecrets(args)];
      if (!(e instanceof VaultError)) log(`${method}: ${mask(e.stack || e.message, secrets)}`);
      send(200, { ok: false, vault: e instanceof VaultError, error: mask(e instanceof VaultError ? e.message : `Unexpected error: ${e.message}`, secrets) });
    }
  });
});

server.listen(0, '127.0.0.1', () => {
  const { port } = server.address();
  writeFileSync(DAEMON_FILE, JSON.stringify({ pid: process.pid, port, token }), { mode: 0o600 });
  log(`listening on 127.0.0.1:${port}, pid ${process.pid}`);
  touch();
  init.then(() => bw.ensure()).catch((e) => log(`startup: ${mask(e.message, bw?.secrets)}`));
});

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
