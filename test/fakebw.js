// A stand-in for src/bw.js that keeps items in memory, so the Vault, the MCP tools and `vw` can be
// tested without a vault. Everything in here is made up; FAKE_* values are not real secrets.
import { createServer } from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { VaultError } from '../src/format.js';
import { Vault } from '../src/vault.js';

const body = (n) => Array.from({ length: n }, () => 'FAKE'.repeat(16)).join('\n');
export const FAKE_PEM_BODY = `${body(3)}\nFAKE==`;
export const FAKE_PEM = `-----BEGIN PRIVATE KEY-----\n${FAKE_PEM_BODY}\n-----END PRIVATE KEY-----`;
export const FAKE_P8_BASE64 = Buffer.from(`${FAKE_PEM}\n`).toString('base64');
export const FAKE_NOTES = `Key ID: FAKEKEYID1\nIssuer: 00000000-fake\n${FAKE_PEM}\nUsed by the release workflow.`;
// strings that must never show up in a reply
export const FAKE_SECRETS = ['FAKEFAKEFAKEFAKE', 'FAKE=='];

export function fakeItems() {
  return [
    {
      id: 'item-apple',
      type: 1,
      name: 'agent-test fake p8 key',
      notes: FAKE_NOTES,
      organizationId: 'o1',
      collectionIds: ['c1'],
      revisionDate: '2026-12-03T00:00:00.000Z',
      fields: [
        { name: 'p8_base64', value: FAKE_P8_BASE64, type: 1 },
        { name: 'key_id', value: 'FAKEKEYID1', type: 0 },
        { name: 'api_token', value: 'not-masked-by-pattern', type: 0 },
        { name: 'kundennummer', value: 'K-42', type: 0 },
        { name: 'callback', value: 'https://deploy:FAKEPASSWORD99@example.invalid/hook', type: 0 },
      ],
      login: { username: 'ci@example.invalid', password: 'FAKE-password-123', totp: null, uris: [{ uri: 'https://user:FAKEURLPASS@example.invalid/x', match: null }] },
      passwordHistory: [],
    },
    {
      id: 'item-plain',
      type: 1,
      name: 'agent-test plain',
      notes: 'Login for the test shop. Ask Alex before changing it.',
      organizationId: 'o1',
      collectionIds: ['c1'],
      revisionDate: '2026-12-03T00:00:00.000Z',
      fields: [],
      login: { username: 'shop', password: 'FAKE-shop-pw', totp: null, uris: [] },
      passwordHistory: [],
    },
  ];
}

export class FakeBw {
  constructor(items = fakeItems()) {
    this.items = items;
    this.secrets = [];
    this.calls = [];
    this.failNext = null; // an error message the next write answers with
  }

  ensure() {}

  sync() {}

  async call(method, path, { query = {}, body } = {}) {
    this.calls.push([method, path]);
    if (method === 'GET' && path === '/list/object/organizations') return [{ id: 'o1', name: 'Example Org', status: 2 }];
    if (method === 'GET' && path === '/list/object/collections') return [{ id: 'c1', name: 'Agent' }];
    if (method === 'GET' && path === '/list/object/items') {
      const q = (query.search || '').toLowerCase();
      return structuredClone(this.items.filter((i) => !q || i.name.toLowerCase().includes(q) || (i.notes || '').toLowerCase().includes(q)));
    }
    let m = /^\/object\/item\/(.+)$/.exec(path);
    if (m) {
      const i = this.items.findIndex((x) => x.id === decodeURIComponent(m[1]));
      if (i < 0) throw new VaultError('Not found.');
      if (method === 'GET') return structuredClone(this.items[i]);
      if (method === 'PUT') {
        if (this.failNext) {
          const msg = this.failNext;
          this.failNext = null;
          throw new VaultError(msg);
        }
        this.items[i] = { ...structuredClone(body), id: this.items[i].id, revisionDate: new Date().toISOString() };
        return structuredClone(this.items[i]);
      }
    }
    if (method === 'POST' && path === '/object/item') {
      const created = { ...structuredClone(body), id: `item-${this.items.length + 1}`, revisionDate: new Date().toISOString() };
      this.items.push(created);
      return structuredClone(created);
    }
    if (method === 'GET' && path === '/generate') return { data: 'FAKE-generated-pw' };
    throw new Error(`fake bw: no route for ${method} ${path}`);
  }
}

export function fakeVault(items) {
  const bw = new FakeBw(items);
  return { bw, vault: new Vault(bw) };
}

// A fake daemon for `vw`: answers the daemon's RPC protocol from a Vault with a FakeBw, and writes
// daemon.json into a fresh VW_AGENT_HOME. Returns { home, bw, close }.
export async function fakeDaemon(items) {
  const { bw, vault } = fakeVault(items);
  const home = mkdtempSync(join(tmpdir(), 'vw-fake-'));
  const token = 'fake-daemon-token';
  const server = createServer((req, res) => {
    let raw = '';
    req.on('data', (d) => (raw += d));
    req.on('end', async () => {
      const { method, args = [] } = JSON.parse(raw);
      const send = (b) => res.end(JSON.stringify(b));
      if (req.headers.authorization !== `Bearer ${token}`) return send({ ok: false, error: 'forbidden' });
      if (method === 'ping') return send({ ok: true, result: { pid: process.pid } });
      try {
        send({ ok: true, result: await vault[method](...args.map((a) => (a === null ? undefined : a))) });
      } catch (e) {
        send({ ok: false, vault: e instanceof VaultError, error: e.message });
      }
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  writeFileSync(join(home, 'daemon.json'), JSON.stringify({ pid: process.pid, port: server.address().port, token }));
  return { home, bw, close: () => new Promise((r) => server.close(r)) };
}
