// Live test against the real vault, through the MCP server exactly as an agent uses it.
//
//   node test/live.mjs              run all checks, then purge the test items
//   node test/live.mjs --keep       run all checks, leave the items for a look in the web vault
//   node test/live.mjs --cleanup    only purge leftover test items (names starting "agent-test ")
//
// Works in the collection "Agent" (or VW_TEST_COLLECTION), where the agent has "Can manage".
// VW_TEST_AGENT_EMAIL is the agent account's email address. Test items are named
// "agent-test ...". Purging (permanent delete) is not a tool on purpose; the script does it with
// bw directly in the agent's data dir.
import { execFile } from 'node:child_process';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { loadCredentials } from '../src/config.js';
import { connect } from './client.js';
import { PREFIX, purge } from './purge.js';
import { totp } from './totp.js';

const run = promisify(execFile);
const args = new Set(process.argv.slice(2));
const COL = process.env.VW_TEST_COLLECTION || 'Agent';
const ME = process.env.VW_TEST_AGENT_EMAIL;
if (!ME && !args.has('--cleanup')) {
  console.error('Set VW_TEST_AGENT_EMAIL to the agent account\'s email address.');
  process.exit(2);
}
let failures = 0;

function check(cond, msg) {
  console.log(`${cond ? 'ok  ' : 'FAIL'} ${msg}`);
  if (!cond) failures++;
}

if (args.has('--cleanup')) {
  await purge();
  process.exit(0);
}

const mcp = await connect();
const { call, fail, stderr, close } = mcp;
try {
  const secret = 'JBSWY3DPEHPK3PXP';
  const stamp = new Date().toISOString().slice(0, 19);

  // 1. create with generated password, TOTP and two URLs; read back
  const c = await call('vault_create_login', {
    name: `${PREFIX}hetzner ${stamp}`,
    username: 'ops@example.com',
    generate: { length: 32 },
    totp: 'jbsw y3dp ehpk 3pxp',
    urls: [{ uri: 'https://console.hetzner.cloud' }, { uri: 'https://accounts.hetzner.com/login', match: 'starts_with' }],
    notes: 'created by test/live.mjs',
    fields: [{ name: 'api_token', value: 'tok-123456', hidden: true }, { name: 'kundennummer', value: 'K-42' }],
    collections: [COL],
  });
  const id = c.created.id;
  check(c.created.collections.includes(COL) && c.created.in_organization, `1 created in the organization, collection ${COL}`);
  check(!JSON.stringify(c).includes('tok-123456'), '1 create result holds no secrets');
  const g = await call('vault_get', { id });
  check(g.username === 'ops@example.com' && g.urls.length === 2 && g.urls[1].match === 'starts_with', '1 username and both URLs with match type read back');
  check(g.fields.find((f) => f.name === 'api_token')?.value === undefined && g.fields.find((f) => f.name === 'kundennummer')?.value === 'K-42', '1 hidden field value withheld, text field shown');
  const pw1 = (await call('vault_reveal', { id, what: 'password' })).password;
  check(pw1.length === 32, '1 generated password has 32 characters');
  check((await call('vault_reveal', { id, what: 'totp_secret' })).totp_secret === secret, '1 TOTP secret stored normalized');
  const code = (await call('vault_reveal', { id, what: 'totp_code' })).totp_code;
  check([totp(secret), totp(secret, Date.now() - 30000)].includes(code), `1 TOTP code ${code} matches the one computed from the secret`);
  check((await call('vault_reveal', { id, what: 'field', field_name: 'api_token' })).value === 'tok-123456', '1 hidden field readable through vault_reveal');

  // 2. update only the password
  await call('vault_update', { id, password: 'Changed-Password-1!' });
  const g2 = await call('vault_get', { id });
  check(g2.username === g.username && JSON.stringify(g2.urls) === JSON.stringify(g.urls) && g2.has_totp && g2.notes === g.notes, '2 username, URLs, TOTP, notes unchanged');
  check(JSON.stringify(g2.fields) === JSON.stringify(g.fields), '2 custom fields unchanged');
  check((await call('vault_reveal', { id, what: 'password' })).password === 'Changed-Password-1!', '2 new password stored');
  const hist = (await call('vault_reveal', { id, what: 'password_history' })).password_history;
  check(hist[0]?.password === pw1, '2 old password is first in the password history');

  // 3. share: personal item into the org, then add/remove a collection
  const { cols } = await call('vault_collections', { action: 'list' }).then((r) => ({ cols: r.collections }));
  const other = cols.find((x) => x.name !== COL && !x.access);
  const p = await call('vault_create_login', { name: `${PREFIX}personal ${stamp}`, username: 'x', password: 'y-personal', personal: true });
  check(!p.created.in_organization, '3 personal item created outside the organization');
  const moved = await call('vault_share', { id: p.created.id, collections: [COL] });
  check(moved.shared.in_organization && moved.shared.collections.join() === COL, `3 personal item moved into ${COL}: ${moved.shared.collections}`);
  check((await call('vault_reveal', { id: p.created.id, what: 'password' })).password === 'y-personal', '3 moved item still decrypts (re-encrypted with the org key)');
  if (other) {
    const added = await call('vault_share', { id, collections: [other.name], mode: 'add' });
    check(added.shared.collections.sort().join() === [COL, other.name].sort().join(), `3 added collection ${other.name}`);
    const inOther = await call('vault_search', { collection: other.name, query: PREFIX.trim() });
    check(inOther.some((i) => i.id === id), `3 item listed in ${other.name}`);
    const removed = await call('vault_share', { id, collections: [other.name], mode: 'remove' });
    check(removed.shared.collections.join() === COL, `3 removed collection ${other.name}`);
  } else console.log('skip 3 add/remove: no second collection the agent manages');

  // 4. group and member access on the test collection
  const mg = await call('vault_members_and_groups');
  // an access change must keep every entry it doesn't mention (Vaultwarden replaces the whole list)
  const keep = await call('vault_collections', { action: 'update', collection: COL, members: [{ member: ME, access: 'manage' }] });
  const owner = mg.members.find((m) => m.role === 'owner');
  check(keep.updated.members.some((m) => m.id === owner.id && m.access === 'manage'), `4 owner ${owner.email} keeps "manage" after an access change`);
  const before = (await call('vault_collections', { action: 'list' })).collections.find((x) => x.name === COL);
  const group = mg.groups[0];
  const human = mg.members.find((m) => m.email !== ME && m.status === 'confirmed' && m.role === 'user');
  if (group) {
    const u = await call('vault_collections', {
      action: 'update',
      collection: COL,
      groups: [{ group: group.name, access: 'view_except_passwords' }],
      ...(human ? { members: [{ member: human.email, access: 'view' }] } : {}),
    });
    const ug = u.updated.groups.find((x) => x.id === group.id);
    check(ug?.access === 'view_except_passwords', `4 group ${group.name} has view_except_passwords`);
    if (human) check(u.updated.members.find((x) => x.id === human.id)?.access === 'view', `4 member ${human.email} has view`);
    const keptAll = before.members.every((m) => u.updated.members.some((x) => x.id === m.id)) && before.groups.every((m) => u.updated.groups.some((x) => x.id === m.id));
    check(keptAll, '4 existing access entries kept');
    const r = await call('vault_collections', { action: 'update', collection: COL, groups: [{ group: group.name, access: 'none' }], ...(human ? { members: [{ member: human.email, access: 'none' }] } : {}) });
    check(!r.updated.groups.some((x) => x.id === group.id), '4 group access removed again');
  } else console.log('skip 4: no group in the organization');
  // A Custom role without the "any collection" permissions can't create collections; with them it can.
  const created = await mcp.client.callTool({ name: 'vault_collections', arguments: { action: 'create', name: `${PREFIX}col` } }, undefined, { timeout: 300000 });
  const createdText = created.content?.[0]?.text ?? '';
  if (created.isError) check(createdText.includes('may not create collections'), `4 creating a collection refused with a clear message: ${createdText.slice(0, 80)}`);
  else {
    const col = JSON.parse(createdText).created;
    check(col.name === `${PREFIX}col` && col.members.some((m) => m.access === 'manage'), '4 collection created (the agent has the "any collection" permissions, so it sees every collection)');
  }

  // 5. delete and restore
  await call('vault_delete', { id: p.created.id });
  check(!(await call('vault_search', { query: PREFIX.trim() })).some((i) => i.id === p.created.id), '5 deleted item gone from the normal list');
  check((await call('vault_search', { query: PREFIX.trim(), deleted: true })).some((i) => i.id === p.created.id), '5 deleted item in the trash');
  await call('vault_restore', { id: p.created.id });
  check((await call('vault_search', { query: PREFIX.trim() })).some((i) => i.id === p.created.id), '5 restored');

  // 6. break things
  check((await fail('vault_create_login', { name: `${PREFIX}x`, collections: ['Gibt-es-nicht'] })).includes('Collection "Gibt-es-nicht" not found. Known:'), '6 unknown collection named in the error');
  check((await fail('vault_get', { id: '00000000-0000-0000-0000-000000000000' })).includes('No item with id'), '6 unknown item id');
  check((await fail('vault_reveal', { id, what: 'field', field_name: 'nope' })).includes('Fields: api_token, kundennummer'), '6 unknown field lists the fields');
  check((await fail('vault_share', { id, collections: [COL], mode: 'remove' })).includes('at least one collection'), '6 removing the last collection refused');
  // bw serve locked behind the tool's back, then killed, then the whole daemon killed
  const home = join(process.env.USERPROFILE, '.vaultwarden-agent');
  const port = readFileSync(join(home, 'daemon.log'), 'utf8').match(/ready on 127\.0\.0\.1:(\d+)/g).pop().split(':')[1];
  await fetch(`http://127.0.0.1:${port}/lock`, { method: 'POST' });
  check((await call('vault_search', { query: PREFIX.trim() })).length >= 1, "6 vault locked behind the tool's back: next call unlocks again");
  const killPort = async (p) => {
    const { stdout: pid } = await run('powershell.exe', ['-NoProfile', '-Command', `(Get-NetTCPConnection -LocalPort ${p} -State Listen).OwningProcess`]);
    await run('taskkill', ['/F', '/PID', pid.trim()]);
    await new Promise((r) => setTimeout(r, 1500));
  };
  const retry = async (label) => {
    try {
      return await call('vault_search', { query: PREFIX.trim() });
    } catch (e) {
      console.log(`     first call after ${label}: ${e.message}`);
      return call('vault_search', { query: PREFIX.trim() });
    }
  };
  await killPort(port);
  check((await retry('killing bw serve')).length >= 1, '6 bw serve killed: the daemon starts it again');
  const daemonInfo = JSON.parse(readFileSync(join(home, 'daemon.json'), 'utf8'));
  await run('taskkill', ['/F', '/PID', String(daemonInfo.pid)]);
  await new Promise((r) => setTimeout(r, 3000));
  const bwStatus = await run(process.execPath, [join('node_modules', '@bitwarden', 'cli', 'build', 'bw.js'), 'status', '--nointeraction'], { env: { ...process.env, BITWARDENCLI_APPDATA_DIR: join(home, 'bw-data') } });
  check(JSON.parse(bwStatus.stdout).status === 'locked', '6 daemon killed hard: the guard locked the vault');
  check((await retry('killing the daemon')).length >= 1, '6 daemon killed: the next call starts a new one');
} finally {
  await close();
}

// 6. bad credentials, in a separate home so the real login stays untouched
const creds = await loadCredentials();
for (const [label, bad, expect] of [
  ['wrong master password', { ...creds, masterPassword: 'wrong-master-password' }, 'Could not unlock'],
  ['wrong API key', { ...creds, clientSecret: 'wrongwrongwrongwrongwrongwrong' }, "Login with the agent's API key failed"],
]) {
  const home = join(tmpdir(), `vwa-test-${Date.now()}`);
  mkdirSync(home, { recursive: true });
  writeFileSync(join(home, 'credentials.json'), JSON.stringify(bad));
  const t = await connect({ env: { VW_AGENT_HOME: home } });
  try {
    const msg = await t.fail('vault_search', {});
    check(msg.includes(expect) && !msg.includes(creds.masterPassword) && !msg.includes(creds.clientSecret), `6 ${label}: "${msg.slice(0, 90)}..."`);
  } finally {
    await t.close();
    // stop the daemon that ran with this home before deleting it
    try {
      const info = JSON.parse(readFileSync(join(home, 'daemon.json'), 'utf8'));
      await fetch(`http://127.0.0.1:${info.port}/rpc`, { method: 'POST', headers: { Authorization: `Bearer ${info.token}` }, body: JSON.stringify({ method: 'shutdown' }) });
      await new Promise((r) => setTimeout(r, 5000));
    } catch {}
    rmSync(home, { recursive: true, force: true });
  }
}

if (!args.has('--keep')) await purge();
console.log(failures ? `\n${failures} check(s) failed` : '\nall checks passed');
process.exit(failures ? 1 : 0);
