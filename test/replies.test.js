// What the vault_* tools and the Vault methods behind them reply, with a fake item whose notes hold
// a fake private key (test/fakebw.js). No reply may carry the key, except vault_reveal asked for it
// on purpose.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { buildServer } from '../src/tools.js';
import { cleanItem, scanItem } from '../src/vault.js';
import { FAKE_NOTES, FAKE_P8_BASE64, FAKE_PEM, FAKE_SECRETS, fakeItems, fakeVault } from './fakebw.js';

async function connect() {
  const { bw, vault } = fakeVault();
  const server = buildServer(vault);
  const [a, b] = InMemoryTransport.createLinkedPair();
  await server.connect(a);
  const client = new Client({ name: 'test', version: '0' });
  await client.connect(b);
  const call = async (name, args = {}) => {
    const r = await client.callTool({ name, arguments: args });
    return { text: r.content[0].text, isError: !!r.isError };
  };
  return { bw, vault, client, call, close: () => client.close() };
}

function assertClean(text, where) {
  for (const s of [...FAKE_SECRETS, 'FAKE-password-123', 'FAKEPASSWORD99', 'FAKEURLPASS']) assert.ok(!text.includes(s), `${where}: "${s}" in ${text}`);
}

test('vault_search and vault_get never show the notes key, secret text fields or URL passwords', async () => {
  const t = await connect();
  try {
    const s = await t.call('vault_search', { query: 'agent-test' });
    assertClean(s.text, 'vault_search');
    assert.ok(JSON.parse(s.text).every((i) => typeof i.has_notes === 'boolean'));
    const g = await t.call('vault_get', { id: 'item-apple' });
    assertClean(g.text, 'vault_get');
    const item = JSON.parse(g.text);
    assert.equal(item.notes.length, FAKE_NOTES.length);
    assert.ok(item.notes.masked.includes('PEM block'));
    assert.ok(item.notes.text.includes('-----BEGIN PRIVATE KEY----- [masked] -----END PRIVATE KEY-----'));
    assert.ok(item.notes.text.includes('Used by the release workflow.'), 'plain text in the notes stays readable');
    assert.ok(item.notes.hint.includes('vault://agent-test fake p8 key/notes'));
    const f = Object.fromEntries(item.fields.map((x) => [x.name, x]));
    assert.equal(f.p8_base64.value, undefined, 'hidden field left out');
    assert.equal(f.api_token.value, '[masked]', 'text field with a secret name masked');
    assert.equal(f.kundennummer.value, 'K-42', 'plain text field shown');
    assert.equal(f.key_id.value, 'FAKEKEYID1', 'a key id is not masked by its name');
    assert.ok(!item.notes.text.includes('FAKEKEYID1'), 'but a "Key ID: ..." line in the notes is');
    assert.ok(f.callback.masked);
    // a search that matches the key's text still shows nothing of it
    assertClean((await t.call('vault_search', { query: 'FAKEFAKE' })).text, 'vault_search by key text');
    // the plain item's notes come through unchanged
    assert.equal(JSON.parse((await t.call('vault_get', { id: 'item-plain' })).text).notes.text, 'Login for the test shop. Ask Alex before changing it.');
  } finally {
    await t.close();
  }
});

test('vault_update echoes neither the old nor the new notes unmasked', async () => {
  const t = await connect();
  try {
    const other = await t.call('vault_update', { id: 'item-apple', username: 'ci2@example.invalid' });
    assertClean(other.text, 'update of another field (old notes)');
    const newNotes = `New key:\n${FAKE_PEM.replace('PRIVATE KEY', 'EC PRIVATE KEY').replace('PRIVATE KEY-----\n-', 'EC PRIVATE KEY-----\n-')}`;
    const u = await t.call('vault_update', { id: 'item-apple', notes: newNotes });
    assertClean(u.text, 'update of the notes (new notes)');
    const r = JSON.parse(u.text);
    assert.ok(r.notes_warning.includes('hidden field'), 'warns that secrets belong in a hidden field');
    // an error from bw that quotes the request back is masked too
    t.bw.failNext = `Validation failed for notes: ${FAKE_PEM}`;
    const e = await t.call('vault_update', { id: 'item-apple', notes: FAKE_PEM });
    assert.ok(e.isError);
    assertClean(e.text, 'update error');
  } finally {
    await t.close();
  }
});

test('vault_create_login reply holds no notes and warns about a key in them', async () => {
  const t = await connect();
  try {
    const c = await t.call('vault_create_login', { name: 'agent-test new', password: 'FAKE-password-123', notes: FAKE_NOTES, collections: ['Agent'] });
    assert.ok(!c.isError, c.text);
    assertClean(c.text, 'create');
    assert.ok(JSON.parse(c.text).notes_warning);
  } finally {
    await t.close();
  }
});

test('vault_reveal names what it reveals and refuses notes with a PEM block unless include_pem', async () => {
  const t = await connect();
  try {
    const pw = JSON.parse((await t.call('vault_reveal', { id: 'item-apple', what: 'password' })).text);
    assert.equal(pw.revealed, 'password of "agent-test fake p8 key"');
    const refused = await t.call('vault_reveal', { id: 'item-apple', what: 'notes' });
    assert.ok(refused.isError && refused.text.includes('PEM block') && refused.text.includes('include_pem'));
    assertClean(refused.text, 'refused reveal');
    const plain = JSON.parse((await t.call('vault_reveal', { id: 'item-plain', what: 'notes' })).text);
    assert.equal(plain.revealed, 'notes of "agent-test plain"');
    const forced = JSON.parse((await t.call('vault_reveal', { id: 'item-apple', what: 'notes', include_pem: true })).text);
    assert.equal(forced.notes, FAKE_NOTES, 'the deliberate way still works');
    const field = JSON.parse((await t.call('vault_reveal', { id: 'item-apple', what: 'field', field_name: 'p8_base64' })).text);
    assert.equal(field.revealed, 'custom field "p8_base64" of "agent-test fake p8 key"');
  } finally {
    await t.close();
  }
});

test('tool descriptions tell agents that notes are masked and secrets go into hidden fields', async () => {
  const t = await connect();
  try {
    const { tools } = await t.client.listTools();
    const d = Object.fromEntries(tools.map((x) => [x.name, x.description]));
    assert.match(d.vault_get, /\[masked\]/);
    assert.match(d.vault_update, /never put a secret into them/);
    assert.match(d.vault_create_login, /never put a secret into them/);
    assert.match(d.vault_reveal, /include_pem/);
    assert.match(t.client.getInstructions(), /never into the notes/);
    assert.doesNotMatch(t.client.getInstructions(), /Deploy key\/notes/);
  } finally {
    await t.close();
  }
});

test('scanItem reports kinds and where else the secret is, never values', () => {
  const [apple, plain] = fakeItems();
  assert.equal(scanItem(plain), null);
  const s = scanItem(apple);
  assertClean(JSON.stringify(s), 'scan');
  const pem = s.notes.spans.find((x) => x.kind === 'PEM block');
  assert.deepEqual(pem.also_in, ['field:p8_base64'], 'the PEM in the notes is found again in the base64 hidden field');
  assert.deepEqual(s.text_fields.map((f) => f.name).sort(), ['api_token', 'callback'], 'key_id is public');
  assert.equal(pem.pem_type, 'PRIVATE KEY');
});

test('cleanItem drops a PEM that is also in a hidden field, moves one that is not', () => {
  const [apple] = fakeItems();
  const s = scanItem(apple);
  const pem = s.notes.spans.find((x) => x.kind === 'PEM block');
  const dropped = cleanItem(apple, { notes: [{ index: pem.index, action: 'drop', field: 'field:p8_base64', pointer: 'The key is in the hidden field p8_base64 (base64 of the .p8 file).' }] });
  assert.ok(!dropped.notes.includes('FAKEFAKE'));
  assert.ok(dropped.notes.includes('The key is in the hidden field p8_base64'));
  assert.ok(dropped.notes.includes('Used by the release workflow.'));
  assert.equal(dropped.fields.find((f) => f.name === 'p8_base64').value, FAKE_P8_BASE64, 'the hidden field is untouched');
  // the same drop against a field that doesn't hold it is refused
  assert.throws(() => cleanItem(apple, { notes: [{ index: pem.index, action: 'drop', field: 'field:key_id', pointer: 'x' }] }), /not in field:key_id/);
  // move: into a new hidden field, notes keep a pointer
  const noField = { ...apple, fields: apple.fields.filter((f) => f.name !== 'p8_base64') };
  const sp = scanItem(noField).notes.spans.find((x) => x.kind === 'PEM block');
  assert.deepEqual(sp.also_in, []);
  const moved = cleanItem(noField, { notes: [{ index: sp.index, action: 'move', field: 'private_key', pointer: 'The key is in the hidden field private_key.' }], hide_fields: ['api_token'] });
  assert.equal(moved.fields.find((f) => f.name === 'private_key').value, FAKE_PEM);
  assert.equal(moved.fields.find((f) => f.name === 'private_key').type, 1);
  assert.equal(moved.fields.find((f) => f.name === 'api_token').type, 1);
  assert.ok(!moved.notes.includes('FAKEFAKE'));
});

test('Vault.cleanNotes replies masked and checks the revision', async () => {
  const { vault } = fakeVault();
  const [scan] = await vault.scanSecrets();
  const pem = scan.notes.spans.find((x) => x.kind === 'PEM block');
  await assert.rejects(vault.cleanNotes({ id: scan.id, revision_date: 'old', notes: [] }), /changed since the scan/);
  const r = await vault.cleanNotes({ id: scan.id, revision_date: scan.revision_date, notes: [{ index: pem.index, action: 'drop', field: 'field:p8_base64', pointer: 'Key: hidden field p8_base64.' }] });
  assertClean(JSON.stringify(r), 'cleanNotes reply');
  assert.ok(!r.cleaned.notes.masked?.includes('PEM block'));
});

test('notesFormat tells the shape of the notes without a value', async () => {
  const { notesFormat } = await import('../src/vault.js');
  assert.equal(notesFormat('{"type":"service_account","private_key":"FAKE"}'), 'json');
  assert.equal(notesFormat('[Interface]\nPrivateKey = FAKE\n'), 'wireguard config');
  assert.equal(notesFormat(FAKE_PEM), 'one PEM block');
  assert.equal(notesFormat(FAKE_NOTES), 'text');
  assert.equal(notesFormat('QUJD'.repeat(20)), 'base64');
});
