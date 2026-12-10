// Every pattern the reply masking must catch, with made-up values. FAKE values only.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { describeNotes, describeTextField, hasPem, redact, secretName } from '../src/redact.js';

const fake64 = 'FAKE'.repeat(16);

// [name, text, secret parts that must be gone, kind]
const CASES = [
  ['PEM private key', `before\n-----BEGIN PRIVATE KEY-----\n${fake64}\n${fake64}\nFAKE==\n-----END PRIVATE KEY-----\nafter`, [fake64, 'FAKE=='], 'PEM block'],
  ['PEM RSA key', `-----BEGIN RSA PRIVATE KEY-----\nMIIFAKE${fake64}\n-----END RSA PRIVATE KEY-----`, ['MIIFAKE'], 'PEM block'],
  ['PEM certificate', `-----BEGIN CERTIFICATE-----\nMIICFAKEcert\n-----END CERTIFICATE-----`, ['MIICFAKEcert'], 'PEM block'],
  ['PEM without END', `-----BEGIN EC PRIVATE KEY-----\nFAKEecFAKE\nFAKEtail`, ['FAKEecFAKE', 'FAKEtail'], 'PEM block'],
  ['OpenSSH private key', `-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEFAKE\n-----END OPENSSH PRIVATE KEY-----`, ['b3BlbnNzaC1rZXktdjEFAKE'], 'PEM block'],
  ['PuTTY private key', 'PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\nFAKEputtyLINE\nPrivate-MAC: 0123abcd', ['FAKEputtyLINE', '0123abcd'], 'PuTTY private key'],
  ['long base64 run', `blob ${'QUJD'.repeat(9)}RkFLRTEy end`, ['QUJDQUJD'], 'long encoded string'],
  ['long hex run', `sha ${'0123456789abcdef'.repeat(3)} end`, ['0123456789abcdef0123'], 'long encoded string'],
  ['JWT', 'auth eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJGQUtFIn0.RkFLRXNpZ25hdHVyZQ end', ['eyJzdWIiOiJGQUtFIn0', 'RkFLRXNpZ25hdHVyZQ'], 'JWT'],
  ['Slack token', 'bot xoxb-0000000000-FAKEFAKEFAKE', ['xoxb-0000000000-FAKEFAKEFAKE'], 'API token'],
  ['GitHub token', 'gh ghp_FAKEFAKEFAKEFAKEFAKEFAKE1234', ['ghp_FAKEFAKEFAKEFAKEFAKEFAKE1234'], 'API token'],
  ['GitHub fine-grained token', 'github_pat_FAKE0FAKE0FAKE0FAKE0FAKE0', ['github_pat_FAKE0FAKE0FAKE0FAKE0FAKE0'], 'API token'],
  ['URL credentials', 'db postgres://app:FAKEpw-1@db.example.invalid:5432/app', ['FAKEpw-1'], 'URL credentials'],
  ['URL credentials with @ in password', 'https://u:FA@KE/pw@host.example.invalid/', ['FA@KE/pw', 'KE/pw'], 'URL credentials'],
  ['URL secret parameter', 'hook https://example.invalid/cb?x=1&access_token=FAKEtoken99&y=2', ['FAKEtoken99'], 'URL secret parameter'],
  ['otpauth secret', 'otpauth://totp/A:b?secret=FAKESECRETBASE32&issuer=A', ['FAKESECRETBASE32'], 'URL secret parameter'],
  ['password label', 'Password: FAKE-hunter-2', ['FAKE-hunter-2'], 'labelled secret'],
  ['Passwort label', 'Admin-Passwort: FAKE geheim wort', ['FAKE geheim wort'], 'labelled secret'],
  ['env style', 'DB_PASSWORD=FAKEdbpass\nCLIENT_SECRET = FAKEclient', ['FAKEdbpass', 'FAKEclient'], 'labelled secret'],
  ['secret label', 'Client secret: FAKEcs', ['FAKEcs'], 'labelled secret'],
  ['token label', 'token = FAKEtok', ['FAKEtok'], 'labelled secret'],
  ['key label', 'Key: FAKEk', ['FAKEk'], 'labelled secret'],
  ['api key label', 'API key: FAKEapikey', ['FAKEapikey'], 'labelled secret'],
  ['camelCase key', 'apiKey = FAKEcamel', ['FAKEcamel'], 'labelled secret'],
  ['private key label', 'private_key: FAKEpk', ['FAKEpk'], 'labelled secret'],
  ['label with the value below', 'Recovery codes:\nFAKE-1111\nFAKE-2222\n\nafter', ['FAKE-1111', 'FAKE-2222'], 'labelled secret'],
];

for (const [name, text, gone, kind] of CASES) {
  test(`redact masks: ${name}`, () => {
    const r = redact(text);
    for (const g of gone) assert.ok(!r.text.includes(g), `${g} still in: ${r.text}`);
    assert.ok(r.masked.includes(kind), `kind ${kind} not in ${r.masked}`);
    assert.ok(r.text.includes('[masked]'));
    assert.ok(r.spans.length >= 1, 'the secret parts are collected for the cleanup');
  });
}

test('redact leaves ordinary text alone', () => {
  const plain = [
    'Login for the test shop. Ask Alex before changing it.',
    'Keycloak: https://kc.example.invalid/realms/x',
    'Author: Alex',
    'Spinner = 3',
    'Kundennummer: K-42',
    'path /home/ubuntu/code/website/src/components/header/nav.svelte',
    'a-long-kebab-case-package-name-that-goes-on-and-on',
    'https://github.com/example/project/actions/runs/12345678901',
  ].join('\n');
  const r = redact(plain);
  assert.equal(r.text, plain);
  assert.deepEqual(r.masked, []);
});

test('redact keeps the text around a PEM block and says what it was', () => {
  const r = redact('Key ID in field key_id\n-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\nUsed by CI.');
  assert.equal(r.text, 'Key ID in field key_id\n-----BEGIN PRIVATE KEY----- [masked] -----END PRIVATE KEY-----\nUsed by CI.');
});

test('labels: false leaves JSON keys like has_password alone', () => {
  const json = '{\n  "has_password": true,\n  "password_history_count": 0\n}';
  assert.equal(redact(json, { labels: false }).text, json);
  assert.notEqual(redact(json).text, json, 'the label rule is what masks them');
});

test('secretName flags secret field names only', () => {
  for (const n of ['api_token', 'PIN', 'password', 'Client Secret', 'private_key', 'apiKey', 'KEY']) assert.ok(secretName(n), n);
  for (const n of ['kundennummer', 'Keycloak', 'note', 'author', 'Spinner', 'url']) assert.ok(!secretName(n), n);
});

test('describeNotes: null without notes, length and masked text with them', () => {
  assert.equal(describeNotes('', 'x'), null);
  assert.equal(describeNotes(null, 'x'), null);
  assert.deepEqual(describeNotes('plain text', 'x'), { length: 10, text: 'plain text' });
  const d = describeNotes(`-----BEGIN PRIVATE KEY-----\n${fake64}\n-----END PRIVATE KEY-----`, 'My item');
  assert.ok(!JSON.stringify(d).includes('FAKEFAKE'));
  assert.deepEqual(d.masked, ['PEM block']);
  assert.ok(d.hint.includes('vault://My item/notes'), 'says how to use the notes instead');
});

test('describeTextField masks by name and by value', () => {
  assert.deepEqual(describeTextField('kundennummer', 'K-42'), { value: 'K-42' });
  assert.equal(describeTextField('api_token', 'plain-looking').value, '[masked]');
  const v = describeTextField('callback', 'https://u:FAKEpw@example.invalid/');
  assert.ok(v.masked && !v.value.includes('FAKEpw'));
});

test('hasPem', () => {
  assert.ok(hasPem('x\n-----BEGIN CERTIFICATE-----\n'));
  assert.ok(!hasPem('no key here'));
});

test('public keys, key ids and endpoints are not masked by name, a private key in them still is', () => {
  assert.deepEqual(describeTextField('public_key', `ssh-ed25519 ${'AAAAC3NzaC1lZDI1NTE5'.repeat(3)} me@pc`).masked, undefined);
  assert.deepEqual(describeTextField('key_id', 'FAKEID1234').value, 'FAKEID1234');
  assert.deepEqual(describeTextField('token_endpoint', 'https://id.example.invalid/token').value, 'https://id.example.invalid/token');
  assert.ok(describeTextField('public_key', '-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----').masked);
  assert.ok(describeTextField('token_endpoint', 'https://u:FAKEpw@id.example.invalid/').masked);
  assert.ok(!secretName('public_key') && !secretName('key_id') && !secretName('used_for') && secretName('private_key'));
});

test('labelled secrets carry their label for the scan', () => {
  assert.deepEqual(redact('Admin password: FAKEx').spans.map((s) => s.label), ['Admin password']);
  assert.deepEqual(redact('Recovery codes:\nFAKE-1\n').spans.map((s) => s.label), ['Recovery codes']);
});
