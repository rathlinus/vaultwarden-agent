import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accessFromFlags, applyUpdate, buildLogin, detail, flagsFromAccess, mask, mergeAccess, normalizeTotp, resolveByName, summarize } from '../src/format.js';
import { generatorQuery } from '../src/vault.js';

const item = {
  id: 'i1',
  type: 1,
  name: 'Hetzner',
  notes: 'n',
  organizationId: 'o1',
  collectionIds: ['c1'],
  fields: [
    { name: 'api', value: 'SECRET', type: 1 },
    { name: 'kdnr', value: '123', type: 0 },
  ],
  login: { username: 'u', password: 'old', totp: 'JBSWY3DPEHPK3PXP', uris: [{ uri: 'https://a', match: null }, { uri: 'https://b', match: 3 }] },
  passwordHistory: [{ password: 'older' }],
};

test('password-only update keeps username, totp, urls, notes and fields', () => {
  const next = applyUpdate(item, { password: 'new' });
  assert.equal(next.login.password, 'new');
  assert.equal(next.login.username, 'u');
  assert.equal(next.login.totp, 'JBSWY3DPEHPK3PXP');
  assert.deepEqual(next.login.uris, item.login.uris);
  assert.equal(next.notes, 'n');
  assert.deepEqual(next.fields, item.fields);
  assert.deepEqual(next.passwordHistory, item.passwordHistory);
  assert.equal(item.login.password, 'old', 'input must not be mutated');
});

test('null clears, add_urls appends without duplicates, fields merge by name', () => {
  const next = applyUpdate(item, {
    totp: null,
    add_urls: [{ uri: 'https://b' }, { uri: 'https://c', match: 'host' }],
    fields: [{ name: 'api', value: 'NEW' }, { name: 'pin', value: '1', hidden: true }],
    remove_fields: ['kdnr'],
  });
  assert.equal(next.login.totp, null);
  assert.deepEqual(next.login.uris.map((u) => [u.uri, u.match]), [['https://a', null], ['https://b', 3], ['https://c', 1]]);
  assert.deepEqual(next.fields.map((f) => [f.name, f.value, f.type]), [['api', 'NEW', 1], ['pin', '1', 1]]);
});

test('summaries and details never contain secrets', () => {
  const s = JSON.stringify([summarize(item), detail(item)]);
  for (const secret of ['old', 'older', 'JBSWY3DPEHPK3PXP', 'SECRET']) assert.ok(!s.includes(`"${secret}"`), secret);
  assert.ok(s.includes('"123"'), 'text field values are shown');
});

test('mergeAccess keeps entries that are not mentioned and removes "none"', () => {
  const current = [
    { id: 'g1', readOnly: false, hidePasswords: false, manage: true },
    { id: 'g2', readOnly: true, hidePasswords: false, manage: false },
  ];
  const merged = mergeAccess(current, [{ id: 'g2', access: 'none' }, { id: 'g3', access: 'view_except_passwords' }]);
  assert.deepEqual(merged, [
    { id: 'g1', readOnly: false, hidePasswords: false, manage: true },
    { id: 'g3', readOnly: true, hidePasswords: true, manage: false },
  ]);
});

test('access levels round-trip', () => {
  for (const l of ['view', 'view_except_passwords', 'edit', 'edit_except_passwords', 'manage']) assert.equal(accessFromFlags(flagsFromAccess(l)), l);
  assert.throws(() => flagsFromAccess('admin'), /Unknown access level/);
});

test('totp input', () => {
  assert.equal(normalizeTotp('jbsw y3dp ehpk 3pxp'), 'JBSWY3DPEHPK3PXP');
  const uri = 'otpauth://totp/Hetzner:me?secret=JBSWY3DPEHPK3PXP&issuer=Hetzner';
  assert.equal(normalizeTotp(uri), uri);
  assert.throws(() => normalizeTotp('not-a-secret!'), /neither base32/);
  assert.throws(() => normalizeTotp('otpauth://totp/x?issuer=y'), /no secret/);
});

test('buildLogin maps urls and fields', () => {
  const b = buildLogin({ name: 'x', urls: [{ uri: 'https://x', match: 'exact' }], fields: [{ name: 'k', value: 'v', hidden: true }, { name: 'b', value: true }] });
  assert.deepEqual(b.login.uris, [{ uri: 'https://x', match: 3 }]);
  assert.deepEqual(b.fields.map((f) => [f.type, f.value]), [[1, 'v'], [2, 'true']]);
  assert.throws(() => buildLogin({ name: 'x', urls: [{ uri: 'y', match: 'fuzzy' }] }), /Unknown URL match/);
});

test('mask hides secrets and leaves short strings alone', () => {
  assert.equal(mask('pw is hunter22 ok', ['hunter22', 'ok']), 'pw is *** ok');
});

test('resolveByName: id, case-insensitive name, email, errors', () => {
  const list = [{ id: '1', name: 'Shared' }, { id: '2', name: 'Sam', email: 'sam@example.com' }];
  assert.equal(resolveByName('C', ['shared'], list)[0].id, '1');
  assert.equal(resolveByName('C', ['2'], list)[0].id, '2');
  assert.equal(resolveByName('C', ['SAM@example.com'], list)[0].id, '2');
  assert.throws(() => resolveByName('Collection', ['Kim'], list), /Collection "Kim" not found. Known: Shared, Sam/);
});

test('generator query omits false options (bw treats any given flag as true)', () => {
  assert.deepEqual(generatorQuery({ length: 16, special: false }), { length: 16, uppercase: 'true', lowercase: 'true', number: 'true' });
  assert.deepEqual(generatorQuery({ type: 'passphrase', words: 4 }), { passphrase: 'true', words: 4, separator: '-', capitalize: undefined, includeNumber: undefined });
  assert.throws(() => generatorQuery({ uppercase: false, lowercase: false, numbers: false, special: false }), /at least one/);
});

test('detail shows notes only masked, with their length, and masks secret-looking text fields and URL passwords', () => {
  const key = `-----BEGIN PRIVATE KEY-----\n${'FAKE'.repeat(16)}\n-----END PRIVATE KEY-----`;
  const d = detail({
    ...item,
    notes: `Key for CI\n${key}\nPassword: FAKEpw`,
    fields: [...item.fields, { name: 'token', value: 'FAKEtok', type: 0 }, { name: 'hook', value: 'https://a:FAKEurl@x.invalid', type: 0 }],
    login: { ...item.login, uris: [{ uri: 'https://u:FAKEuri@x.invalid/', match: null }] },
  });
  const s = JSON.stringify(d);
  for (const v of ['FAKEFAKE', 'FAKEpw', 'FAKEtok', 'FAKEurl', 'FAKEuri']) assert.ok(!s.includes(v), v);
  assert.equal(d.notes.length, `Key for CI\n${key}\nPassword: FAKEpw`.length);
  assert.ok(d.notes.text.startsWith('Key for CI\n'));
  assert.deepEqual(d.notes.masked.sort(), ['PEM block', 'labelled secret']);
  assert.equal(d.has_notes, true);
});

test('mask: the masker under error texts also catches secret-looking content and the lines of a multi-line value', () => {
  const v = `first line FAKE1\nsecond line FAKE2`;
  assert.equal(mask(`bw said: second line FAKE2 and Password: FAKE3`, [v]), 'bw said: *** and Password: [masked]');
});
