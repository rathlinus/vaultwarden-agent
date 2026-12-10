import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Masker, findRefs, parseRef, substitute } from '../src/refs.js';

test('parseRef: item names with spaces and slashes, fields, errors', () => {
  assert.deepEqual(parseRef('vault://Hetzner API/field:token'), { ref: 'vault://Hetzner API/field:token', item: 'Hetzner API', what: 'field:token' });
  assert.equal(parseRef('vault://VM 103 / sudo/password').item, 'VM 103 / sudo');
  assert.throws(() => parseRef('vault://Hetzner/pin'), /Unknown part "pin"/);
  assert.throws(() => parseRef('hetzner/password'), /not a vault reference/);
});

test('findRefs and substitute: bare refs, placeholders, file paths', () => {
  assert.deepEqual(findRefs('vault://A/password'), ['vault://A/password']);
  assert.deepEqual(findRefs('user={{ vault://A/username }} pw={{vault://A/password}}'), ['vault://A/username', 'vault://A/password']);
  assert.deepEqual(findRefs('no refs here'), []);
  const values = new Map([['vault://A/username', 'u'], ['vault://A/password', 'p w']]);
  assert.equal(substitute('vault://A/password', values), 'p w');
  assert.equal(substitute('-u {{vault://A/username}}:{{vault://A/password}} -i {{file:key}}', values, new Map([['key', '/tmp/k']])), '-u u:p w -i /tmp/k');
  assert.throws(() => substitute('{{file:nope}}', values), /no --file nope/);
});

test('Masker hides secrets, also split across chunks, base64 and URL-encoded', () => {
  const secret = 'S3cr3t+Pass/word';
  const m = new Masker([secret]);
  const out = [m.push('token: S3cr3t+Pa'), m.push('ss/word\nb64: '), m.push(Buffer.from(secret).toString('base64')), m.push(` url: ${encodeURIComponent(secret)}\n`), m.end()];
  const text = Buffer.concat(out).toString('utf8');
  assert.equal(text, 'token: ***\nb64: *** url: ***\n');
});

test('Masker hides JSON-escaped secrets (quotes, backslash, non-ASCII as \\u)', () => {
  const secret = 'pw "quoted" back\\slash ü';
  const m = new Masker([secret]);
  const out = Buffer.concat([m.push(JSON.stringify({ a: secret }) + ' ' + JSON.stringify(secret).replace('ü', '\\u00fc')), m.end()]).toString();
  assert.equal(out, '{"a":"***"} "***"');
});

test('Masker leaves other bytes untouched, including binary and UTF-8', () => {
  const m = new Masker(['geheim123']);
  const input = Buffer.concat([Buffer.from([0, 255, 128, 10]), Buffer.from('Grüße geheim123 ✓')]);
  const out = Buffer.concat([m.push(input.subarray(0, 9)), m.push(input.subarray(9)), m.end()]);
  assert.deepEqual(out, Buffer.concat([Buffer.from([0, 255, 128, 10]), Buffer.from('Grüße *** ✓')]));
});

test('Masker masks the lines of a multi-line key', () => {
  const key = '-----BEGIN KEY-----\nAAAAB3NzaC1yc2EAAAADAQABAAABAQ\n-----END KEY-----';
  const m = new Masker([key]);
  const text = Buffer.concat([m.push('  AAAAB3NzaC1yc2EAAAADAQABAAABAQ\n'), m.end()]).toString();
  assert.equal(text, '  ***\n');
});

test('Masker masks every line of a multi-line secret, also the short last one, CRLF and joined', () => {
  const body = ['FAKE'.repeat(16), 'FAKE'.repeat(16), 'FAKE=='];
  const key = ['-----BEGIN KEY-----', ...body, '-----END KEY-----'].join('\n');
  const m = new Masker([key]);
  const printed = [`last: ${body[2]}`, key.replace(/\n/g, '\r\n'), body.join(''), ''].join('\n');
  const text = Buffer.concat([m.push(printed.slice(0, 50)), m.push(printed.slice(50)), m.end()]).toString();
  assert.ok(!text.includes('FAKE'), text);
});

test('Masker masks the decoded form of a base64 secret (a .p8 kept base64-encoded)', () => {
  const pem = `-----BEGIN PRIVATE KEY-----\n${'FAKE'.repeat(16)}\nFAKE==\n-----END PRIVATE KEY-----\n`;
  const m = new Masker([Buffer.from(pem).toString('base64')]);
  const text = Buffer.concat([m.push(pem), m.end()]).toString();
  assert.ok(!text.includes('FAKE'), text);
});

test('Masker masks private key blocks it was not told about, split over chunks', () => {
  const out = 'x\n-----BEGIN RSA PRIVATE KEY-----\n  MIIFAKEone\nFAKEtwo\n-----END RSA PRIVATE KEY-----\ny\n';
  const m = new Masker([]);
  const parts = [];
  for (let i = 0; i < out.length; i += 5) parts.push(m.push(out.slice(i, i + 5)));
  parts.push(m.end());
  assert.equal(Buffer.concat(parts).toString(), 'x\n-----BEGIN RSA PRIVATE KEY-----\n  ***\n***\n-----END RSA PRIVATE KEY-----\ny\n');
  const cut = new Masker([]);
  assert.equal(Buffer.concat([cut.push('-----BEGIN PRIVATE KEY-----\nFAKEcut'), cut.end()]).toString(), '-----BEGIN PRIVATE KEY-----\n***');
  const cert = new Masker([]);
  const c = '-----BEGIN CERTIFICATE-----\nMIICpublic\n-----END CERTIFICATE-----\n';
  assert.equal(Buffer.concat([cert.push(c), cert.end()]).toString(), c, 'certificates pass');
});
