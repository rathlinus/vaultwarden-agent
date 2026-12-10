// `vw` against a fake daemon (test/fakebw.js): what it prints for ls, exec, store and errors.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { FAKE_PEM, FAKE_PEM_BODY, FAKE_SECRETS, fakeDaemon } from './fakebw.js';

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'cli.js');
let d;
before(async () => {
  d = await fakeDaemon();
});
after(async () => {
  await d.close();
  rmSync(d.home, { recursive: true, force: true });
});

function vw(args, input) {
  return new Promise((resolve) => {
    const child = execFile(process.execPath, [CLI, ...args], { env: { ...process.env, VW_AGENT_HOME: d.home } }, (err, stdout, stderr) =>
      resolve({ code: err ? err.code : 0, stdout, stderr, all: stdout + stderr }),
    );
    if (input !== undefined) child.stdin.end(input);
  });
}

function assertClean(text, where) {
  for (const s of [...FAKE_SECRETS, 'FAKE-password-123']) assert.ok(!text.includes(s), `${where}: "${s}" in ${text}`);
}

const NOTES = 'vault://agent-test fake p8 key/notes';
const P8 = 'vault://agent-test fake p8 key/field:p8_base64';

test('vw ls shows names and a notes marker, nothing from the notes', async () => {
  const r = await vw(['ls', 'agent-test']);
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, /agent-test fake p8 key .*notes/);
  assertClean(r.all, 'vw ls');
});

test('vw exec: the program gets the whole notes, its output shows none of the key', async () => {
  // the program checks it got the key, then prints the notes on purpose, reflowed and CRLF
  const script = `const fs=require('fs');const n=fs.readFileSync(process.argv[1],'utf8');
console.log(n.includes(process.argv[2]) ? 'got the key' : 'key missing');
process.stdout.write(n);
process.stdout.write(n.replace(/\\n/g,'\\r\\n'));
for (const l of n.split('\\n')) console.log('   ' + l + '   ');
console.log(n.split('\\n').filter(l=>!l.startsWith('-----')).join(''));`;
  const r = await vw(['exec', '--file', `k=${NOTES}`, '--', process.execPath, '-e', script, '{{file:k}}', FAKE_PEM_BODY.split('\n')[0]]);
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, /got the key/);
  assertClean(r.all, 'vw exec printing the notes');
});

test('vw exec: a short last line of a key is masked too', async () => {
  const r = await vw(['exec', '--env', `N=${NOTES}`, '--', process.execPath, '-e', 'for (const l of process.env.N.split("\\n")) console.log("line:" + l)']);
  assert.ok(!r.stdout.includes('line:FAKE=='), r.stdout);
});

test('vw exec: decoding a base64 hidden field does not show the key', async () => {
  const r = await vw(['exec', '--env', `P=${P8}`, '--', process.execPath, '-e', 'process.stdout.write(Buffer.from(process.env.P,"base64").toString())']);
  assert.equal(r.code, 0, r.stderr);
  assertClean(r.all, 'vw exec decoding p8_base64');
});

test('vw exec: a private key the command prints from elsewhere is masked line by line', async () => {
  const key = '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaFAKEline1\nFAKEline2==\n-----END OPENSSH PRIVATE KEY-----\nafter';
  const script = `const s=${JSON.stringify(key)};for (const c of s.match(/[\\s\\S]{1,7}/g)) process.stdout.write(c);`;
  const r = await vw(['exec', '--', process.execPath, '-e', script]);
  assert.ok(!r.stdout.includes('FAKEline1') && !r.stdout.includes('FAKEline2'), r.stdout);
  assert.match(r.stdout, /-----BEGIN OPENSSH PRIVATE KEY-----\n\*\*\*\n\*\*\*\n-----END OPENSSH PRIVATE KEY-----\nafter/);
});

test('vw store into notes warns, and the stored line holds no value', async () => {
  const r = await vw(['store', 'agent-test plain', 'notes'], 'Password: FAKE-stored-pw\n');
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stderr, /hidden field/);
  assert.ok(!r.all.includes('FAKE-stored-pw'));
  assert.match(d.bw.items.find((i) => i.name === 'agent-test plain').notes, /FAKE-stored-pw/, 'the value still reaches the vault');
});

test('vw errors are masked', async () => {
  const r = await vw(['exec', '--env', 'Password: FAKE-in-arg', '--', 'x']);
  assert.notEqual(r.code, 0);
  assert.ok(!r.stderr.includes('FAKE-in-arg'), r.stderr);
});
