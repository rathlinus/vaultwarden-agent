// Live test of the `vw` command against the real vault. Uses a personal test item in the
// agent's own vault, so it runs without the organization. Purges its items at the end.
//   node test/vw-live.mjs
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { connect } from './client.js';
import { PREFIX, purge } from './purge.js';
import { totp } from './totp.js';

const run = promisify(execFile);
const CLI = join(process.cwd(), 'src', 'cli.js');
let failures = 0;
const check = (cond, msg) => {
  console.log(`${cond ? 'ok  ' : 'FAIL'} ${msg}`);
  if (!cond) failures++;
};

// Runs vw; returns { code, out, err } without throwing on a non-zero exit.
async function vw(args, { input } = {}) {
  return new Promise((resolve) => {
    const child = execFile(process.execPath, [CLI, ...args], { windowsHide: true, maxBuffer: 1 << 24 }, (err, out, errOut) =>
      resolve({ code: err ? err.code ?? 1 : 0, out: String(out), err: String(errOut) }),
    );
    if (input !== undefined) child.stdin.end(input);
    else child.stdin.end();
  });
}

const node = process.execPath;
const PW = 'Pw-with spaces & "quotes" %PATH% $HOME ü';
const TOKEN = 'tok_9f8e7d6c5b4a';
const KEY = '-----BEGIN TEST KEY-----\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n-----END TEST KEY-----';
const SECRET = 'JBSWY3DPEHPK3PXP';
const name = `${PREFIX}vw ${new Date().toISOString().slice(0, 19)}`;
const ref = (what) => `vault://${name}/${what}`;

const mcp = await connect();
let id;
try {
  id = (
    await mcp.call('vault_create_login', {
      name,
      username: 'deploy',
      password: PW,
      totp: SECRET,
      urls: [{ uri: 'https://vault-test.example.com' }],
      notes: KEY,
      fields: [{ name: 'token', value: TOKEN, hidden: true }],
      personal: true,
    })
  ).created.id;
} finally {
  await mcp.close();
}

// exec: env, stdin, file, args; output masked
const printEnv = 'process.stdout.write(JSON.stringify({pw:process.env.PW,tok:process.env.TOK}))';
let r = await vw(['exec', '--env', `PW=${ref('password')}`, '--env', `TOK=x-{{${ref('field:token')}}}-y`, '--', node, '-e', `${printEnv};console.log('|'+Buffer.from(process.env.PW).toString('base64'))`]);
check(r.code === 0, `exec env: exit 0 ${r.err}`);
check(!r.out.includes('%PATH% $HOME') && !r.out.includes(TOKEN) && !r.out.includes(Buffer.from(PW).toString('base64')), 'exec env: no secret (plain, JSON-escaped or base64) in the output');
check(r.out.includes('"pw":"***"'), 'exec env: JSON-escaped password masked');
check(r.out.includes('"tok":"x-***-y"') && r.out.includes('|***'), `exec env: output masked as expected: ${r.out.trim()}`);

// the program really got the right values: compare hashes it prints
const hash = (s) => `require('crypto').createHash('sha256').update(${s}).digest('hex')`;
const sha = (s) => createHash('sha256').update(s).digest('hex');
r = await vw(['exec', '--env', `PW=${ref('password')}`, '--stdin', ref('field:token'), '--file', `k=${ref('notes')}`, '--', node, '-e',
  `let i='';process.stdin.on('data',d=>i+=d).on('end',()=>console.log([${hash('process.env.PW')},${hash("i")},${hash("require('fs').readFileSync(process.argv[1],'utf8')")}].join(' ')))`, '{{file:k}}']);
const [hPw, hIn, hFile] = r.out.trim().split(' ');
check(hPw === sha(PW), 'exec: env value arrives unchanged (spaces, quotes, %, $, umlaut)');
check(hIn === sha(TOKEN + '\n'), 'exec: --stdin arrives with one newline');
check(hFile === sha(KEY + '\n'), 'exec: --file holds the key plus a final newline');

// argument placeholder + exit code passthrough + temp files gone
r = await vw(['exec', '--file', `k=${ref('notes')}`, '--', node, '-e', 'const fs=require("fs");console.log(process.argv[1]===process.argv[2]?"same":"diff", fs.existsSync(process.argv[3]));process.exit(7)', `{{${ref('username')}}}`, 'deploy', '{{file:k}}']);
check(r.code === 7, `exec: exit code passed through (${r.code})`);
check(r.out.includes('same true'), `exec: username placeholder in an argument filled in: ${r.out.trim()}`);
const leftovers = await run('powershell.exe', ['-NoProfile', '-Command', "@(Get-ChildItem -Recurse -File \"$env:USERPROFILE\\.vaultwarden-agent\\tmp\" -ErrorAction SilentlyContinue).Count"]);
check(leftovers.stdout.trim() === '0', 'exec: temp files deleted afterwards');

// totp code
r = await vw(['exec', '--env', `C=${ref('totp')}`, '--', node, '-e', `console.log(process.env.C===process.argv[1]||process.env.C===process.argv[2]?'match':'nomatch')`, totp(SECRET), totp(SECRET, Date.now() - 30000)]);
check(r.out.includes('match') && !r.out.includes('nomatch'), 'exec: totp reference gives the current code');

// render
const dir = mkdtempSync(join(tmpdir(), 'vw-'));
writeFileSync(join(dir, 'tpl'), `USER={{${ref('username')}}}\nPASS={{${ref('password')}}}\n`);
r = await vw(['render', join(dir, 'tpl'), '-o', join(dir, 'out')]);
check(r.code === 0 && readFileSync(join(dir, 'out'), 'utf8') === `USER=deploy\nPASS=${PW}\n`, 'render: file filled in');
check(!r.out.includes(PW) && !r.err.includes(PW), 'render: nothing secret printed');
r = await vw(['render', join(dir, 'tpl')]);
check(r.code !== 0 && r.err.includes('needs -o OUT'), 'render without -o refuses');

// store: from a command and from stdin; nothing secret printed
const NEW = 'stored-from-command-123';
r = await vw(['store', name, 'field:api', '--', node, '-e', `console.log('${NEW}')`]);
check(r.code === 0 && r.out.includes('stored field:api') && !r.out.includes(NEW), `store from command: ${r.out.trim()}`);
r = await vw(['exec', '--env', `A=${ref('field:api')}`, '--', node, '-e', `console.log(process.env.A==='${NEW}')`]);
check(r.out.trim() === 'true', 'store: the stored value reads back');
r = await vw(['store', name, 'password', '--regex', 'pw=(\\S+)'], { input: 'some log\npw=Regex-Pw-1 rest\n' });
check(r.code === 0, `store from stdin with --regex: ${r.out.trim()} ${r.err.trim()}`);
r = await vw(['exec', '--env', `P=${ref('password')}`, '--', node, '-e', `console.log(process.env.P==='Regex-Pw-1')`]);
check(r.out.trim() === 'true', 'store --regex: first capture group stored');
r = await vw(['store', name, 'password', '--', node, '-e', 'process.exit(3)']);
check(r.code === 3 && r.err.includes('nothing stored'), 'store: failing command stores nothing');
r = await vw(['store', `${PREFIX}does-not-exist`, 'password'], { input: 'x1234' });
check(r.code !== 0 && r.err.includes('--create'), 'store: unknown item without --create refused');

r = await vw(['store', name, 'password', '--visable'], { input: 'x1234' });
check(r.code === 2 && r.err.includes('unknown option --visable'), 'unknown option is an error, not ignored');

// store --visible writes a text field (shown by vault_get); without it fields are hidden
r = await vw(['store', name, 'field:used_for', '--visible', '--', node, '-e', `console.log('deploy to web VM')`]);
check(r.code === 0, `store --visible: ${r.out.trim()} ${r.err.trim()}`);
const mcp2 = await connect();
try {
  const fields = (await mcp2.call('vault_get', { id })).fields;
  check(fields.find((f) => f.name === 'used_for')?.value === 'deploy to web VM', 'store --visible: field is a visible text field');
  check(fields.find((f) => f.name === 'api')?.type === 'hidden', 'store without --visible: field is hidden');

  // vw ls must report a missing organization membership instead of "no items"
  let memberError = null;
  try {
    await mcp2.call('vault_members_and_groups');
  } catch (e) {
    memberError = e.message;
  }
  r = await vw(['ls']);
  if (memberError) check(r.code !== 0 && r.err.includes(memberError.slice(0, 40)),`ls without organization reports it: ${r.err.trim() || r.out.trim()}`);
  else check(r.code === 0, 'ls in the organization succeeds');
} finally {
  await mcp2.close();
}

// errors
r = await vw(['exec', '--env', `X=vault://${PREFIX}nope/password`, '--', node, '-e', '1']);
check(r.code === 2 && r.err.includes('No item'), `exec: unknown item: ${r.err.trim()}`);
r = await vw(['exec', '--env', `X=${ref('field:nope')}`, '--', node, '-e', '1']);
check(r.err.includes('Fields: token'), 'exec: unknown field lists the fields');
r = await vw(['exec', '--', 'no-such-command-xyz']);
check(r.code === 127 && r.err.includes('command not found'), 'exec: missing command gives 127');

// usage log names items, never values
const usage = readFileSync(join(process.env.USERPROFILE, '.vaultwarden-agent', 'usage.log'), 'utf8');
check(usage.includes(name) && !usage.includes(PW) && !usage.includes(TOKEN), 'usage.log has item names and no secret values');

// lock
r = await vw(['lock']);
check(r.out.trim() === 'locked', 'lock stops the daemon');
r = await vw(['status']);
check(r.out.startsWith('locked'), 'status after lock: locked');

await purge();
console.log(failures ? `\n${failures} check(s) failed` : '\nall checks passed');
process.exit(failures ? 1 : 0);
