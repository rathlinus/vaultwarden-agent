#!/usr/bin/env node
// `vw`: use secrets from the agent vault in commands without showing them to the agent.
// Run `vw help` for usage. The vault is held by src/daemon.js, shared with the MCP server.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, delimiter, extname, join } from 'node:path';
import { HOME } from './config.js';
import { VaultError } from './format.js';
import { redactText } from './redact.js';
import { Masker, findRefs, parseRef, substitute } from './refs.js';
import { daemon, rpc, stopDaemon } from './rpc.js';

const HELP = `vw - use secrets from the vault without seeing them

References:  vault://<item name or id>/<what>
  what = password | username | totp | totp_secret | notes | uri | field:NAME
  In longer text write {{vault://...}}; a value that is only a reference may leave out the braces.

vw exec [options] -- <command> [args...]
  Runs the command with the secrets filled in. Its output is shown with every secret
  (also base64, URL-encoded, JSON-escaped, and each line of a multi-line one) replaced by ***,
  and the lines of any private key block it prints are masked too. The exit code is the command's.
    --env NAME=VALUE        set an environment variable (VALUE: reference or text with {{...}})
    --stdin VALUE           send VALUE plus a newline to the command's stdin
    --stdin-file PATH       send a template file (with {{...}}) to stdin
    --file NAME=VALUE       write VALUE to a temp file (only you can read it, deleted afterwards);
    --file NAME=@PATH       ... or a template file; use its path as {{file:NAME}} in args or env
    --no-newline            don't add the newline after --stdin
    --no-mask               pass output through unmasked (binary output)
  {{vault://...}} also works inside the command's arguments, but other processes on this machine
  can read command lines, so prefer --env, --stdin or --file.

vw render TEMPLATE -o OUT     fill a template file, write OUT
vw render TEMPLATE --stdout   ... to stdout, only for piping into another program

vw store ITEM WHAT [options] [-- <command> [args...]]
  Saves what the command prints (or stdin, without a command) into ITEM without showing it.
  WHAT = password | username | totp_secret | notes | field:NAME
    --create                create ITEM as a new login if it doesn't exist
    --collection NAME       collection for --create (repeatable, required with --create)
    --username U, --url URL extra data for --create
    --regex RE              store the first capture group (or the match) instead of everything
    --visible / --hidden    field type: visible text (a public key, "used for ...") or hidden;
                            default: keep the existing field's type, hidden for a new field

vw ls [text]       list items (names, ids, usernames, collections; no secrets, no notes)

Notes are shown masked everywhere: keys, tokens and "password: ..." values become [masked].
They still reach a program in full through vault://<item>/notes. Keep new secrets out of the
notes: store them as a hidden field (field:NAME) or the password.
vw status          is the vault unlocked, since when
vw lock            stop the vault daemon now (it also locks itself after 15 idle minutes)
`;

// Everything vw itself prints (errors, ls, store) goes through redactText, so a secret-looking
// value in an item name, an error or a mistyped argument comes out masked.
function fail(msg, code = 2) {
  process.stderr.write(`vw: ${redactText(msg)}\n`);
  process.exit(code);
}

// Splits argv into options (before "--") and the command (after it).
function parseArgs(argv, spec) {
  const opts = { _: [] };
  for (const [k, v] of Object.entries(spec)) opts[k] = v === 'list' ? [] : v === 'flag' ? false : undefined;
  let i = 0;
  for (; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      i++;
      break;
    }
    const m = /^--?([a-z-]+)(?:=(.*))?$/.exec(a);
    if (!m) {
      opts._.push(a);
      continue;
    }
    if (!(m[1] in spec)) fail(`unknown option ${a}. See vw help.`);
    const [, key, inline] = m;
    if (spec[key] === 'flag') opts[key] = true;
    else {
      const val = inline ?? argv[++i];
      if (val === undefined) fail(`--${key} needs a value`);
      if (spec[key] === 'list') opts[key].push(val);
      else opts[key] = val;
    }
  }
  return { opts, command: argv.slice(i) };
}

function splitNameValue(s, what) {
  const i = s.indexOf('=');
  if (i <= 0) fail(`${what} must look like NAME=VALUE, got "${s}"`);
  return [s.slice(0, i), s.slice(i + 1)];
}

async function resolve(texts, command) {
  const refs = [...new Set(texts.flatMap((t) => findRefs(t)))].map(parseRef);
  if (!refs.length) return new Map();
  const resolved = await rpc('resolveRefs', [refs], { name: 'vw', command });
  return new Map(resolved.map((r) => [r.ref, r.value]));
}

// On Windows, spawn() without a shell finds only .exe files. Look the command up in PATH with
// PATHEXT, and run .cmd/.bat through cmd.exe.
function resolveCommand(cmd, args) {
  if (process.platform !== 'win32') return [cmd, args];
  const exts = (process.env.PATHEXT || '.EXE;.CMD;.BAT;.COM').split(';').map((e) => e.toLowerCase());
  const candidates = extname(cmd) ? [cmd] : exts.map((e) => cmd + e);
  const dirs = /[\\/]/.test(cmd) ? [''] : ['', ...(process.env.PATH || '').split(delimiter)];
  for (const d of dirs) {
    for (const c of candidates) {
      const p = d ? join(d, c) : c;
      if (existsSync(p)) {
        if (/\.(cmd|bat)$/i.test(p)) {
          const q = (s) => (/[\s"&|<>^]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
          return [process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', `"${[p, ...args].map(q).join(' ')}"`], { windowsVerbatimArguments: true }];
        }
        return [p, args];
      }
    }
  }
  return [cmd, args];
}

function tempDir() {
  const dir = join(HOME, 'tmp', randomBytes(8).toString('hex'));
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

async function cmdExec(argv) {
  const { opts, command } = parseArgs(argv, { env: 'list', stdin: 'value', 'stdin-file': 'value', file: 'list', 'no-newline': 'flag', 'no-mask': 'flag' });
  if (!command.length) fail('exec needs a command after "--". See vw help.');
  if (opts.stdin !== undefined && opts['stdin-file']) fail('give either --stdin or --stdin-file');

  const env = opts.env.map((e) => splitNameValue(e, '--env'));
  const files = opts.file.map((f) => {
    const [name, v] = splitNameValue(f, '--file');
    return [name, v.startsWith('@') ? readFileSync(v.slice(1), 'utf8') : v];
  });
  const stdinText = opts['stdin-file'] ? readFileSync(opts['stdin-file'], 'utf8') : opts.stdin;

  const texts = [...env.map(([, v]) => v), ...files.map(([, v]) => v), ...(stdinText !== undefined ? [stdinText] : []), ...command];
  const values = await resolve(texts, basename(command[0]));

  let dir = null;
  const filePaths = new Map();
  const cleanup = () => dir && rmSync(dir, { recursive: true, force: true });
  if (files.length) {
    dir = tempDir();
    for (const [name, v] of files) {
      const p = join(dir, name);
      let content = substitute(v, values);
      if (!content.endsWith('\n')) content += '\n'; // keys need it, nothing else minds
      writeFileSync(p, content, { mode: 0o600 });
      filePaths.set(name, p);
    }
  }

  const childEnv = { ...process.env };
  for (const [k, v] of env) childEnv[k] = substitute(v, values, filePaths);
  const args = command.slice(1).map((a) => substitute(a, values, filePaths));
  const input = stdinText === undefined ? undefined : substitute(stdinText, values, filePaths) + (opts.stdin !== undefined && !opts['no-newline'] ? '\n' : '');

  const [file, fileArgs, extra = {}] = resolveCommand(substitute(command[0], values, filePaths), args);
  const secrets = [...values.values()];
  const child = spawn(file, fileArgs, { env: childEnv, stdio: [input === undefined ? 'inherit' : 'pipe', 'pipe', 'pipe'], windowsHide: true, ...extra });

  for (const [from, to] of [[child.stdout, process.stdout], [child.stderr, process.stderr]]) {
    if (opts['no-mask']) {
      from.pipe(to);
      continue;
    }
    const m = new Masker(secrets);
    from.on('data', (d) => to.write(m.push(d)));
    from.on('end', () => to.write(m.end()));
  }
  if (input !== undefined) {
    child.stdin.on('error', () => {});
    child.stdin.end(input);
  }
  for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => child.kill(sig));

  const code = await new Promise((resolve) => {
    child.on('error', (e) => {
      process.stderr.write(`vw: could not start ${redactText(command[0])}: ${e.code === 'ENOENT' ? 'command not found' : redactText(e.message)}\n`);
      resolve(127);
    });
    child.on('close', (c, sig) => resolve(c ?? (sig ? 1 : 0)));
  });
  cleanup();
  process.exitCode = code;
}

async function cmdRender(argv) {
  const { opts } = parseArgs(argv, { o: 'value', out: 'value', stdout: 'flag' });
  const [template] = opts._;
  const out = opts.o ?? opts.out;
  if (!template) fail('render needs a template file');
  if (!out && !opts.stdout) fail('render needs -o OUT, or --stdout when you pipe the result into another program');
  const text = readFileSync(template, 'utf8');
  const values = await resolve([text], `render ${basename(template)}`);
  const filled = substitute(text, values);
  if (opts.stdout) process.stdout.write(filled);
  else {
    writeFileSync(out, filled, { mode: 0o600 });
    process.stderr.write(`vw: wrote ${out} (${values.size} secret${values.size === 1 ? '' : 's'} filled in)\n`);
  }
}

async function readAll(stream) {
  const chunks = [];
  for await (const c of stream) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

async function cmdStore(argv) {
  const { opts, command } = parseArgs(argv, { create: 'flag', collection: 'list', username: 'value', url: 'list', regex: 'value', visible: 'flag', hidden: 'flag' });
  const [item, what] = opts._;
  if (!item || !what) fail('store needs ITEM and WHAT, e.g. vw store "Hetzner API" field:token -- <command>');
  if (opts.create && !opts.collection.length) fail('--create needs at least one --collection');
  parseRef(`vault://${item}/${what === 'totp_secret' || what.startsWith('field:') || ['password', 'username', 'notes'].includes(what) ? what : 'bad'}`);

  let raw;
  if (command.length) {
    const [file, args, extra = {}] = resolveCommand(command[0], command.slice(1));
    const child = spawn(file, args, { stdio: ['inherit', 'pipe', 'inherit'], windowsHide: true, ...extra });
    const outP = readAll(child.stdout);
    const code = await new Promise((resolve) => {
      child.on('error', () => resolve(127));
      child.on('close', (c) => resolve(c ?? 1));
    });
    raw = await outP;
    if (code !== 0) fail(`${command[0]} exited with ${code}; nothing stored`, code || 1);
  } else {
    if (process.stdin.isTTY) fail('store needs a command after "--" or input on stdin');
    raw = await readAll(process.stdin);
  }

  let value = raw.replace(/\s+$/, '');
  if (opts.regex) {
    const m = new RegExp(opts.regex, 'm').exec(raw);
    if (!m) fail('--regex did not match the output; nothing stored');
    value = m[1] ?? m[0];
  }
  if (!value) fail('the output was empty; nothing stored');

  const create = opts.create ? { collections: opts.collection, username: opts.username, urls: opts.url } : undefined;
  if (opts.visible && opts.hidden) fail('give either --visible or --hidden');
  const hidden = opts.visible ? false : opts.hidden ? true : undefined;
  const r = await rpc('storeValue', [{ item, what, value, create, hidden }], { name: 'vw', command: command.length ? `store from ${basename(command[0])}` : 'store from stdin' });
  const target = r.created || r.updated;
  if (what === 'notes')
    process.stderr.write('vw: warning: notes are for plain information. A secret belongs in a hidden field (WHAT = field:NAME) or the password; replies show notes masked.\n');
  process.stdout.write(`stored ${what} (${value.length} characters) in "${target.name}" [${target.id}]${r.created ? ', new item' : ''}, collections: ${(target.collections || []).join(', ') || '(personal)'}\n`);
}

async function cmdLs(argv) {
  const items = await rpc('search', [{ query: argv.join(' ') || undefined }], { name: 'vw' });
  for (const i of items) {
    const line = `${i.id}  ${i.name}${i.username ? `  (${i.username})` : ''}  [${i.collections.join(', ') || 'personal'}]${i.has_totp ? '  totp' : ''}${i.has_notes ? '  notes' : ''}`;
    process.stdout.write(`${redactText(line)}\n`);
  }
  if (!items.length) process.stdout.write('no items\n');
}

async function cmdStatus() {
  const info = await daemon({ start: false });
  process.stdout.write(info ? `unlocked: daemon pid ${info.pid} on 127.0.0.1:${info.port}\n` : 'locked: no daemon running\n');
}

const [cmd, ...rest] = process.argv.slice(2);
try {
  if (cmd === 'exec') await cmdExec(rest);
  else if (cmd === 'render') await cmdRender(rest);
  else if (cmd === 'store') await cmdStore(rest);
  else if (cmd === 'ls') await cmdLs(rest);
  else if (cmd === 'status') await cmdStatus();
  else if (cmd === 'lock') process.stdout.write((await stopDaemon()) ? 'locked\n' : 'was not running\n');
  else if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') process.stdout.write(HELP);
  else fail(`unknown command "${cmd}". See vw help.`);
} catch (e) {
  fail(e instanceof VaultError ? e.message : `unexpected error: ${e.message}`);
}
// fetch keeps the daemon connection open for a while; leave as soon as the output is out
await new Promise((r) => process.stdout.write('', r));
await new Promise((r) => process.stderr.write('', r));
process.exit(process.exitCode ?? 0);
