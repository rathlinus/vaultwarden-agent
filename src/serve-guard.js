// Runs `bw serve` as a child and stops it when the MCP server goes away.
//
// On Windows a child process outlives its parent when the parent is killed, which would leave an
// unlocked vault listening on localhost. The daemon (src/daemon.js) holds this process's stdin; when that pipe
// closes (normal exit, crash or kill), we stop bw serve and lock the vault.
import { spawn, spawnSync } from 'node:child_process';

const [bwJs, port] = process.argv.slice(2);
const bwArgs = (args) => [bwJs, ...args, '--nointeraction'];

// bw serve dies on an unhandled rejection when Vaultwarden rate-limits a background login; keep it
// alive, the failed call itself still reports the error.
const child = spawn(process.execPath, ['--unhandled-rejections=warn', ...bwArgs(['serve', '--hostname', '127.0.0.1', '--port', port])], {
  env: process.env,
  stdio: ['ignore', 'ignore', 'pipe'],
  windowsHide: true,
});
child.stderr.on('data', (d) => process.stderr.write(d));

let stopping = false;
function stop(code) {
  if (stopping) return;
  stopping = true;
  child.kill();
  const env = { ...process.env };
  delete env.BW_SESSION;
  spawnSync(process.execPath, bwArgs(['lock']), { env, stdio: 'ignore', windowsHide: true, timeout: 20000 });
  process.exit(code);
}

child.on('exit', (code) => stop(code ?? 1));
process.stdin.on('end', () => stop(0));
process.stdin.on('close', () => stop(0));
process.stdin.resume();
process.on('SIGTERM', () => stop(0));
process.on('SIGINT', () => stop(0));
