// Permanently deletes test items and test collections (names starting "agent-test "). Permanent delete is not a tool on
// purpose, so this uses bw directly; the daemon is stopped first so only one bw works on the data dir.
import { execFile } from 'node:child_process';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { BW_DATA_DIR, loadCredentials } from '../src/config.js';
import { stopDaemon } from '../src/rpc.js';

const run = promisify(execFile);
export const PREFIX = 'agent-test ';

async function bw(cliArgs, env = {}) {
  const bwJs = join(process.cwd(), 'node_modules', '@bitwarden', 'cli', 'build', 'bw.js');
  const { stdout } = await run(process.execPath, [bwJs, ...cliArgs, '--nointeraction'], {
    env: { ...process.env, BITWARDENCLI_APPDATA_DIR: BW_DATA_DIR, ...env },
    windowsHide: true,
  });
  return stdout.trim();
}

export async function purge() {
  await stopDaemon();
  const creds = await loadCredentials();
  const session = await bw(['unlock', '--passwordenv', 'VWA_MP', '--raw'], { VWA_MP: creds.masterPassword });
  const s = { BW_SESSION: session };
  try {
    await bw(['sync'], s);
    const live = JSON.parse(await bw(['list', 'items', '--search', PREFIX.trim()], s));
    const trash = JSON.parse(await bw(['list', 'items', '--trash', '--search', PREFIX.trim()], s));
    const ids = new Set([...live, ...trash].filter((i) => i.name.startsWith(PREFIX)).map((i) => i.id));
    for (const id of ids) await bw(['delete', 'item', id, '--permanent'], s);
    console.log(`purged ${ids.size} test item(s)`);
    for (const org of JSON.parse(await bw(['list', 'organizations'], s))) {
      const cols = JSON.parse(await bw(['list', 'collections', '--organizationid', org.id], s)).filter((c) => c.name.startsWith(PREFIX));
      for (const c of cols) await bw(['delete', 'org-collection', c.id, '--organizationid', org.id], s);
      if (cols.length) console.log(`deleted ${cols.length} test collection(s)`);
    }
  } finally {
    await bw(['lock']);
  }
}
