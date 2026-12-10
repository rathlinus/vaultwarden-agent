// Runs after `npm install`. Makes `bw sync` reuse its access token instead of logging in again.
//
// The CLI's sync command forces a token refresh on every sync. A bw logged in with an API key has no
// refresh token, so each "refresh" is a new API-key login, and Vaultwarden allows only about 10
// logins per minute and IP (then one per minute). With the patch bw logs in again only when its
// token is about to expire (every ~2 h). Vaultwarden's tokens carry no organization claims that a
// refresh would update.
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';

const require = createRequire(import.meta.url);
const file = join(dirname(require.resolve('@bitwarden/cli/package.json')), 'build', 'bw.js');
const ORIGINAL = 'yield this.syncService.fullSync(normalizedOptions.force, true);';
const PATCHED = 'yield this.syncService.fullSync(normalizedOptions.force, { allowThrowOnError: true, skipTokenRefresh: true }); /* vaultwarden-agent patch */';

const src = readFileSync(file, 'utf8');
if (src.includes(PATCHED)) {
  console.log('patch-bw: already applied');
} else if (src.split(ORIGINAL).length === 2) {
  writeFileSync(file, src.replace(ORIGINAL, PATCHED));
  console.log('patch-bw: sync no longer forces a login');
} else {
  console.error(`patch-bw: the sync command in ${file} has changed; check scripts/patch-bw.mjs against this bw version`);
  process.exit(1);
}
