import { execFile } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';

const run = promisify(execFile);

// Everything the tool keeps on disk lives here: the credentials file and bw's own data
// directory (so it never touches a personal `bw` login in %APPDATA%\Bitwarden CLI).
export const HOME = process.env.VW_AGENT_HOME || join(homedir(), '.vaultwarden-agent');
export const BW_DATA_DIR = join(HOME, 'bw-data');
export const DPAPI_FILE = join(HOME, 'credentials.dpapi');
export const JSON_FILE = join(HOME, 'credentials.json');
export const DPAPI_ENTROPY = 'vaultwarden-agent';

// Name of the organization the tool works in. Only needed when the account is in more than one.
export const ORG_NAME = process.env.VW_AGENT_ORG || '';

// Optional text added to the MCP server's instructions: what this vault is, which collections
// there are and who they are for.
export const INSTRUCTIONS_FILE = join(HOME, 'instructions.md');

const REQUIRED = ['serverUrl', 'clientId', 'clientSecret', 'masterPassword'];

// Reads { serverUrl, clientId, clientSecret, masterPassword }.
// Windows: credentials.dpapi, encrypted for the current Windows user (scripts/save-credentials.ps1).
// Elsewhere: credentials.json, which must be readable by the owner only.
export async function loadCredentials() {
  let raw;
  if (existsSync(DPAPI_FILE)) {
    const script =
      'Add-Type -AssemblyName System.Security;' +
      '$b=[Convert]::FromBase64String((Get-Content -Raw -LiteralPath $env:VWA_FILE));' +
      `$p=[Security.Cryptography.ProtectedData]::Unprotect($b,[Text.Encoding]::UTF8.GetBytes('${DPAPI_ENTROPY}'),'CurrentUser');` +
      '[Console]::Out.Write([Text.Encoding]::UTF8.GetString($p))';
    try {
      const { stdout } = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
        env: { ...process.env, VWA_FILE: DPAPI_FILE },
        windowsHide: true,
      });
      raw = stdout;
    } catch {
      throw new Error(`Could not decrypt ${DPAPI_FILE}. It only opens for the Windows user who wrote it; run scripts/save-credentials.ps1 again.`);
    }
  } else if (existsSync(JSON_FILE)) {
    raw = readFileSync(JSON_FILE, 'utf8');
  } else {
    throw new Error(`No agent credentials found. Expected ${DPAPI_FILE} (Windows) or ${JSON_FILE}. See README "Install".`);
  }
  let creds;
  try {
    creds = JSON.parse(raw);
  } catch {
    throw new Error('The agent credentials file is not valid JSON.');
  }
  const missing = REQUIRED.filter((k) => !creds[k]);
  if (missing.length) throw new Error(`The agent credentials file lacks: ${missing.join(', ')}.`);
  return creds;
}
