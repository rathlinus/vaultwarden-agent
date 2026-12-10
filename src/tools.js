// The vault_* MCP tools. src/server.js connects them to stdio with the daemon-backed vault; the
// unit tests (test/replies.test.js) connect them to an in-memory transport with a fake bw.
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { existsSync, readFileSync } from 'node:fs';
import { z } from 'zod';
import { INSTRUCTIONS_FILE } from './config.js';
import { ACCESS_LEVELS, MATCH_NAMES, VaultError, argSecrets, mask } from './format.js';

const BASE_INSTRUCTIONS = `Shared password vault (Vaultwarden), used through the agent's own account.

To USE a secret in a command, don't read it: run the shell command \`vw\`, which puts it where the program needs it and masks it in the output. A reference is vault://<item name or id>/<password|username|totp|totp_secret|notes|uri|field:NAME>.
  vw exec --env HCLOUD_TOKEN="vault://Hetzner API/field:token" -- hcloud server list
  vw exec --stdin "vault://Web server sudo/password" -- ssh host "sudo -S whoami"
  vw exec -- curl -u "admin:{{vault://Grafana/password}}" https://...
  vw exec --file key="vault://Deploy key/field:private_key" -- ssh -i "{{file:key}}" host
  vw exec --stdin-file app.env.tpl -- ssh host "sudo tee /opt/app/.env >/dev/null"
  vw render app.env.tpl -o .env
To SAVE a secret that a command prints, without seeing it:
  vw store "Hetzner API" field:token --collection Shared --create -- ssh host "cat /root/token"
  some-command | vw store "Item" password
\`vw help\` lists everything. Use the vault_* tools to search, create, update and share items.

Notes are treated as possibly secret: every reply shows them only with keys, tokens, "password: ..." values and other secret-looking parts masked, and text fields that look secret are masked too. Put secrets into the password or a hidden field (hidden: true), never into the notes; the notes can say where the secret is.

vault_collections lists the collections the agent can use. Ask the user which one a new item belongs in if it isn't obvious.`;

// The vault owner's own notes for agents (instructions.md in the tool's home directory) follow the
// built-in text.
export function instructions(file = INSTRUCTIONS_FILE) {
  const extra = existsSync(file) ? readFileSync(file, 'utf8').trim() : '';
  return extra ? `${BASE_INSTRUCTIONS}\n\n${extra}` : BASE_INSTRUCTIONS;
}

// Every reply goes through mask(). Item replies are already masked by format.detail(); this is the
// net under anything that slips past. Errors also get the call's own secret arguments (passwords,
// field values, notes) replaced by ***, since bw may quote the request back.
function tool(server, vault, log, name, description, inputSchema, fn, annotations = {}) {
  server.registerTool(name, { description, inputSchema, annotations }, async (args) => {
    const secrets = argSecrets(args);
    try {
      const result = await fn(vault, args);
      const text = JSON.stringify(result, null, 2);
      // vault_reveal returns a secret on purpose, vault_generate a password nothing stores
      const raw = name === 'vault_reveal' || name === 'vault_generate';
      // item replies never carry passwords, TOTP or hidden values (format.detail), so only the
      // pattern masking runs here; the arguments' own values may be shown (a new text field)
      return { content: [{ type: 'text', text: raw ? text : mask(text, [], { labels: false }) }] };
    } catch (e) {
      const msg = e instanceof VaultError ? e.message : `Unexpected error: ${e.message}`;
      if (!(e instanceof VaultError)) log(`${name}: ${mask(e.stack || e.message, secrets)}`);
      return { isError: true, content: [{ type: 'text', text: mask(msg, secrets) }] };
    }
  });
}

export function buildServer(vault, { log = () => {}, instructionsFile } = {}) {
  const server = new McpServer({ name: 'vaultwarden-agent', version: '0.3.0' }, { instructions: instructions(instructionsFile) });
  const t = (...a) => tool(server, vault, log, ...a);

  const ref = z.string().describe('Name (case-insensitive, exact) or id');
  const url = z.object({
    uri: z.string().describe('e.g. https://console.hetzner.cloud'),
    match: z.enum(MATCH_NAMES).optional().describe('URL match detection; default = the vault default (base domain)'),
  });
  const field = z.object({
    name: z.string(),
    value: z.union([z.string(), z.boolean()]).nullable(),
    hidden: z.boolean().optional().describe('true for secrets (API keys, private keys, PINs); hidden values are only readable through vault_reveal and usable through vw'),
  });
  const generator = z.object({
    type: z.enum(['password', 'passphrase']).optional().describe('default password'),
    length: z.number().int().min(5).max(128).optional().describe('password length, default 24'),
    uppercase: z.boolean().optional(),
    lowercase: z.boolean().optional(),
    numbers: z.boolean().optional(),
    special: z.boolean().optional().describe('default true; set false for sites that reject special characters'),
    words: z.number().int().min(3).max(20).optional().describe('passphrase words, default 5'),
    separator: z.string().max(1).optional(),
    capitalize: z.boolean().optional(),
    include_number: z.boolean().optional(),
  });
  const access = z.enum([...ACCESS_LEVELS, 'none']);
  const notes = 'Notes are for plain information (what the item is for, where a key lives). They are shown masked in replies, but never put a secret into them: use the password or a hidden field.';

  t(
    'vault_search',
    'Search the shared password vault. Returns id, name, username, URLs, collections and whether a password, TOTP or notes are stored. Never returns secrets or notes. Without arguments it lists everything the agent can see.',
    {
      query: z.string().optional().describe('Text matched against name, username, URLs and notes'),
      collection: ref.optional().describe('Only items in this collection (name or id)'),
      url: z.string().optional().describe('Only items whose URLs match this address'),
      deleted: z.boolean().optional().describe('Search the trash instead'),
    },
    (v, a) => v.search(a),
    { readOnlyHint: true },
  );

  t(
    'vault_get',
    'Details of one vault item: everything from vault_search plus notes, custom fields, password age and history count. No password or TOTP. Notes come as { length, text } where text has every secret-looking part (keys, PEM blocks, tokens, long base64/hex, "password: ..." values, URL credentials) replaced by [masked]; `masked` lists what was masked. Values of hidden fields are left out, and text fields whose name or value looks secret are masked. To use a masked value, pass vault://<item>/notes or vault://<item>/field:NAME to `vw exec`.',
    { id: z.string() },
    (v, a) => v.get(a.id),
    { readOnlyHint: true },
  );

  t(
    'vault_reveal',
    'Read a secret from a vault item into the conversation: the password, the current 6-digit TOTP code, the stored TOTP secret, the value of one custom field, the notes unmasked, or the previous passwords (password_history, newest first, up to 5). The reply names what it revealed. Notes that hold a PEM block (a private key or certificate) are refused unless include_pem is true. Prefer the `vw exec` / `vw render` shell command, which hands secrets to a program without showing them to you. Use this only when you must type the value yourself (e.g. a browser login), and do not repeat it in chat or files.',
    {
      id: z.string(),
      what: z.enum(['password', 'totp_code', 'totp_secret', 'field', 'notes', 'password_history']),
      field_name: z.string().optional().describe('Required when what = field'),
      include_pem: z.boolean().optional().describe('Only with what = notes: reveal notes even though they hold a PEM block. Almost never right; use vw exec --file instead'),
    },
    async (v, a) => {
      if (a.what === 'field' && !a.field_name) throw new VaultError('field_name is required when what = field.');
      return v.reveal(a.id, a.what, a.field_name, a.what === 'notes' && a.include_pem === true);
    },
    { readOnlyHint: true },
  );

  t(
    'vault_create_login',
    `Store a new login in the shared vault, encrypted like any other item. Put it into one or more collections so the right people see it (use vault_collections to see which exist and who has access). Give a password, or generate: {...} to have one generated (it is not returned; read it with vault_reveal). totp takes a base32 secret or an otpauth:// URI. API keys, private keys and other secrets go into fields with hidden: true. ${notes}`,
    {
      name: z.string().min(1).describe('e.g. "Hetzner Cloud Console"'),
      username: z.string().optional(),
      password: z.string().optional(),
      generate: generator.optional().describe('Generate the password instead of passing one'),
      totp: z.string().optional().describe('Base32 secret or otpauth:// URI, stored as given'),
      urls: z.array(url).optional(),
      notes: z.string().optional().describe(notes),
      fields: z.array(field).optional().describe('Custom fields, e.g. API keys or private keys (hidden: true) or account numbers'),
      collections: z.array(ref).optional().describe('Target collections. Required unless personal is true'),
      personal: z.boolean().optional().describe("Store in the agent's own vault where no person can see it. Rarely right"),
    },
    async (v, a) => {
      if (a.password && a.generate) throw new VaultError('Give either password or generate, not both.');
      return v.createLogin(a);
    },
  );

  t(
    'vault_update',
    `Change fields of an existing item. Only the fields you pass change; everything else stays. A changed password goes into the password history automatically. Pass null to clear username, password, totp or notes. urls replaces all URLs, add_urls appends. fields sets custom fields by name (others stay), remove_fields deletes them. The reply shows the item as vault_get does, with notes masked. ${notes}`,
    {
      id: z.string(),
      name: z.string().min(1).optional(),
      username: z.string().nullable().optional(),
      password: z.string().nullable().optional(),
      generate: generator.optional().describe('Generate a new password'),
      totp: z.string().nullable().optional(),
      urls: z.array(url).optional(),
      add_urls: z.array(url).optional(),
      notes: z.string().nullable().optional().describe(notes),
      fields: z.array(field).optional(),
      remove_fields: z.array(z.string()).optional(),
    },
    async (v, { id, ...patch }) => {
      if (patch.password !== undefined && patch.generate) throw new VaultError('Give either password or generate, not both.');
      if (!Object.keys(patch).length) throw new VaultError('Nothing to change.');
      return v.update(id, patch);
    },
  );

  t(
    'vault_share',
    "Change who sees an item by changing its collections. mode set (default) replaces the item's collections, add/remove change single ones. A personal item is moved into the organization. People get access through the collections, so pick a collection whose access fits (see vault_collections).",
    {
      id: z.string(),
      collections: z.array(ref).min(1),
      mode: z.enum(['set', 'add', 'remove']).optional(),
    },
    (v, a) => v.share(a.id, a.collections, a.mode),
  );

  t(
    'vault_collections',
    `List collections with their access, or create, rename and change access of one. Access levels: ${ACCESS_LEVELS.join(', ')}; "none" removes access. Access changes are merged into the existing list (entries you don't mention stay). Groups and members can be given by name, email or id (see vault_members_and_groups). The agent can only change collections it has "manage" on.`,
    {
      action: z.enum(['list', 'create', 'update']),
      collection: ref.optional().describe('Collection to update'),
      name: z.string().optional().describe('Name for create, new name for update'),
      groups: z.array(z.object({ group: ref, access })).optional(),
      members: z.array(z.object({ member: z.string().describe('Name, email or member id'), access })).optional(),
    },
    async (v, a) => {
      if (a.action === 'list') return v.listCollections();
      if (a.action === 'create') {
        if (!a.name) throw new VaultError('name is required to create a collection.');
        return v.createCollection(a.name, a.groups, a.members);
      }
      if (!a.collection) throw new VaultError('collection is required for update.');
      return v.updateCollection(a.collection, { name: a.name, groupChanges: a.groups, memberChanges: a.members });
    },
  );

  t(
    'vault_members_and_groups',
    'List the members of the organization (id, name, email, role, status) and its groups, e.g. to find out who "Alex" is before giving them access to a collection.',
    {},
    (v) => v.membersAndGroups(),
    { readOnlyHint: true },
  );

  t(
    'vault_delete',
    'Move an item to the trash. It can be restored with vault_restore for 30 days. There is no permanent delete.',
    { id: z.string() },
    (v, a) => v.delete(a.id),
    { destructiveHint: true },
  );

  t('vault_restore', 'Restore an item from the trash.', { id: z.string() }, (v, a) => v.restore(a.id));

  t(
    'vault_generate',
    'Generate a password or passphrase without storing anything.',
    generator.shape,
    async (v, a) => ({ generated: await v.generate(a) }),
    { readOnlyHint: true },
  );

  return server;
}
