# vaultwarden-agent

Gives coding agents (Claude Code and anything else that speaks MCP or runs shell commands) their
own account in your [Vaultwarden](https://github.com/dani-garcia/vaultwarden). The agent can store,
find and share logins, and it can use a secret in a command without the value ever reaching the
conversation.

All encryption goes through the official Bitwarden CLI (`bw`), so items end up encrypted exactly
like the ones people create in the web vault or the apps.

Two ways in, sharing one unlocked vault:

- the **`vw` command** to use a secret in a command, or save one a command prints, without the
  agent seeing the value;
- the **MCP server** (`vault_*` tools) to find, create, change and share items.

## `vw`: using secrets without seeing them

A reference names an item and a part of it: `vault://<item name or id>/<what>`, where what is
`password`, `username`, `totp` (current code), `totp_secret`, `notes`, `uri` or `field:NAME`. In
longer text it is written `{{vault://...}}`.

```sh
# environment variable
vw exec --env HCLOUD_TOKEN="vault://Hetzner API/field:token" -- hcloud server list
# stdin (sudo -S, docker login --password-stdin, mysql -p prompts ...)
vw exec --stdin "vault://Web server sudo/password" -- ssh admin@host "sudo -S whoami"
# temp file, e.g. an SSH key kept in a hidden field; deleted afterwards
vw exec --file key="vault://Deploy key/field:private_key" -- ssh -i "{{file:key}}" deploy@host
# a template on stdin, e.g. to write a .env on a server
vw exec --stdin-file app.env.tpl -- ssh host "sudo tee /opt/app/.env >/dev/null"
# placeholders inside arguments work too (visible to other local processes, so prefer the above)
vw exec -- curl -u "admin:{{vault://Grafana/password}}" https://grafana.example/api/health
# a local config file from a template
vw render app.env.tpl -o .env
# save what a command prints, without showing it
vw store "Hetzner API" field:token --create --collection Shared -- ssh host "cat /root/token"
some-command | vw store "Hetzner API" password --regex "password: (\S+)"
# fields are hidden by default; --visible for things that aren't secret
vw store "Deploy key" field:private_key -- cat ~/.ssh/deploy
vw store "Deploy key" field:public_key --visible -- cat ~/.ssh/deploy.pub
vw ls hetzner        # names, ids, usernames, collections; "notes" when the item has notes
vw lock              # lock now
```

Everything a command prints goes through a mask: every secret used in that call is replaced by
`***`, also when it shows up base64-encoded, URL-encoded, JSON-escaped or with CRLF line ends.
A multi-line secret (a key) is also masked line by line, however short the line, and with its lines
joined; a secret that is base64 of a text (a `.p8` kept base64-encoded) is also masked decoded. The
lines of any `-----BEGIN ... PRIVATE KEY-----` block a command prints are masked even when the key
didn't come from the vault. `vw exec` returns the command's exit code. `vw help` has the full option
list.

The masking is a safety net, not a guarantee. A program that transforms a secret in some other way
(hashes it, prints a substring, encrypts it) gets past it. Don't run commands whose job is to print
the secret.

## MCP tools

| Tool | What it does |
|---|---|
| `vault_search` | Find items by text, collection or URL. Metadata only (`has_notes`), never secrets or notes. |
| `vault_get` | One item with notes masked and custom fields (hidden field values left out, secret-looking text fields masked). |
| `vault_reveal` | Password, current TOTP code, TOTP secret, one custom field value, the notes unmasked, or the password history, into the conversation, named in `revealed`. Notes with a PEM block need `include_pem: true`. Only for cases where the agent must type it itself (browser logins). |
| `vault_create_login` | New login: username, password or generated one, TOTP (base32 or `otpauth://`), URLs with match type, notes, custom fields, collections. |
| `vault_update` | Change only the given fields. Old passwords go to the password history. |
| `vault_share` | Set, add or remove collections of an item; moves personal items into the organization. |
| `vault_collections` | List collections with their access; create; rename; give groups or members access (view, view_except_passwords, edit, edit_except_passwords, manage, none). |
| `vault_members_and_groups` | Members (id, name, email, role, status) and groups, to turn a name into an id. |
| `vault_delete` / `vault_restore` | Move to trash / restore. There is no permanent delete. |
| `vault_generate` | Password or passphrase, nothing stored. |

Names work wherever an id is expected (collections, groups, members by name or email).
`vault_create_login` refuses to store an item without a collection unless `personal: true`, so
nothing ends up in the agent's own vault where no person can see it. The server's MCP instructions
tell agents to prefer `vw` over `vault_reveal`.

## Install

You need Node.js 22 or newer and a Vaultwarden with an organization.

### 1. Give the agent an account

1. Create a normal user for the agent in your Vaultwarden, with its own email address and master
   password.
2. Invite it to your organization with the role **Custom** and tick none of the custom
   permissions, then confirm it. Vaultwarden treats that as a Manager limited to its own
   collections.
3. Give it **Can manage** on every collection it should work with. It sees nothing else.
4. Log in as the agent and copy its personal API key: Settings > Security > Keys > View API key.

### 2. Install the tool

```sh
git clone https://github.com/rathlinus/vaultwarden-agent
cd vaultwarden-agent
npm install
npm link        # puts vw and vaultwarden-agent on PATH
```

`npm install` also patches the Bitwarden CLI it pulled in (see [Traps](#traps)).

### 3. Store the credentials

On Windows, this asks for the API key and the master password and stores them encrypted with DPAPI,
readable only by your Windows user on this machine:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\save-credentials.ps1 -ServerUrl https://vault.example.com
```

On Linux or macOS, write `~/.vaultwarden-agent/credentials.json` and `chmod 600` it:

```json
{
  "serverUrl": "https://vault.example.com",
  "clientId": "user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
  "clientSecret": "...",
  "masterPassword": "..."
}
```

### 4. Connect your agent

```sh
claude mcp add --scope user vaultwarden-agent -- vaultwarden-agent
vw ls
```

Any other MCP client works the same way: the server speaks stdio and is started with
`vaultwarden-agent` (or `node <path>/src/server.js`).

The first start registers bw as a new device, and Vaultwarden mails "new device" to the agent's
address.

## Settings

| Setting | What it does |
|---|---|
| `~/.vaultwarden-agent/instructions.md` | Your own text for agents, added to the MCP server's instructions: which collections there are, who they are for, how you name items. |
| `VW_AGENT_ORG` | Name of the organization to work in. Only needed when the agent account is in more than one. |
| `VW_AGENT_IDLE_MIN` | Minutes without requests after which the vault locks. Default 15. |
| `VW_AGENT_HOME` | Where the tool keeps its files. Default `~/.vaultwarden-agent`. |

An `instructions.md` could read:

```
Collections: "Team" (everyone), "Ops" (admins only), and "Agent" for secrets only agents need,
such as test accounts and throwaway tokens you created yourself. Name items
"<Service> – <account or purpose>".
```

## Secrets don't go into notes

People paste keys, tokens and "Password: ..." lines into notes, so the tools treat notes as possibly
secret. No reply shows them as they are (`src/redact.js`):

- `vault_get`, and the replies of `vault_create_login` and `vault_update`, show notes as
  `{ length, text }`, where `text` has every secret-looking part replaced by `[masked]` and `masked`
  says what was found. `vault_search` and `vw ls` only say whether there are notes.
- Masked: PEM blocks of any type (keys, certificates, PGP), PuTTY keys, JWTs, tokens with a known
  prefix (`ghp_`, `github_pat_`, `xox?-`, `glpat-`, `sk-`, `AKIA`, `AIza` ...), credentials and
  secret parameters in URLs, base64 or base64url runs and hex runs of 40 characters or more, base32
  runs with a digit, and the value after a label that names a secret (password, Passwort, secret,
  token, key, api key, client secret, private key, PIN, ...) in `label: value` or `label = value`
  form, or on the lines below a label that ends the line. When in doubt it masks.
- Custom text fields are masked when their name says secret (`api_token`, `PIN`) or their value
  matches the patterns. Names that say public (`public_key`, `fingerprint`, `key_id`, `*_endpoint`,
  `used_for`) are not masked by name.
- Errors from the tools, the daemon and `vw` go through the same masking, plus the call's own
  secret arguments (passwords, field values, notes).
- `vault_reveal` with `what: notes` is the one way to read notes unmasked, and it refuses notes with
  a PEM block unless `include_pem: true`. Every reveal says in `revealed` what it holds.
- A program still gets the whole notes through `vault://<item>/notes`.

Put secrets into the password or a hidden field (`hidden: true`, or `vw store ITEM field:NAME`), and
let the notes say where they are. Storing notes that look secret adds a `notes_warning` to the
reply, and `vw store ITEM notes` warns.

`scripts/notes-cleanup.mjs` finds and cleans such items in an existing vault without showing a
value: `scan` lists every flagged item with the kind, length and format of what it found and where
else the same secret is stored; `apply PLAN.json` drops a secret that is also in a hidden field, or
moves it (or the whole notes, for a key file) into a new hidden field, and puts a pointer in its
place. See the script's header. After a move, a `vault://<item>/notes` reference gets the pointer
text, so change such references to the new field.

## What the agent can see

With the role Custom and no extra permissions, the agent sees and edits only the collections it has
"Can manage" on, and it can change their access. It cannot create collections, manage groups or
members, or see any other collection. An owner creates a new collection and gives the agent "Can
manage" on it.

A collection only agents use is handy for test accounts, debugging logins and throwaway tokens an
agent created itself.

Every change shows up in the organization's event log (Admin console > Reporting > Event logs)
under the agent's name. Locally, `~/.vaultwarden-agent/usage.log` records every reveal, every `vw`
use and every write: time, client (`mcp` or `vw`), command name and item names, never values.

## How it works

```
agent ──MCP──> src/server.js ──────┐
agent shell ──> vw (src/cli.js) ───┼─HTTP+token─> src/daemon.js ──> serve-guard ──> bw serve ──> Vaultwarden
                                   ┘  127.0.0.1       (Vault, Bw)
```

- **The daemon** (`src/daemon.js`) is the only process that touches bw. The first client starts it
  (detached); it listens on 127.0.0.1 on a random port and answers only requests that carry the
  token from `daemon.json`, which only your user can read. It stops and locks the vault after
  15 minutes without requests, or on `vw lock`. Its log is `daemon.log`.
- On start it logs bw in with the agent's personal API key if needed (`bw login --apikey`), unlocks
  with the master password, starts `bw serve` on another random local port and syncs. That takes
  about 15 seconds; later calls are fast. Reads sync first when the last sync is older than
  30 seconds, every write syncs afterwards.
- `bw serve` runs under a guard process (`src/serve-guard.js`). When the daemon exits, or is killed,
  the guard stops bw serve and runs `bw lock`. On Windows a killed parent would otherwise leave an
  unlocked bw serve behind.
- bw keeps its data in `~/.vaultwarden-agent/bw-data`, so a personal `bw` login is not affected.
  `vw exec --file` writes temp files to `~/.vaultwarden-agent/tmp` and deletes them when the command
  ends.
- Listing groups, which bw has no command for, goes straight to the Vaultwarden API with a token
  from the same API key.

## Rotate the API key

1. Log in to the web vault as the agent.
2. Settings > Security > Keys > Rotate API key, confirm with the master password.
3. `vw lock`, then store the new values on every machine: run `scripts\save-credentials.ps1` again
   on Windows (it also clears bw's old login), or edit `credentials.json` and delete
   `~/.vaultwarden-agent/bw-data` elsewhere.

Changing the master password works the same way: change it in the web vault, then store it again.

## Traps

- **Pinned to `@bitwarden/cli` 2026.7.0.** 2026.9.1 crashes on `bw unlock` against Vaultwarden
  1.37.3: it calls a key-migration endpoint Vaultwarden doesn't have (404), and the process dies.
  Test a newer bw against your server before bumping it.
- `SSO_ONLY=true` on the server blocks only the `password` grant. The API key grant
  (`client_credentials`) still works, and unlocking needs the master password as usual. API key
  logins skip 2FA, as on bitwarden.com.
- **bw is patched after install** (`scripts/patch-bw.mjs`, runs as `postinstall`). Unpatched, every
  `bw sync` logs in again with the API key (no refresh token with API-key logins), and Vaultwarden
  allows about 10 logins per minute and IP, then one per minute. The patch makes sync reuse the
  token until it nears expiry (~2 h). The script fails loudly if a new bw version changes that line.
  Without it the tool still works but waits out the limit (up to a minute per sync), and an
  unpatched bw serve dies of an unhandled rejection on a 429 unless started with
  `--unhandled-rejections=warn` (the guard does that).
- Vaultwarden replaces a collection's whole access list on every update. The tool always reads
  the current groups and members and sends both lists back complete. **`bw get org-collection`
  returns empty lists against Vaultwarden 1.37.3**, so the tool reads them from
  `GET /api/organizations/<org>/collections/details` instead. Don't edit collections with
  `bw edit org-collection` by hand.
- In the web vault the agent's role is "Custom"; Vaultwarden stores that as Manager (type 3). Tick
  none of the custom permissions: "edit/delete any collection" turns on access to every collection.
- Without `BITWARDENCLI_APPDATA_DIR`, every `bw` call creates its own data directory in your
  profile. The tool always sets it.
- Don't run `bw` by hand on `~/.vaultwarden-agent/bw-data` while the daemon runs; `vw lock` first.
- `bw serve` has no authentication of its own. It binds to 127.0.0.1 on a random port and blocks
  browser requests (Origin check), but any local process could talk to it while the vault is
  unlocked. The daemon's own port needs the token.
- On Windows `vw exec` runs `.cmd`/`.bat` commands through cmd.exe, where `%` in a secret placed in
  an argument would be expanded. Use `--env` or `--stdin` for those.
- The tool was built and is used daily on Windows against Vaultwarden. The unit tests also run on
  Linux; the live tests have only been run on Windows.

## Tests

```sh
npm test                    # unit tests, no vault needed: masking patterns, every tool reply,
                            # vw ls/exec/store/errors against a fake daemon (test/fakebw.js)
node test/vw-live.mjs       # vw against the real vault, with a personal test item
VW_TEST_AGENT_EMAIL=agent@example.com node test/live.mjs
                            # MCP tools against the real vault, in the collection "Agent"
                            # (VW_TEST_COLLECTION=<name> for another one)
```

The live tests name their items `agent-test ...` and delete them permanently at the end
(`test/purge.js`, with bw directly, after stopping the daemon).

## License

[AGPL-3.0](LICENSE)
