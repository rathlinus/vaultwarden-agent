import { ORG_NAME } from './config.js';
import {
  VaultError,
  accessFromFlags,
  applyUpdate,
  buildLogin,
  detail,
  mergeAccess,
  resolveByName,
  summarize,
} from './format.js';
import { describeTextField, hasPem, redact, redactText, secretName } from './redact.js';

// ---- comparing a secret found in the notes with the item's password and hidden fields ----
// Whitespace doesn't count, a PEM block compares by its body, and a base64 value also compares
// decoded (a hidden field "p8_base64" holds the .p8 file base64-encoded).
const squash = (s) => String(s).replace(/\s+/g, '');
function pemBody(s) {
  const m = /-----BEGIN [A-Z0-9 ]+-----([\s\S]*?)-----END/.exec(s);
  return m ? squash(m[1]) : null;
}
function decodeBase64(s) {
  const t = squash(s);
  if (t.length < 16 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(t)) return null;
  const d = Buffer.from(t, 'base64').toString('utf8');
  return d.includes('�') ? null : d;
}
function secretForms(v) {
  const out = new Set([squash(v)]);
  const add = (x) => x && x.length >= 8 && out.add(x);
  add(pemBody(v));
  const d = decodeBase64(v);
  if (d) {
    add(squash(d));
    add(pemBody(d));
  }
  return out;
}
export function sameSecret(a, b) {
  if (!a || !b) return false;
  const fb = secretForms(b);
  for (const x of secretForms(a)) if (x.length >= 4 && fb.has(x)) return true;
  return false;
}
// Where else in the item a secret is stored: 'password', 'totp_secret', 'ssh_key', 'field:NAME'.
export function alsoIn(item, value) {
  const where = [];
  if (sameSecret(value, item.login?.password)) where.push('password');
  if (sameSecret(value, item.login?.totp)) where.push('totp_secret');
  if (sameSecret(value, item.sshKey?.privateKey)) where.push('ssh_key');
  for (const f of item.fields || []) if (f.type === 1 && sameSecret(value, f.value)) where.push(`field:${f.name}`);
  return where;
}

// The shape of the notes as a whole, so a cleanup knows whether they are one file a program
// reads (move all of it) or text with a secret in it (move the secret). Never a value.
export function notesFormat(notes) {
  const t = String(notes ?? '').trim();
  if (!t) return 'empty';
  try {
    if (/^[{[]/.test(t)) {
      JSON.parse(t);
      return 'json';
    }
  } catch {}
  if (/^\[Interface\]/i.test(t)) return 'wireguard config';
  const pem = /^-----BEGIN ([A-Z0-9 ]+)-----[\s\S]*?-----END \1-----$/.exec(t);
  if (pem && !/-----BEGIN/.test(t.slice(11))) return 'one PEM block';
  if (/^[A-Za-z0-9+/=\s]+$/.test(t) && t.replace(/\s/g, '').length >= 40) return 'base64';
  return 'text';
}

// What a scan reports about one item: kinds, places and field names, never a value.
export function scanItem(item) {
  const notes = item.notes ? redact(item.notes) : null;
  const textFields = (item.fields || [])
    .filter((f) => f.type === 0 && f.value)
    .map((f) => {
      const shown = describeTextField(f.name, f.value);
      if (!shown.masked) return null;
      const reason = secretName(f.name) ? 'secret field name' : redact(f.value).masked.join(', ');
      return { name: f.name, reason, also_in: alsoIn(item, f.value) };
    })
    .filter(Boolean);
  if (!notes?.masked.length && !textFields.length) return null;
  return {
    id: item.id,
    name: item.name,
    revision_date: item.revisionDate,
    notes: notes?.masked.length
      ? {
          length: item.notes.length,
          format: notesFormat(item.notes),
          spans: notes.spans.map((s, index) => ({
            index,
            kind: s.kind,
            // the PEM type ("OPENSSH PRIVATE KEY", "CERTIFICATE") and a label ("Password") are not
            // secret and tell what the span is; both still go through the masking
            ...(s.kind === 'PEM block' ? { pem_type: /^-----BEGIN ([A-Z0-9 ]+)-----/.exec(s.value)?.[1] } : {}),
            ...(s.label ? { label: redactText(s.label).slice(0, 40) } : {}),
            length: s.value.length,
            also_in: alsoIn(item, s.value),
          })),
        }
      : null,
    text_fields: textFields,
  };
}

// Applies a cleanup to an item without returning any value.
//   notes: [{ index, action: 'drop' | 'move', field, pointer }] for spans from scanItem.
//     drop: the secret is also in `field` (or the password); move: it goes into a new hidden
//     field `field`. Either way the span is replaced by `pointer` in the notes.
//     move_all: the whole notes go into a new hidden field `field`, the notes become `pointer`.
//   hide_fields: names of text fields to turn into hidden fields.
export function cleanItem(item, { notes = [], hide_fields = [] } = {}) {
  const next = structuredClone(item);
  next.fields = [...(next.fields || [])];
  const whole = notes.find((n) => n.action === 'move_all');
  if (whole) {
    // the notes as a whole are one secret (a key file, a .conf): all of it into a hidden field
    if (notes.length > 1) throw new VaultError('move_all is the only notes step for an item.');
    if (!item.notes) throw new VaultError(`Item "${item.name}" has no notes.`);
    if (!/^[A-Za-z0-9_.-]+$/.test(whole.field || '')) throw new VaultError('move_all needs a field name of letters, digits, _ . -');
    if (next.fields.some((f) => f.name === whole.field)) throw new VaultError(`Item "${item.name}" already has a field "${whole.field}". Nothing changed.`);
    if (!whole.pointer) throw new VaultError('move_all needs a pointer text.');
    next.fields.push({ name: whole.field, value: item.notes, type: 1, linkedId: null });
    next.notes = whole.pointer;
  } else if (notes.length) {
    const { spans } = redact(item.notes);
    let text = String(item.notes).replace(/\r\n?/g, '\n');
    for (const step of notes) {
      const span = spans[step.index];
      if (!span) throw new VaultError(`Item "${item.name}" has no secret #${step.index} in its notes (scan again).`);
      if (!step.pointer) throw new VaultError('Each notes step needs a pointer text.');
      if (step.action === 'drop') {
        const where = alsoIn(item, span.value);
        if (!where.includes(step.field)) throw new VaultError(`Secret #${step.index} of "${item.name}" is not in ${step.field} (it is in: ${where.join(', ') || 'nothing else'}). Nothing changed.`);
      } else if (step.action === 'move') {
        if (!/^[A-Za-z0-9_.-]+$/.test(step.field || '')) throw new VaultError('move needs a field name of letters, digits, _ . -');
        if (next.fields.some((f) => f.name === step.field)) throw new VaultError(`Item "${item.name}" already has a field "${step.field}". Nothing changed.`);
        next.fields.push({ name: step.field, value: span.value, type: 1, linkedId: null });
      } else throw new VaultError(`Unknown action "${step.action}".`);
      const at = text.indexOf(span.value);
      if (at < 0) throw new VaultError(`Secret #${step.index} of "${item.name}" could not be located in the notes. Nothing changed.`);
      text = text.slice(0, at) + step.pointer + text.slice(at + span.value.length);
    }
    next.notes = text.replace(/\n{3,}/g, '\n\n').trim() || null;
  }
  for (const name of hide_fields) {
    const f = next.fields.find((x) => x.name === name);
    if (!f) throw new VaultError(`Item "${item.name}" has no field "${name}".`);
    if (f.type === 0) next.fields[next.fields.indexOf(f)] = { ...f, type: 1 };
  }
  return next;
}

// Added to the reply when notes that are being stored look like they hold a secret.
function notesWarning(notes) {
  const kinds = notes ? redact(notes).masked : [];
  if (!kinds.length) return undefined;
  return `The new notes look like they hold a secret (${kinds.join(', ')}). Notes are shown masked in every reply, but secrets belong in a hidden field (fields: [{ name, value, hidden: true }]) or the password, with a pointer in the notes.`;
}

const MEMBER_TYPES = { 0: 'owner', 1: 'admin', 2: 'user', 3: 'manager', 4: 'custom' };
const MEMBER_STATUS = { '-1': 'revoked', 0: 'invited', 1: 'accepted', 2: 'confirmed' };
const SYNC_MAX_AGE_MS = 30000;

export class Vault {
  constructor(bw) {
    this.bw = bw;
    this.lastSync = 0;
  }

  async sync() {
    for (let attempt = 0; ; attempt++) {
      try {
        await this.bw.sync();
        break;
      } catch (e) {
        if (!/rate-limiting/.test(e.message) || attempt >= 4) throw e;
        await new Promise((r) => setTimeout(r, 15000));
      }
    }
    this.lastSync = Date.now();
  }

  // Every call syncs first unless the last sync is younger than 30 s, and every write syncs
  // afterwards (bw doesn't add items it created in the organization to its local copy otherwise).
  // Each sync after a change makes bw log in again with the API key, and Vaultwarden allows about
  // 10 logins per minute and IP, so a sync that hits the limit waits and retries.
  async fresh() {
    await this.bw.ensure();
    if (Date.now() - this.lastSync > SYNC_MAX_AGE_MS) await this.sync();
  }

  async org() {
    const orgs = await this.bw.call('GET', '/list/object/organizations');
    const named = orgs.filter((o) => o.name === ORG_NAME);
    const org = named.length === 1 ? named[0] : orgs.length === 1 ? orgs[0] : null;
    if (!org) {
      if (!orgs.length)
        throw new VaultError('The agent account is not a confirmed member of any organization yet. An owner has to invite the agent account and confirm it in the web vault (Admin console > Members > Confirm).');
      throw new VaultError(`The agent is in several organizations (${orgs.map((o) => o.name).join(', ')})${ORG_NAME ? ` and none is named "${ORG_NAME}"` : ''}. Set VW_AGENT_ORG to the name of the one to use.`);
    }
    if (org.status !== 2) throw new VaultError(`The agent's membership in "${org.name}" is not confirmed yet. An owner has to click Confirm in the web vault.`);
    return org;
  }

  async collections() {
    const org = await this.org();
    const cols = await this.bw.call('GET', '/list/object/collections', { query: { organizationid: org.id } });
    return { org, cols: cols.map((c) => ({ id: c.id, name: c.name })) };
  }

  async collectionNames() {
    try {
      const { cols } = await this.collections();
      return new Map(cols.map((c) => [c.id, c.name]));
    } catch {
      return new Map();
    }
  }

  async resolveCollections(wanted) {
    const { org, cols } = await this.collections();
    return { org, ids: resolveByName('Collection', wanted, cols).map((c) => c.id) };
  }

  // bw updates its local copy a moment after a sync, so an item created or moved just before can be
  // missing: on "not found" wait, sync once more and look again before giving up.
  async item(id) {
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.bw.call('GET', `/object/item/${encodeURIComponent(id)}`);
      } catch (e) {
        if (!/not found/i.test(e.message)) throw e;
        if (attempt >= 1) throw new VaultError(`No item with id ${id}, or the agent has no access to it.`);
        await new Promise((r) => setTimeout(r, 1000));
        await this.sync();
      }
    }
  }

  // All items, synced once more if `wanted` (names or ids) aren't all there yet.
  async items(wanted = []) {
    let items = await this.bw.call('GET', '/list/object/items');
    const missing = () => wanted.some((w) => !items.some((i) => i.id === w || i.name.toLowerCase() === String(w).toLowerCase()));
    if (wanted.length && missing()) {
      await new Promise((r) => setTimeout(r, 1000));
      await this.sync();
      items = await this.bw.call('GET', '/list/object/items');
    }
    return items;
  }

  // ---- items ----

  async search({ query, collection, url, deleted = false }) {
    await this.fresh();
    await this.org(); // an empty list must not hide that the agent isn't in the organization
    let collectionid;
    if (collection) collectionid = (await this.resolveCollections([collection])).ids[0];
    const items = await this.bw.call('GET', '/list/object/items', {
      query: { search: query, collectionid, url, trash: deleted ? 'true' : undefined },
    });
    const names = await this.collectionNames();
    return items.map((i) => summarize(i, names));
  }

  async get(id) {
    await this.fresh();
    return detail(await this.item(id), await this.collectionNames());
  }

  // The one deliberate way to put a secret into the conversation. Every reply says in `revealed`
  // what it holds. Notes that hold a PEM block (a private key) are refused unless the caller sets
  // includePem, so a key never comes along with a look at the notes.
  async reveal(id, what, fieldName, includePem = false) {
    await this.fresh();
    const item = await this.item(id);
    const login = item.login || {};
    const revealed = (part) => `${part} of "${item.name}"`;
    switch (what) {
      case 'password':
        if (!login.password) throw new VaultError(`Item "${item.name}" has no password.`);
        return { revealed: revealed('password'), name: item.name, username: login.username ?? null, password: login.password };
      case 'password_history':
        return { revealed: revealed('password history'), name: item.name, password_history: (item.passwordHistory || []).map((h) => ({ password: h.password, last_used: h.lastUsedDate })) };
      case 'totp_secret':
        if (!login.totp) throw new VaultError(`Item "${item.name}" has no TOTP secret.`);
        return { revealed: revealed('TOTP secret'), name: item.name, totp_secret: login.totp };
      case 'totp_code': {
        if (!login.totp) throw new VaultError(`Item "${item.name}" has no TOTP secret.`);
        const r = await this.bw.call('GET', `/object/totp/${encodeURIComponent(id)}`);
        return { revealed: revealed('current TOTP code'), name: item.name, totp_code: r.data, valid_for_seconds: 30 - (Math.floor(Date.now() / 1000) % 30) };
      }
      case 'field': {
        const f = (item.fields || []).find((x) => x.name === fieldName);
        if (!f) throw new VaultError(`Item "${item.name}" has no custom field "${fieldName}". Fields: ${(item.fields || []).map((x) => x.name).join(', ') || '(none)'}.`);
        return { revealed: revealed(`custom field "${f.name}"`), name: item.name, field: f.name, value: f.value };
      }
      case 'notes': {
        if (!item.notes) throw new VaultError(`Item "${item.name}" has no notes.`);
        if (hasPem(item.notes) && !includePem)
          throw new VaultError(
            `The notes of "${item.name}" hold a PEM block (a key or certificate), so they are not revealed. Use them without seeing them: vw exec --file k="vault://${item.name}/notes" -- <command using {{file:k}}>. If you really must read them, call vault_reveal again with what = notes and include_pem = true.`,
          );
        return { revealed: revealed('notes'), name: item.name, notes: item.notes };
      }
      default:
        throw new VaultError(`Unknown "what": ${what}.`);
    }
  }

  // Finds one item by id or exact name among everything the agent can see.
  findItem(items, wanted) {
    const byId = items.find((i) => i.id === wanted);
    if (byId) return byId;
    const hits = items.filter((i) => i.name.toLowerCase() === wanted.toLowerCase());
    if (hits.length === 1) return hits[0];
    if (hits.length > 1) throw new VaultError(`Item name "${wanted}" is ambiguous (${hits.map((h) => h.id).join(', ')}). Use the id.`);
    return null;
  }

  // refs: parsed references ({ ref, item, what }). Returns [{ ref, id, name, value }].
  async resolveRefs(refs) {
    await this.fresh();
    const items = await this.items(refs.map((r) => r.item));
    const out = [];
    for (const r of refs) {
      const item = this.findItem(items, r.item);
      if (!item) throw new VaultError(`No item "${r.item}" (by name or id) that the agent can see. Check with vault_search.`);
      const login = item.login || {};
      let value;
      if (r.what === 'password') value = login.password;
      else if (r.what === 'username') value = login.username;
      else if (r.what === 'totp_secret') value = login.totp;
      else if (r.what === 'totp') value = login.totp ? (await this.bw.call('GET', `/object/totp/${item.id}`)).data : null;
      else if (r.what === 'notes') value = item.notes;
      else if (r.what === 'uri') value = login.uris?.[0]?.uri;
      else {
        const name = r.what.slice('field:'.length);
        const f = (item.fields || []).find((x) => x.name === name);
        if (!f) throw new VaultError(`Item "${item.name}" has no custom field "${name}". Fields: ${(item.fields || []).map((x) => x.name).join(', ') || '(none)'}.`);
        value = f.value;
      }
      if (value == null || value === '') throw new VaultError(`Item "${item.name}" has no ${r.what}.`);
      out.push({ ref: r.ref, id: item.id, name: item.name, value: String(value) });
    }
    return out;
  }

  // Writes one value into an item without returning it.
  //   target: { item, what } as in a reference; create: { collections, username, urls } to create
  //   the login when no item with that name exists.
  async storeValue({ item: wanted, what, value, create, hidden }) {
    await this.fresh();
    const items = await this.items([wanted]);
    const item = this.findItem(items, wanted);
    if (hidden !== undefined && !what.startsWith('field:')) throw new VaultError('--visible/--hidden only apply to field:NAME.');
    const patch = {};
    if (what === 'password') patch.password = value;
    else if (what === 'username') patch.username = value;
    else if (what === 'totp_secret') patch.totp = value;
    else if (what === 'notes') patch.notes = value;
    else if (what.startsWith('field:')) {
      const name = what.slice('field:'.length);
      const existing = (item?.fields || []).find((f) => f.name === name);
      patch.fields = [{ name, value, hidden: hidden ?? (existing ? existing.type === 1 : true) }];
    }
    else throw new VaultError(`Can't store into "${what}". Use password, username, totp_secret, notes or field:NAME.`);

    if (!item) {
      if (!create) throw new VaultError(`No item "${wanted}". Pass --create with --collection to make a new login.`);
      const r = await this.createLogin({
        name: wanted,
        username: create.username ?? patch.username,
        password: patch.password,
        totp: patch.totp,
        notes: patch.notes,
        fields: patch.fields,
        urls: (create.urls || []).map((uri) => ({ uri })),
        collections: create.collections,
      });
      return { created: r.created, stored: what, notes_warning: r.notes_warning };
    }
    const r = await this.update(item.id, patch);
    return { updated: { id: r.updated.id, name: r.updated.name, collections: r.updated.collections }, stored: what, notes_warning: r.notes_warning };
  }

  // Every item the agent can see whose notes or text fields hold something secret-looking, by
  // name, field and kind only (scripts/notes-cleanup.mjs).
  async scanSecrets() {
    await this.fresh();
    const items = await this.bw.call('GET', '/list/object/items');
    const names = await this.collectionNames();
    return items
      .map((i) => {
        const s = scanItem(i);
        return s && { ...s, collections: (i.collectionIds || []).map((c) => names.get(c) || c) };
      })
      .filter(Boolean);
  }

  // Applies a cleanup plan to one item (see cleanItem). expect.revision_date guards against an item
  // that changed since the scan. The reply is the item as vault_get shows it, masked.
  async cleanNotes({ id, revision_date, notes, hide_fields }) {
    await this.fresh();
    const current = await this.item(id);
    if (revision_date && current.revisionDate !== revision_date) throw new VaultError(`Item "${current.name}" changed since the scan. Scan again.`);
    const next = cleanItem(current, { notes, hide_fields });
    const saved = await this.bw.call('PUT', `/object/item/${encodeURIComponent(id)}`, { body: next });
    await this.sync();
    return { cleaned: detail(saved, await this.collectionNames()), still_flagged: scanItem(saved) };
  }

  async generate(opts) {
    const r = await this.bw.call('GET', '/generate', { query: generatorQuery(opts) });
    return r.data;
  }

  async createLogin(input) {
    await this.fresh();
    let organizationId = null;
    let collectionIds = [];
    if (input.collections?.length) {
      const r = await this.resolveCollections(input.collections);
      organizationId = r.org.id;
      collectionIds = r.ids;
    } else if (!input.personal) {
      throw new VaultError('Give at least one collection, so the people who need the login can see it. Use personal: true only for items nobody else should see.');
    }

    let password = input.password;
    if (!password && input.generate) password = await this.generate(input.generate);

    const body = buildLogin({ ...input, password, organizationId, collectionIds });
    const similar = (await this.bw.call('GET', '/list/object/items', { query: { search: input.name } })).filter(
      (i) => i.name.toLowerCase() === input.name.toLowerCase() && (i.login?.username ?? null) === (input.username ?? null),
    );

    const created = await this.bw.call('POST', '/object/item', { body });
    await this.sync();
    const out = { created: summarize(created, await this.collectionNames()) };
    if (!input.password && input.generate) out.password_generated = `${password.length} characters; use vault_reveal to read it`;
    if (similar.length) out.warning = `There was already an item with the same name and username: ${similar.map((s) => s.id).join(', ')}.`;
    const nw = notesWarning(input.notes);
    if (nw) out.notes_warning = nw;
    return out;
  }

  async update(id, patch) {
    await this.fresh();
    const current = await this.item(id);
    if (current.deletedDate) throw new VaultError(`Item "${current.name}" is in the trash. Restore it first (vault_restore).`);
    const p = { ...patch };
    if (p.generate && p.password === undefined) p.password = await this.generate(p.generate);
    const next = applyUpdate(current, p);
    const saved = await this.bw.call('PUT', `/object/item/${encodeURIComponent(id)}`, { body: next });
    await this.sync();
    const out = { updated: detail(saved, await this.collectionNames()) };
    if (patch.generate && patch.password === undefined) out.password_generated = `${p.password.length} characters; use vault_reveal to read it`;
    const nw = notesWarning(patch.notes);
    if (nw) out.notes_warning = nw;
    return out;
  }

  // mode: set (replace the item's collections), add, remove.
  async share(id, collections, mode = 'set') {
    await this.fresh();
    const item = await this.item(id);
    const { org, ids } = await this.resolveCollections(collections);
    if (!item.organizationId) {
      if (mode === 'remove') throw new VaultError('The item is personal; there is nothing to remove it from.');
      await this.bw.call('POST', `/move/${encodeURIComponent(id)}/${org.id}`, { body: ids });
    } else {
      const have = item.collectionIds || [];
      const target = mode === 'add' ? [...new Set([...have, ...ids])] : mode === 'remove' ? have.filter((c) => !ids.includes(c)) : ids;
      if (!target.length) throw new VaultError('An organization item needs at least one collection.');
      await this.bw.call('PUT', `/object/item-collections/${encodeURIComponent(id)}`, { query: { organizationid: org.id }, body: target });
    }
    await this.sync();
    return { shared: summarize(await this.item(id), await this.collectionNames()) };
  }

  async delete(id) {
    await this.fresh();
    const item = await this.item(id);
    await this.bw.call('DELETE', `/object/item/${encodeURIComponent(id)}`);
    await this.sync();
    return { moved_to_trash: { id, name: item.name }, note: 'Restore with vault_restore. Items in the trash are purged after 30 days.' };
  }

  async restore(id) {
    await this.bw.call('POST', `/restore/item/${encodeURIComponent(id)}`);
    await this.sync();
    return { restored: summarize(await this.item(id), await this.collectionNames()) };
  }

  // ---- members, groups, collections ----

  async members(org) {
    const list = await this.bw.call('GET', '/list/object/org-members', { query: { organizationid: org.id } });
    return list.map((m) => ({ id: m.id, name: m.name, email: m.email, role: MEMBER_TYPES[m.type] ?? m.type, status: MEMBER_STATUS[m.status] ?? m.status }));
  }

  async groups(org) {
    const r = await this.bw.api('GET', `/organizations/${org.id}/groups`);
    return (r.data || r).map((g) => ({ id: g.id, name: g.name }));
  }

  async membersAndGroups() {
    await this.fresh();
    const org = await this.org();
    const [members, groups] = await Promise.all([this.members(org), this.groups(org)]);
    return { organization: { id: org.id, name: org.name }, members, groups };
  }

  // Access lists straight from the Vaultwarden API. `bw get org-collection` returns empty group and
  // member lists against Vaultwarden 1.37, and merging changes into those would wipe everyone's
  // access. Returns Map id -> { groups, users, externalId, manage }.
  async accessDetails(org) {
    const r = await this.bw.api('GET', `/organizations/${org.id}/collections/details`);
    return new Map((r.data || []).map((c) => [c.id, { groups: c.groups || [], users: c.users || [], externalId: c.externalId ?? null, manage: !!c.manage }]));
  }

  async collectionAccess(org, col) {
    const d = (await this.accessDetails(org)).get(col.id);
    if (!d?.manage) throw new VaultError(`The agent can't manage collection "${col.name}" (it needs "Can manage" on it).`);
    return { id: col.id, name: col.name, ...d };
  }

  describeAccess(col, members, groups) {
    const mName = new Map(members.map((m) => [m.id, m.name || m.email]));
    const gName = new Map(groups.map((g) => [g.id, g.name]));
    return {
      id: col.id,
      name: col.name,
      groups: (col.groups || []).map((g) => ({ id: g.id, name: gName.get(g.id) || g.id, access: accessFromFlags(g) })),
      members: (col.users || []).map((u) => ({ id: u.id, name: mName.get(u.id) || u.id, access: accessFromFlags(u) })),
    };
  }

  async listCollections() {
    await this.fresh();
    const { org, cols } = await this.collections();
    const [members, groups, details] = await Promise.all([this.members(org), this.groups(org).catch(() => []), this.accessDetails(org)]);
    const out = cols.map((c) => {
      const d = details.get(c.id);
      if (!d?.manage) return { id: c.id, name: c.name, access: 'not visible (the agent does not manage this collection)' };
      return this.describeAccess({ id: c.id, name: c.name, ...d }, members, groups);
    });
    return { organization: { id: org.id, name: org.name }, collections: out };
  }

  async accessChanges(org, groupChanges = [], memberChanges = []) {
    const [members, groups] = await Promise.all([this.members(org), this.groups(org)]);
    // over the daemon's JSON RPC a missing argument arrives as null, which defaults don't catch
    const g = (groupChanges || []).map((c) => ({ id: resolveByName('Group', [c.group], groups)[0].id, access: c.access }));
    const m = (memberChanges || []).map((c) => ({
      id: resolveByName('Member', [c.member], members, (x) => `${x.name || '?'} <${x.email}>`)[0].id,
      access: c.access,
    }));
    return { g, m, members, groups };
  }

  async createCollection(name, groupChanges, memberChanges) {
    await this.fresh();
    const org = await this.org();
    const { g, m, members, groups } = await this.accessChanges(org, groupChanges, memberChanges);
    let col;
    try {
      col = await this.bw.call('POST', '/object/org-collection', {
        query: { organizationid: org.id },
        body: { organizationId: org.id, name, externalId: null, groups: mergeAccess([], g), users: mergeAccess([], m) },
      });
    } catch (e) {
      if (/permission/i.test(e.message))
        throw new VaultError('The agent may not create collections (its role only manages the collections it was given). Ask an owner to create it and give the agent "Can manage".');
      throw e;
    }
    await this.sync();
    const d = (await this.accessDetails(org)).get(col.id) || { groups: [], users: [] };
    return { created: this.describeAccess({ id: col.id, name, ...d }, members, groups) };
  }

  // Changes name and/or access. Reads the current access first and sends both lists back complete,
  // because Vaultwarden drops every entry that is missing from the update.
  async updateCollection(collection, { name, groupChanges = [], memberChanges = [] }) {
    await this.fresh();
    const { org, cols } = await this.collections();
    const col = resolveByName('Collection', [collection], cols)[0];
    const current = await this.collectionAccess(org, col);
    const { g, m, members, groups } = await this.accessChanges(org, groupChanges, memberChanges);
    const body = {
      organizationId: org.id,
      name: name ?? current.name,
      externalId: current.externalId ?? null,
      groups: mergeAccess(current.groups || [], g),
      users: mergeAccess(current.users || [], m),
    };
    await this.bw.call('PUT', `/object/org-collection/${col.id}`, { query: { organizationid: org.id }, body });
    await this.sync();
    const after = (await this.accessDetails(org)).get(col.id) || { groups: [], users: [] };
    return { updated: this.describeAccess({ id: col.id, name: name ?? col.name, ...after }, members, groups) };
  }
}

export function generatorQuery(o = {}) {
  if (o.type === 'passphrase') {
    return {
      passphrase: 'true',
      words: o.words ?? 5,
      separator: o.separator ?? '-',
      capitalize: o.capitalize ? 'true' : undefined,
      includeNumber: o.include_number ? 'true' : undefined,
    };
  }
  const q = { length: o.length ?? 24 };
  const sets = { uppercase: o.uppercase ?? true, lowercase: o.lowercase ?? true, number: o.numbers ?? true, special: o.special ?? true };
  if (!Object.values(sets).some(Boolean)) throw new VaultError('A password needs at least one character set.');
  for (const [k, v] of Object.entries(sets)) if (v) q[k] = 'true';
  return q;
}
