// Pure helpers: no I/O, so they are unit tested in test/format.test.js.
import { describeNotes, describeTextField, redactText } from './redact.js';

export class VaultError extends Error {}

// Replaces every known secret in a message with ***, then masks anything else that looks like a
// secret (keys, tokens, "password: ..." lines). Short strings are skipped so that masking doesn't
// shred ordinary words.
// opts go to redactText ({ labels: false } for JSON replies).
export function mask(text, secrets = [], opts) {
  let out = String(text ?? '');
  const sorted = secrets.filter((s) => typeof s === 'string' && s.length >= 4).sort((a, b) => b.length - a.length);
  for (const s of sorted) {
    out = out.split(s).join('***');
    // multi-line values (a key in the notes): each longer line on its own, in case it was reflowed
    for (const line of s.split(/\r?\n/)) if (line.trim().length >= 8) out = out.split(line.trim()).join('***');
  }
  return redactText(out, opts);
}

// Values in a tool call's arguments that may be secret, for masking error texts: passwords, TOTP,
// field values and notes.
export function argSecrets(args) {
  const out = [];
  const walk = (v, key) => {
    if (typeof v === 'string' && /password|totp|value|secret|notes/i.test(key || '')) out.push(v);
    else if (Array.isArray(v)) v.forEach((x) => walk(x, key));
    else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) walk(x, k);
  };
  walk(args);
  return out;
}

// ---- collection access levels (the web vault's names, snake_cased) ----

export const ACCESS_LEVELS = ['view', 'view_except_passwords', 'edit', 'edit_except_passwords', 'manage'];

export function accessFromFlags({ readOnly, hidePasswords, manage }) {
  if (manage) return 'manage';
  if (readOnly) return hidePasswords ? 'view_except_passwords' : 'view';
  return hidePasswords ? 'edit_except_passwords' : 'edit';
}

export function flagsFromAccess(level) {
  switch (level) {
    case 'manage':
      return { readOnly: false, hidePasswords: false, manage: true };
    case 'edit':
      return { readOnly: false, hidePasswords: false, manage: false };
    case 'edit_except_passwords':
      return { readOnly: false, hidePasswords: true, manage: false };
    case 'view':
      return { readOnly: true, hidePasswords: false, manage: false };
    case 'view_except_passwords':
      return { readOnly: true, hidePasswords: true, manage: false };
    default:
      throw new VaultError(`Unknown access level "${level}". Use one of: ${ACCESS_LEVELS.join(', ')}, none.`);
  }
}

// Applies changes [{ id, access }] to an access list [{ id, readOnly, hidePasswords, manage }].
// access "none" removes the entry. Entries not mentioned stay as they are, because Vaultwarden
// replaces a collection's whole access list on every update.
export function mergeAccess(current, changes) {
  const byId = new Map(current.map((e) => [e.id, { id: e.id, readOnly: !!e.readOnly, hidePasswords: !!e.hidePasswords, manage: !!e.manage }]));
  for (const { id, access } of changes) {
    if (access === 'none') byId.delete(id);
    else byId.set(id, { id, ...flagsFromAccess(access) });
  }
  return [...byId.values()];
}

// ---- URIs ----

const MATCH = { default: null, domain: 0, host: 1, starts_with: 2, exact: 3, regex: 4, never: 5 };
export const MATCH_NAMES = Object.keys(MATCH);
const MATCH_BY_NUM = Object.fromEntries(Object.entries(MATCH).map(([k, v]) => [String(v), k]));

export function toUri({ uri, match = 'default' }) {
  if (!(match in MATCH)) throw new VaultError(`Unknown URL match type "${match}". Use one of: ${MATCH_NAMES.join(', ')}.`);
  return { uri, match: MATCH[match] };
}

export function fromUri(u) {
  return { uri: u.uri, match: MATCH_BY_NUM[String(u.match)] ?? 'default' };
}

// ---- TOTP ----

// Accepts a base32 secret (spaces and lower case allowed) or an otpauth:// URI and returns what
// goes into login.totp: the URI unchanged, or the secret upper-cased without spaces.
export function normalizeTotp(value) {
  if (value == null || value === '') return null;
  const v = String(value).trim();
  if (/^otpauth:\/\//i.test(v)) {
    let secret;
    try {
      secret = new URL(v).searchParams.get('secret');
    } catch {
      throw new VaultError('The otpauth:// URI could not be parsed.');
    }
    if (!secret) throw new VaultError('The otpauth:// URI has no secret parameter.');
    return v;
  }
  if (/^steam:\/\//i.test(v)) return v;
  const s = v.replace(/[\s-]/g, '').toUpperCase().replace(/=+$/, '');
  if (!/^[A-Z2-7]+$/.test(s)) throw new VaultError('The TOTP secret is neither base32 nor an otpauth:// URI.');
  return s;
}

// ---- items ----

const FIELD_TYPES = ['text', 'hidden', 'boolean', 'linked'];
const ITEM_TYPES = { 1: 'login', 2: 'secure_note', 3: 'card', 4: 'identity', 5: 'ssh_key' };

export function toField({ name, value, hidden = false }) {
  if (typeof value === 'boolean') return { name, value: String(value), type: 2, linkedId: null };
  return { name, value: value == null ? null : String(value), type: hidden ? 1 : 0, linkedId: null };
}

// What agents see in search results: never a secret.
export function summarize(item, collectionNames = new Map()) {
  const login = item.login || {};
  return {
    id: item.id,
    name: item.name,
    type: ITEM_TYPES[item.type] || String(item.type),
    username: login.username ?? null,
    urls: (login.uris || []).map(fromUri).map((u) => ({ ...u, uri: redactText(u.uri) })),
    collections: (item.collectionIds || []).map((id) => collectionNames.get(id) || id),
    in_organization: !!item.organizationId,
    has_password: !!login.password,
    has_totp: !!login.totp,
    has_notes: !!item.notes,
    deleted: !!item.deletedDate,
    revision_date: item.revisionDate,
  };
}

// vault_get, and the replies of create and update: summary plus notes and custom fields. Notes
// never appear as they are: only their length and a copy with secret-looking parts masked
// (src/redact.js). Hidden field values are left out; text fields that look secret are masked.
export function detail(item, collectionNames = new Map()) {
  return {
    ...summarize(item, collectionNames),
    notes: describeNotes(item.notes, item.name),
    fields: (item.fields || []).map((f) => ({
      name: f.name,
      type: FIELD_TYPES[f.type] || String(f.type),
      ...(f.type === 0 ? describeTextField(f.name, f.value) : f.type === 2 ? { value: f.value } : {}),
    })),
    password_revision_date: item.login?.passwordRevisionDate ?? null,
    password_history_count: (item.passwordHistory || []).length,
    creation_date: item.creationDate,
  };
}

// Body for POST /object/item.
export function buildLogin({ name, username, password, totp, urls = [], notes, fields = [], organizationId = null, collectionIds = [] }) {
  return {
    type: 1,
    name,
    notes: notes ?? null,
    favorite: false,
    reprompt: 0,
    organizationId,
    collectionIds,
    folderId: null,
    fields: fields.map(toField),
    login: {
      username: username ?? null,
      password: password ?? null,
      totp: normalizeTotp(totp),
      uris: urls.map(toUri),
    },
  };
}

// Full body for PUT /object/item/{id}: the current item with the patch applied, so fields the
// caller didn't mention are sent back unchanged.
//   patch: { name, username, password, totp, urls (replace), add_urls, notes,
//            fields (set by name), remove_fields (names) }
// A value of null clears username/password/totp/notes.
export function applyUpdate(item, patch) {
  const next = structuredClone(item);
  next.login = next.login || { uris: [] };
  if (patch.name !== undefined) next.name = patch.name;
  if (patch.notes !== undefined) next.notes = patch.notes;
  if (patch.username !== undefined) next.login.username = patch.username;
  if (patch.password !== undefined) next.login.password = patch.password;
  if (patch.totp !== undefined) next.login.totp = normalizeTotp(patch.totp);
  if (patch.urls !== undefined) next.login.uris = patch.urls.map(toUri);
  if (patch.add_urls?.length) {
    const have = new Set((next.login.uris || []).map((u) => u.uri));
    next.login.uris = [...(next.login.uris || []), ...patch.add_urls.filter((u) => !have.has(u.uri)).map(toUri)];
  }
  if (patch.remove_fields?.length) {
    const drop = new Set(patch.remove_fields);
    next.fields = (next.fields || []).filter((f) => !drop.has(f.name));
  }
  if (patch.fields?.length) {
    const fields = [...(next.fields || [])];
    for (const f of patch.fields) {
      const i = fields.findIndex((x) => x.name === f.name);
      const nf = toField({ ...f, hidden: f.hidden ?? (i >= 0 && fields[i].type === 1) });
      if (i >= 0) fields[i] = nf;
      else fields.push(nf);
    }
    next.fields = fields;
  }
  return next;
}

// Resolves names or ids against [{ id, name }]. Case-insensitive exact name match; ambiguous or
// unknown names produce an error that lists what exists.
export function resolveByName(kind, wanted, list, label = (x) => x.name) {
  return wanted.map((w) => {
    const byId = list.find((x) => x.id === w);
    if (byId) return byId;
    const hits = list.filter((x) => [x.name, x.email].filter(Boolean).some((n) => n.toLowerCase() === String(w).toLowerCase()));
    if (hits.length === 1) return hits[0];
    const names = list.map(label).join(', ') || '(none)';
    if (hits.length > 1) throw new VaultError(`${kind} "${w}" is ambiguous. Use the id. Known: ${names}.`);
    throw new VaultError(`${kind} "${w}" not found. Known: ${names}.`);
  });
}
