// Masks secret-looking content in free text (item notes, custom text fields, error messages) before
// it goes into a reply. Pure, unit tested in test/redact.test.js.
//
// Notes are treated as possibly secret: people paste keys, tokens and "Password: ..." lines into
// them. Replies show notes only through redact(), and the agent reads the raw value only through a
// `vw` reference (handed to a program, masked in its output) or vault_reveal.
//
// When in doubt this masks: a masked public key or a masked long URL path costs a vault_reveal, an
// unmasked private key in a conversation costs a rotation.

export const MASK = '[masked]';

// Words that make "<label>: value" or "<label> = value" a secret. Long ones count anywhere in the
// label, in any case (DB_PASSWORD, Adminpasswort, client_secret). Short ones need a word start or a
// camelCase start and no lowercase letter after them (apiKey, "SSH key", PIN, API_KEY), so
// "Keycloak:", "Author:" or "Spinner =" stay readable.
const LONG_WORDS = 'passwor[dt]|passwd|kennwort|secret|geheim|token|credential|private[ _-]?key|api[ _-]?key|apikey|access[ _-]?key|recovery[ _-]?code|backup[ _-]?code|passphrase|seed';
const SHORT_WORDS = ['key', 'keys', 'pin', 'pwd', 'pw', 'pass', 'auth', 'otp', 'totp', 'cookie', 'session', 'bearer', 'signature', 'sig'];
const cap = (w) => w[0].toUpperCase() + w.slice(1);
const LONG_RE = new RegExp(LONG_WORDS, 'i');
const SHORT_RE = new RegExp(
  `(?:(?<![A-Za-z])(?:${SHORT_WORDS.flatMap((w) => [w, cap(w), w.toUpperCase()]).join('|')})|(?<=[a-z])(?:${SHORT_WORDS.map(cap).join('|')}))(?![a-z])`,
);
function secretLabel(label) {
  return LONG_RE.test(label) || SHORT_RE.test(label);
}
// The same test for a custom field's name: a text field called "api_token" or "PIN" is a secret.
// Names that describe something public even though they contain "key" or "token": a public key,
// a fingerprint, a key's id, an endpoint URL, a "used for" note. Such fields are not masked by
// name; their values still go through the patterns, and a public key field still masks a private
// key pasted into it.
const PUBLIC_NAME = /public|pubkey|fingerprint/i;
const INFO_NAME = /(?:^|[^A-Za-z])id$|[a-z]Id$|key[\s_-]?id|endpoint|url$|uri$|used[\s_-]?for|verwendung|purpose|description|hint/i;
export function secretName(name) {
  const n = String(name ?? '');
  return !PUBLIC_NAME.test(n) && !INFO_NAME.test(n) && secretLabel(n);
}
export function publicName(name) {
  return PUBLIC_NAME.test(String(name ?? ''));
}

const RULES = [
  // PEM blocks of every kind (keys, certificates, CSRs, PGP), also when the END line is missing.
  {
    kind: 'PEM block',
    re: /-----BEGIN ([A-Z0-9 ]+)-----[\s\S]*?(?:-----END \1-----|-----END [A-Z0-9 ]+-----|$(?![\s\S]))/g,
    sub: (m, type) => `-----BEGIN ${type}----- ${MASK} -----END ${type}-----`,
  },
  // PuTTY private key files
  { kind: 'PuTTY private key', re: /PuTTY-User-Key-File-\d+:[\s\S]*?(?:Private-MAC: *[0-9a-fA-F]+|$(?![\s\S]))/g },
  // JSON Web Tokens: header.payload.signature, header and payload are base64url JSON ("eyJ")
  { kind: 'JWT', re: /\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/g },
  // tokens with a known prefix
  {
    kind: 'API token',
    re: /\b(?:xox[abposr]-[A-Za-z0-9-]{8,}|xapp-[A-Za-z0-9-]{8,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|sk_(?:live|test)_[A-Za-z0-9]{10,}|rk_(?:live|test)_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|npm_[A-Za-z0-9]{30,}|hf_[A-Za-z0-9]{30,})/g,
  },
  // credentials in a URL: scheme://user:password@host keeps scheme, user and host. The password
  // runs to the last '@' of the word, so an unencoded '@' or '/' in it is masked too.
  { kind: 'URL credentials', re: /\b([a-z][a-z0-9+.-]*:\/\/)([^\s/@:]*):(\S+)@/gi, sub: (m, scheme, user) => `${scheme}${user}:${MASK}@`, secret: (m, scheme, user, pw) => pw },
  // secrets in a URL query: ?token=..., &secret=..., &api_key=..., otpauth://...?secret=...
  {
    kind: 'URL secret parameter',
    re: /([?&;](?:[A-Za-z0-9_.-]*?)(?:token|secret|password|passwd|pwd|key|sig|signature|auth|code|session)(?:[A-Za-z0-9_.-]*)=)[^&\s#"'<>]+/gi,
    sub: (m, head) => `${head}${MASK}`,
    secret: (m, head) => m.slice(head.length),
  },
];

// Long encoded runs: 40+ characters of hex, or base64/base64url whose longest '/'-free stretch is
// 24+ characters and mixes in a digit or both cases (so long file paths and kebab-case names stay).
const RUN_RE = /[A-Za-z0-9+/=_-]{40,}/g;
const HEX_RE = /^[0-9a-fA-F]{40,}$/;
function secretRun(run) {
  if (HEX_RE.test(run.replace(/^[^0-9a-fA-F]+|[^0-9a-fA-F]+$/g, ''))) return true;
  const longest = run.split('/').reduce((a, b) => (b.length > a.length ? b : a), '');
  if (longest.length < 24) return false;
  return /\d/.test(longest) || (/[a-z]/.test(longest) && /[A-Z]/.test(longest));
}
// base32 (TOTP secrets, recovery keys) of 26+ characters with a digit in it
const BASE32_RE = /\b[A-Z2-7]{26,}={0,6}(?![A-Za-z0-9])/g;

// "<label>: value" / "<label> = value". Every ':' (not a URL's "://") and '=' on a line is a
// candidate; its label is the text before it back to the previous separator, comma, quote or
// bracket, at most 60 characters. The first label that names a secret masks the rest of the line.
// A label with nothing after it masks the lines below it up to the next blank line
// ("Recovery codes:\n abcd-efgh\n ...").
const SEP_RE = /:(?!\/\/)|=/g;

function labelledValueStart(line) {
  SEP_RE.lastIndex = 0;
  let prev = 0;
  let m;
  while ((m = SEP_RE.exec(line))) {
    // a quoted key ("password": ...) counts by what is inside the quotes
    const label = line.slice(prev, m.index).replace(/["'`\s]+$/, '').split(/[,;"'`(){}[\]<>]/).pop();
    if (label.trim() && label.length <= 60 && secretLabel(label)) return [m.index + 1, label.trim()];
    prev = m.index + 1;
  }
  return [-1, null];
}

function maskLabelled(text, found, spans) {
  const lines = text.split('\n');
  let block = false;
  let blockLabel = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (block) {
      if (!line.trim()) block = false;
      else if (!(line.includes('-----BEGIN') && line.includes(MASK)) && line.trim() !== MASK) {
        spans.push({ kind: 'labelled secret', label: blockLabel, value: line.trim() });
        lines[i] = line.replace(/\S.*$/, MASK);
        found.add('labelled secret');
      }
      continue;
    }
    const [at, label] = labelledValueStart(line);
    if (at < 0) continue;
    const v = line.slice(at).trim();
    if (!v) {
      block = true;
      blockLabel = label;
    }
    else if (v !== MASK && !/^-----BEGIN [A-Z0-9 ]+----- \[masked\]/.test(v)) {
      if (!v.includes(MASK)) spans.push({ kind: 'labelled secret', label, value: v });
      lines[i] = `${line.slice(0, at)}${line.slice(at).match(/^\s*/)[0]}${MASK}`;
      found.add('labelled secret');
    }
  }
  return lines.join('\n');
}

// Returns { text, masked, spans }: the text with secrets replaced by [masked], the kinds of
// secrets found (empty: none) and the original secret parts [{ kind, value }]. spans never leave
// the daemon; they let a cleanup compare a secret in the notes with the item's hidden fields.
// labels: false skips the "<label>: value" rule, for JSON replies whose keys ("has_password")
// would trip it.
export function redact(input, { labels = true } = {}) {
  if (input == null) return { text: input, masked: [], spans: [] };
  let text = String(input).replace(/\r\n?/g, '\n');
  const found = new Set();
  const spans = [];
  for (const { kind, re, sub, secret } of RULES) {
    text = text.replace(re, (...a) => {
      found.add(kind);
      spans.push({ kind, value: secret ? secret(...a) : a[0] });
      return sub ? sub(...a) : MASK;
    });
  }
  text = text.replace(RUN_RE, (run) => {
    if (!secretRun(run)) return run;
    found.add('long encoded string');
    spans.push({ kind: 'long encoded string', value: run });
    return MASK;
  });
  text = text.replace(BASE32_RE, (run) => {
    if (!/[2-7]/.test(run)) return run;
    found.add('base32 secret');
    spans.push({ kind: 'base32 secret', value: run });
    return MASK;
  });
  if (labels) text = maskLabelled(text, found, spans);
  return { text, masked: [...found], spans };
}

// Masks a message (errors, log lines) and returns only the text.
export function redactText(input, opts) {
  return redact(input, opts).text;
}

const HAS_PEM = /-----BEGIN [A-Z0-9 ]+-----/;
export function hasPem(text) {
  return HAS_PEM.test(String(text ?? ''));
}

// How an item's notes appear in any reply: never the raw text. null when there are none.
export function describeNotes(notes, itemRef) {
  if (notes == null || notes === '') return null;
  const { text, masked } = redact(notes);
  const out = { length: String(notes).length, text };
  if (masked.length) {
    out.masked = masked;
    out.hint = `Secret-looking parts of the notes are masked. Use them without seeing them: vw exec --file k="vault://${itemRef}/notes" -- <command using {{file:k}}>. Secrets belong in a hidden field or the password, not in the notes.`;
  }
  return out;
}

// A custom text field in a reply: masked as a whole when its name says it is a secret, otherwise
// with secret-looking parts masked.
export function describeTextField(name, value) {
  if (value == null || value === '') return { value };
  if (secretName(name)) return { value: MASK, masked: true, hint: 'The field name says this is a secret, so it is masked. Make it a hidden field; read it with vault_reveal or use it with vw.' };
  // a public key is long base64 by nature: only a private key block in it is masked
  if (publicName(name) && !/PRIVATE KEY/.test(value)) return { value };
  const { text, masked } = redact(value);
  return masked.length ? { value: text, masked: true, hint: 'Secret-looking parts are masked. Make it a hidden field; read it with vault_reveal or use it with vw.' } : { value };
}
