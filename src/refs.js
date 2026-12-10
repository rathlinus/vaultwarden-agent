// Secret references and output masking. Pure, unit tested in test/refs.test.js.
//
// A reference names an item and a part of it:
//   vault://<item>/<what>      item = id or exact name (case-insensitive)
//   what = password | username | totp | totp_secret | notes | uri | field:<name>
// In templates, arguments and env values references are written as {{vault://<item>/<what>}};
// a value that is nothing but a reference may leave out the braces.
import { VaultError } from './format.js';

export const WHATS = ['password', 'username', 'totp', 'totp_secret', 'notes', 'uri'];
const PLACEHOLDER = /\{\{\s*(vault:\/\/[^{}]+?)\s*\}\}/g;
const FILE_PLACEHOLDER = /\{\{\s*file:([A-Za-z0-9_.-]+)\s*\}\}/g;

export function parseRef(ref) {
  const m = /^vault:\/\/(.+)\/([^/]+)$/.exec(String(ref).trim());
  if (!m) throw new VaultError(`"${ref}" is not a vault reference. Write vault://<item name or id>/<${WHATS.join('|')}|field:NAME>.`);
  const [, item, what] = m;
  if (!WHATS.includes(what) && !/^field:.+/.test(what)) throw new VaultError(`Unknown part "${what}" in ${ref}. Use ${WHATS.join(', ')} or field:NAME.`);
  return { ref: `vault://${item.trim()}/${what}`, item: item.trim(), what };
}

function isBareRef(s) {
  return /^vault:\/\//.test(s.trim()) && !s.includes('{{');
}

// All references in a text, as normalized ref strings. A bare "vault://..." text counts as one.
export function findRefs(text) {
  const s = String(text);
  if (isBareRef(s)) return [parseRef(s).ref];
  return [...s.matchAll(PLACEHOLDER)].map((m) => parseRef(m[1]).ref);
}

// Replaces references (and {{file:NAME}}) with values. values: Map ref -> string.
export function substitute(text, values, files = new Map()) {
  const s = String(text);
  if (isBareRef(s)) return values.get(parseRef(s).ref);
  return s
    .replace(PLACEHOLDER, (_, r) => values.get(parseRef(r).ref))
    .replace(FILE_PLACEHOLDER, (_, name) => {
      if (!files.has(name)) throw new VaultError(`{{file:${name}}} is used but no --file ${name}=... was given.`);
      return files.get(name);
    });
}

/// The forms a secret can take in output: as is, base64 (e.g. in a basic-auth header),
// URL-encoded and JSON-escaped (quotes, backslashes, non-ASCII), with CRLF line ends, and for a
// multi-line secret (a key) each of its lines and its lines joined. A secret that is base64 of a
// text (a hidden field holding a .p8 file base64-encoded) also counts decoded. Each as a latin1
// string of its UTF-8 bytes, so masking works on raw bytes.
function decodedText(s) {
  const t = s.replace(/\s+/g, '');
  if (t.length < 16 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(t)) return null;
  const d = Buffer.from(t, 'base64').toString('utf8');
  // only real text: no replacement characters and no control bytes besides line ends and tabs
  return /[�\u0000-\u0008\u000e-\u001f]/.test(d) ? null : d;
}

export function secretForms(secrets) {
  const out = new Set();
  const add = (v, min = 4) => {
    if (typeof v === 'string' && v.length >= min) out.add(Buffer.from(v, 'utf8').toString('latin1'));
  };
  const addAll = (s) => {
    const variants = new Set([s]);
    if (/\n/.test(s)) {
      variants.add(s.replace(/\r?\n/g, '\r\n'));
      variants.add(s.replace(/\r\n/g, '\n'));
    }
    for (const v of variants) {
      const b64 = Buffer.from(v).toString('base64');
      const json = JSON.stringify(v).slice(1, -1);
      const jsonAscii = json.replace(/[\u007f-￿]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
      for (const f of [v, b64, b64.replace(/=+$/, ''), encodeURIComponent(v), json, jsonAscii]) add(f);
    }
    const lines = s.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length > 1) {
      // every line of a key, however short the last one is, and the body joined into one line
      for (const line of lines) add(line);
      add(lines.filter((l) => !/^-----(BEGIN|END) /.test(l)).join(''), 12);
    }
  };
  for (const s of secrets) {
    if (typeof s !== 'string' || s.length < 4) continue;
    addAll(s);
    const d = decodedText(s);
    if (d && d.trim().length >= 8) addAll(d.trim());
  }
  return [...out].sort((a, b) => b.length - a.length);
}

// Output lines between "-----BEGIN ... PRIVATE KEY-----" and the matching END line are masked
// whether or not the key is one of the secrets of this call: a command that prints a private key
// it read from elsewhere (a file, a server) still doesn't put it into the conversation.
const PRIVATE_BEGIN = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----/;
const PRIVATE_END = /-----END [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----/;

// Masks a byte stream chunk by chunk. Holds back the last (longest secret - 1) bytes, so a secret
// split across two chunks is still caught. Inside a private key block whole lines are held until
// they end and come out as ***.
export class Masker {
  constructor(secrets, replacement = '***') {
    this.forms = secretForms(secrets);
    this.keep = Math.max(0, ...this.forms.map((f) => f.length), 1) - 1;
    this.replacement = replacement;
    this.pending = '';
    this.line = ''; // the current output line so far, to spot a BEGIN line
    this.inKey = false;
    this.keyLine = ''; // inside a key block: the line being collected
  }

  apply(s) {
    for (const f of this.forms) s = s.split(f).join(this.replacement);
    return s;
  }

  // Runs released text through the private key filter.
  filter(s, final = false) {
    let out = '';
    for (const ch of s) {
      if (this.inKey) {
        if (ch !== '\n') {
          this.keyLine += ch;
          continue;
        }
        if (PRIVATE_END.test(this.keyLine)) {
          out += this.keyLine.replace(/^(.*?)(-----END)/, (m, before, end) => (before.trim() ? `${this.replacement}${end}` : before + end)) + '\n';
          this.inKey = false;
        } else out += this.keyLine.replace(/[^\s].*?(\r?)$/, `${this.replacement}$1`) + '\n';
        this.keyLine = '';
        continue;
      }
      out += ch;
      if (ch === '\n') {
        if (PRIVATE_BEGIN.test(this.line) && !PRIVATE_END.test(this.line)) this.inKey = true;
        this.line = '';
      } else this.line += ch;
    }
    if (final) {
      if (this.inKey && this.keyLine) out += PRIVATE_END.test(this.keyLine) ? this.keyLine : this.replacement;
      this.keyLine = '';
      this.line = '';
      this.inKey = false;
    }
    return out;
  }

  push(chunk) {
    const s = this.apply(this.pending + Buffer.from(chunk).toString('latin1'));
    const cut = Math.max(0, s.length - this.keep);
    this.pending = s.slice(cut);
    return Buffer.from(this.filter(s.slice(0, cut)), 'latin1');
  }

  end() {
    const s = this.apply(this.pending);
    this.pending = '';
    return Buffer.from(this.filter(s, true), 'latin1');
  }
}
