// Finds and cleans secrets in item notes and text fields without showing any value.
//
//   node scripts/notes-cleanup.mjs scan [--json]   every flagged item: name, collections, what was
//                                                  found in the notes (kind, length, where else the
//                                                  same secret is stored) and flagged text fields
//   node scripts/notes-cleanup.mjs apply PLAN.json apply a plan, one entry per item:
//     { "id": "...", "revision_date": "<from the scan>",
//       "notes": [{ "index": 0, "action": "drop", "field": "field:p8_base64", "pointer": "..." },
//                 { "index": 1, "action": "move", "field": "private_key", "pointer": "..." }],
//       "hide_fields": ["api_token"] }
//     drop: the secret is also stored in `field` (or "password"), so it only leaves the notes;
//     move: it goes into a new hidden field `field`. Either way `pointer` takes its place in the
//     notes. hide_fields turns text fields into hidden fields (same name, references keep working).
//
// The values never leave the daemon (src/vault.js scanItem, cleanItem). Before moving anything out
// of the notes, search for vault://<item>/notes references that read it.
import { readFileSync } from 'node:fs';
import { redactText } from '../src/redact.js';
import { rpc } from '../src/rpc.js';

const [cmd, arg] = process.argv.slice(2);
const out = (s) => process.stdout.write(`${redactText(s)}\n`);

if (cmd === 'scan') {
  const items = await rpc('scanSecrets', [], { name: 'vw', command: 'notes-cleanup scan' });
  if (arg === '--json') out(JSON.stringify(items, null, 2));
  else {
    for (const i of items) {
      out(`${i.name}  [${i.collections.join(', ') || 'personal'}]  ${i.id}${i.notes ? `  notes ${i.notes.length} chars, ${i.notes.format}` : ''}`);
      for (const s of i.notes?.spans || []) out(`  notes #${s.index} ${s.kind}${s.pem_type ? ` (${s.pem_type})` : ''}${s.label ? ` (label ${s.label})` : ''}, ${s.length} chars${s.also_in.length ? `, also in ${s.also_in.join(', ')}` : ', only in the notes'}`);
      for (const f of i.text_fields) out(`  text field ${f.name} flagged by ${f.reason}${f.also_in.length ? `, also in ${f.also_in.join(', ')}` : ''}`);
    }
    out(`${items.length} item(s) flagged`);
  }
} else if (cmd === 'apply' && arg) {
  const plan = JSON.parse(readFileSync(arg, 'utf8'));
  for (const step of plan) {
    try {
      const r = await rpc('cleanNotes', [step], { name: 'vw', command: 'notes-cleanup apply' });
      const left = r.still_flagged;
      out(`cleaned ${r.cleaned.name}, notes now ${r.cleaned.notes ? `${r.cleaned.notes.length} chars` : 'empty'}${left ? `; still flagged: ${[...(left.notes?.spans || []).map((s) => `notes #${s.index} ${s.kind}`), ...left.text_fields.map((f) => `field ${f.name}`)].join(', ')}` : ', nothing flagged'}`);
    } catch (e) {
      out(`FAILED ${step.id}, ${e.message}`);
      process.exitCode = 1;
    }
  }
} else {
  out('usage: node scripts/notes-cleanup.mjs scan [--json] | apply PLAN.json');
  process.exitCode = 2;
}
