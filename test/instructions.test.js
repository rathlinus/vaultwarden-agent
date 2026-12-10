import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { buildServer, instructions } from '../src/tools.js';

const dir = mkdtempSync(join(tmpdir(), 'vwa-instructions-'));

test('without instructions.md the server sends only the built-in instructions', () => {
  const text = instructions(join(dir, 'missing.md'));
  assert.match(text, /^Shared password vault/);
  assert.match(text, /vault_collections lists the collections/);
  assert.ok(text.endsWith("isn't obvious."));
});

test('instructions.md is added after the built-in instructions and reaches the client', async () => {
  const file = join(dir, 'instructions.md');
  writeFileSync(file, '\nCollections: "Team" for everyone, "Agent" for test accounts.\n\n');
  assert.ok(instructions(file).endsWith('isn\'t obvious.\n\nCollections: "Team" for everyone, "Agent" for test accounts.'));

  const server = buildServer({}, { instructionsFile: file });
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'test', version: '1' });
  await Promise.all([server.connect(a), client.connect(b)]);
  assert.match(client.getInstructions(), /Collections: "Team" for everyone/);
  await client.close();
});
