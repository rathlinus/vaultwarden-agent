// Minimal MCP client for the live tests: starts src/server.js over stdio like Claude Code does.
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SERVER = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'server.js');

// env: extra environment (e.g. VW_AGENT_HOME for a second credentials set).
// The server's stderr is echoed and kept in `stderr()`, so tests can read the bw serve port.
export async function connect({ env = {} } = {}) {
  const transport = new StdioClientTransport({ command: process.execPath, args: [SERVER], stderr: 'pipe', env: { ...process.env, ...env } });
  let err = '';
  transport.stderr.on('data', (d) => {
    err += d;
    process.stderr.write(d);
  });
  const client = new Client({ name: 'vaultwarden-agent-test', version: '0' });
  await client.connect(transport);
  // Returns parsed JSON on success; throws with the tool's error text otherwise.
  const call = async (name, args = {}) => {
    const r = await client.callTool({ name, arguments: args }, undefined, { timeout: 300000 });
    const text = r.content?.[0]?.text ?? '';
    if (r.isError) {
      const e = new Error(text);
      e.toolError = true;
      throw e;
    }
    return JSON.parse(text);
  };
  // Same, but returns the error text instead of throwing (for the break-it tests).
  const fail = async (name, args = {}) => {
    const r = await client.callTool({ name, arguments: args }, undefined, { timeout: 300000 });
    if (!r.isError) throw new Error(`${name} was expected to fail but returned ${r.content?.[0]?.text}`);
    return r.content[0].text;
  };
  return { client, call, fail, stderr: () => err, close: () => client.close() };
}
