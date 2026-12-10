#!/usr/bin/env node
// MCP server (stdio) that gives coding agents typed access to a Vaultwarden through their own
// account and the official Bitwarden CLI.
// The tools themselves are in src/tools.js.
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { rpc } from './rpc.js';
import { buildServer } from './tools.js';

const log = (msg) => process.stderr.write(`[vaultwarden-agent] ${msg}\n`);

// The vault itself lives in the daemon (src/daemon.js), shared with the `vw` command.
const vault = new Proxy({}, { get: (_, method) => (method === 'then' ? undefined : (...args) => rpc(method, args, { name: 'mcp' })) });

const server = buildServer(vault, { log });

// The daemon keeps running for other clients and locks the vault itself when idle.
process.stdin.on('end', () => process.exit(0));

await server.connect(new StdioServerTransport());
log('started');
