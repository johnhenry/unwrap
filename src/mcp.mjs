// MCP server over standard input and output, for both the 2026-07-28 revision and older clients that open with "initialize".
import { createInterface } from 'node:readline';
import { readFileSync } from 'node:fs';
import { analyze, compareTrees, setValue, redact, scan } from './index.mjs';
import { renderTree, renderDiff, renderRedaction, renderScan } from './render.mjs';

const MODERN = ['2026-07-28'], LEGACY = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const info = { name: 'unwrap', title: 'Unwrap', version };
const str = (description) => ({ type: 'string', description });
const annotations = { readOnlyHint: true, openWorldHint: false };
const TOOLS = [
  { name: 'unwrap', title: 'Unwrap a value', annotations, description: 'Identify an opaque string and decode every layer nested inside it: JWT, base64, hex, gzip, URL, JSON, certificate, SAML, protobuf, MessagePack, CBOR, cron, timestamp, UUID, curl command, HTTP message, stack trace, log line and more. Runs locally. Signatures are not checked.',
    inputSchema: { type: 'object', properties: { input: str('The value to decode'), as: str('Force how the outermost layer is read, for example "number", "text" or "base64". Use "list" for several values in one string, or "whole" to stop it being split') }, required: ['input'] } },
  { name: 'compare', title: 'Compare two values', annotations, description: 'Decode two values and report only what differs, layer by layer. Useful for "why does this token work and that one not?"',
    inputSchema: { type: 'object', properties: { a: str('First value'), b: str('Second value') }, required: ['a', 'b'] } },
  { name: 'set_value', title: 'Change a buried value', annotations, description: 'Change one value inside nested encodings and return the whole string rebuilt around it. An edited JWT comes back unsigned.',
    inputSchema: { type: 'object', properties: { input: str('The original value'), path: str('JSON path such as $.user.name, or ?name for a URL parameter'), value: str('The new value'), in: str('Kind of the layer to change, when the path appears in several') }, required: ['input', 'path', 'value'] } },
  { name: 'redact', title: 'Make text safe to share', annotations, description: 'Mask passwords, tokens and keys in any text, including ones buried inside base64, gzip, JWTs, URLs and JSON, and rebuild the layers around them. Returns the safe text, then what was masked and what could not be identified. Use before quoting logs, commands or configuration anywhere.',
    inputSchema: { type: 'object', properties: { input: str('The text to clean'), personal: { type: 'boolean', description: 'Also mask email addresses, IPv4 addresses and card numbers' }, strict: { type: 'boolean', description: 'Also mask long random-looking values that cannot be identified' } }, required: ['input'] } },
  { name: 'scan', title: 'Scan a log or HAR file', annotations, description: 'List exposed secrets, expired tokens, IDs, addresses and the time span in the text of a log or HAR file, with line or request numbers. Secret values are never returned.',
    inputSchema: { type: 'object', properties: { input: str('The text of the file'), personal: { type: 'boolean', description: 'Also list email addresses, IPv4 addresses and card numbers as exposed data' } }, required: ['input'] } },
];
async function call(name, a) {
  const open = async (v) => { const t = await analyze(v); if (!t) throw new Error('The input is empty.'); return t; };
  if (name === 'unwrap') { const t = await analyze(a.input, { as: a.as }); return t ? renderTree(t) : 'The input is empty.'; }
  if (name === 'compare') return renderDiff(compareTrees(await open(a.a), await open(a.b)));
  if (name === 'redact') { const r = await redact(a.input, { personal: a.personal === true, strict: a.strict === true }); return `${r.value}\n\n---\n${renderRedaction(r)}`; }
  if (name === 'scan') return renderScan(await scan(a.input, { personal: a.personal === true }));
  const r = await setValue(await open(a.input), a.path, a.value, { in: a.in });
  return [r.value, ...r.notes.map((n) => `Note: ${n}`)].join('\n\n');
}
const rpcError = (code, message, data) => Object.assign(new Error(message), { rpc: { code, message, ...(data ? { data } : {}) } });
async function handle({ method, params = {} }) {
  if (method === 'initialize') return { protocolVersion: LEGACY.includes(params.protocolVersion) ? params.protocolVersion : LEGACY[0], capabilities: { tools: {} }, serverInfo: info };
  const asked = params._meta?.['io.modelcontextprotocol/protocolVersion'], modern = asked !== undefined;
  if (modern && !MODERN.includes(asked)) throw rpcError(-32022, 'Unsupported protocol version', { supported: MODERN, requested: String(asked) });
  const wrap = (r, cache) => (modern || method === 'server/discover' ? { resultType: 'complete', ...r, ...(cache ? { ttlMs: 3600000, cacheScope: 'public' } : {}), _meta: { 'io.modelcontextprotocol/serverInfo': info } } : r);
  if (method === 'server/discover') return wrap({ supportedVersions: MODERN, capabilities: { tools: {} } }, true);
  if (method === 'ping') return {};
  if (method === 'tools/list') return wrap({ tools: TOOLS }, true);
  if (method === 'tools/call') {
    const tool = TOOLS.find((t) => t.name === params.name), a = params.arguments || {};
    if (!tool) throw rpcError(-32602, `Unknown tool: ${params.name}`);
    try {
      const missing = tool.inputSchema.required.filter((k) => typeof a[k] !== 'string');
      if (missing.length) throw new Error(`Missing text for: ${missing.join(', ')}`);
      return wrap({ content: [{ type: 'text', text: await call(tool.name, a) }] });
    } catch (e) { return wrap({ content: [{ type: 'text', text: e.message }], isError: true }); }
  }
  throw rpcError(-32601, `Method not found: ${method}`);
}
export async function serve(input = process.stdin, output = process.stdout) {
  const send = (m) => output.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
  for await (const line of createInterface({ input })) {
    if (!line.trim()) continue;
    let m; try { m = JSON.parse(line); } catch { send({ id: null, error: { code: -32700, message: 'Parse error' } }); continue; }
    if (!m || typeof m !== 'object' || typeof m.method !== 'string') { if (m?.id !== undefined && !('result' in m || 'error' in m)) send({ id: m.id, error: { code: -32600, message: 'Invalid request' } }); continue; }
    if (m.id === undefined) continue; // a notification
    try { send({ id: m.id, result: await handle(m) }); } catch (e) { send({ id: m.id, error: e.rpc || { code: -32603, message: e.message } }); }
  }
}
