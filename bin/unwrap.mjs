#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { analyze, setFormats, compareTrees, setValue, verifyJwt, verifyChain, verifyHash, signer, redact, scan, setSchemas } from '../src/index.mjs';
import { renderTree, renderDiff, renderRedaction, renderScan, toPlain, painter, safe } from '../src/render.mjs';

const HELP = `unwrap: name an opaque string and open every layer inside it

  unwrap [value]                 decode a value, or standard input
  unwrap diff A B                show what differs between two values (@path reads a file)
  unwrap set PATH NEW [value]    change a buried value and print the rebuilt string
  unwrap verify [value]          check a token, a certificate chain or a hash
  unwrap redact [value]          mask secrets, in every layer, so it is safe to share
  unwrap scan [file ...]         list the secrets, tokens and IDs in a log or HAR file
  unwrap mcp                     run as an MCP server on standard input and output

Options
  -f, --file PATH      read the value from a file
  -j, --json           print JSON
  -p, --pick KIND      print only the content of the first layer of this kind
      --as KIND        read the value as this kind instead of the best guess
      --split          treat the input as several values, one per line or word
      --whole          treat the input as one value, never split it
      --full           do not shorten long values
      --formats PATH   your own formats (default: ~/.config/unwrap/formats.json)
      --proto PATH     a .proto schema for protobuf (repeat for more files)
      --message NAME   with --proto: the message to read it as
      --personal       redact: also mask email, IPv4 and card numbers
      --strict         redact: also mask long values that cannot be identified
      --in KIND        set: which layer to change, when a path appears in several
      --key-file PATH  verify, set: key, certificate, JWK, JWKS or shared secret
      --host NAME      verify: check that a certificate covers this host
      --hash HASH      verify: expected SHA-1, SHA-256, SHA-384 or SHA-512
      --no-color       plain output
  -h, --help           -v, --version

A key can also come from the UNWRAP_KEY environment variable.
Prefer standard input or --file for secrets, so they stay out of your shell history.

Examples
  pbpaste | unwrap
  unwrap '30 9 * * 1-5'
  pbpaste | unwrap --pick jwt
  pbpaste | unwrap set '$.return_to' https://example.test/home
  pbpaste | unwrap redact | pbcopy
  unwrap scan app.log session.har
  unwrap verify -f chain.pem --host example.test
  unwrap verify -f app.zip --hash sha256:…

Exit codes: 0 fine; 1 values differ, a check failed, a scan found a problem or nothing was found; 2 wrong usage.
`;
class Usage extends Error {}
class Nothing extends Error {}
process.stdout.on('error', (e) => { if (e.code === 'EPIPE') process.exit(0); throw e; });

const readFile = (p) => { try { return readFileSync(p); } catch (e) { throw new Usage(`Cannot read ${p}: ${e.code === 'ENOENT' ? 'no such file' : e.message}`); } };
const asInput = (buf) => { try { const t = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(buf); if (!t.includes('\0')) return t; } catch { /* binary */ } return new Uint8Array(buf); };
async function stdin() { const parts = []; for await (const c of process.stdin) parts.push(c); return Buffer.concat(parts); }

async function main() {
  let parsed;
  try {
    parsed = parseArgs({
      allowPositionals: true,
      options: {
        file: { type: 'string', short: 'f' }, json: { type: 'boolean', short: 'j' }, pick: { type: 'string', short: 'p' }, as: { type: 'string' }, split: { type: 'boolean' }, whole: { type: 'boolean' }, full: { type: 'boolean' }, formats: { type: 'string' },
        proto: { type: 'string', multiple: true }, message: { type: 'string' }, personal: { type: 'boolean' }, strict: { type: 'boolean' }, in: { type: 'string' }, 'key-file': { type: 'string' }, host: { type: 'string' }, hash: { type: 'string' }, 'no-color': { type: 'boolean' }, help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' },
      }, tokens: true,
    });
  } catch (e) { throw new Usage(`${e.message.split('. ')[0]}.\nIf the value itself starts with a dash, put -- before it: unwrap -- VALUE`); }
  const { values: o, tokens } = parsed; let args = parsed.positionals;
  if (o.help) { process.stdout.write(HELP); return 0; }
  if (o.version) { console.log(JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version); return 0; }

  const mine = join(process.env.XDG_CONFIG_HOME || join(homedir(), '.config'), 'unwrap', 'formats.json'), path = o.formats || (existsSync(mine) ? mine : null);
  if (path) { try { setFormats(JSON.parse(readFile(path).toString())); } catch (e) { throw e instanceof Usage ? e : new Usage(`${path}: ${e.message}`); } }

  const home = join(mine, '..', 'protos'), protos = o.proto || (existsSync(home) ? readdirSync(home).filter((f) => f.endsWith('.proto')).sort().map((f) => join(home, f)) : []);
  if (o.message && !protos.length) throw new Usage('--message needs a schema. Add --proto PATH.');
  if (protos.length) { try { setSchemas(protos.map((p) => readFile(p).toString()), { message: o.message }); } catch (e) { throw e instanceof Usage ? e : new Usage(e.message); } }

  const ended = tokens.find((t) => t.kind === 'option-terminator'), first = tokens.find((t) => t.kind === 'positional');
  const command = ['diff', 'set', 'verify', 'redact', 'scan', 'mcp'].includes(args[0]) && !(ended && ended.index < first.index) ? args[0] : null;
  if (command) args = args.slice(1);
  const color = !o['no-color'] && !process.env.NO_COLOR && (process.stdout.isTTY || !!process.env.FORCE_COLOR);
  const view = { color, full: o.full, width: process.stdout.isTTY ? process.stdout.columns : 0 }, paint = painter(color);
  const input = async (rest) => {
    if (o.file && rest.length) throw new Usage('Give a value or --file, not both.');
    if (o.file) return asInput(o.file === '-' ? await stdin() : readFile(o.file));
    if (rest.length) return rest.join(' ');
    if (process.stdin.isTTY) throw new Usage('Nothing to read. Pass a value, use --file, or pipe something in. See unwrap --help.');
    return asInput(await stdin());
  };
  const open = async (v) => { const t = await analyze(v, { as }); if (!t) throw new Nothing('The input is empty.'); return t; };
  if ([o.split, o.whole, o.as].filter(Boolean).length > 1) throw new Usage('Use only one of --split, --whole and --as.');
  const as = o.split ? 'list' : o.whole ? 'whole' : o.as;
  const key = () => (o['key-file'] ? readFile(o['key-file']).toString() : process.env.UNWRAP_KEY);

  if (command === 'mcp') { await (await import('../src/mcp.mjs')).serve(); return 0; }

  if (command === 'diff') {
    if (args.length !== 2) throw new Usage('diff needs exactly two values: unwrap diff A B');
    const [a, b] = args.map((x) => (x[0] === '@' ? asInput(readFile(x.slice(1))) : x));
    const d = compareTrees(await open(a), await open(b));
    console.log(o.json ? JSON.stringify(d, null, 2) : renderDiff(d, view));
    return d.count ? 1 : 0;
  }
  if (command === 'set') {
    if (args.length < 2) throw new Usage("set needs a path and a new value: unwrap set '$.name' NEW");
    const k = key();
    const r = await setValue(await open(await input(args.slice(2))), args[0], args[1], { in: o.in, sign: k ? signer(k) : undefined });
    for (const n of r.notes) console.error(`Note: ${n}`);
    if (typeof r.value === 'string') { process.stdout.write(r.value + (r.value.endsWith('\n') || !process.stdout.isTTY && !args[2] ? '' : '\n')); } else process.stdout.write(r.value);
    return 0;
  }
  if (command === 'verify') {
    const v = await input(args);
    const say = (ok, t) => console.log(`${ok === null ? paint('dim', 'note') : ok ? paint('green', ' ok ') : paint('red', 'FAIL')}  ${safe(t)}`);
    if (o.hash) { const r = await verifyHash(v, o.hash); if (o.json) console.log(JSON.stringify(r)); else say(r.ok, r.detail); return r.ok ? 0 : 1; }
    const tree = await open(v); let jwt = null;
    (function walk(n) { if (!jwt && n.kind === 'jwt') jwt = n; n.children.forEach(walk); })(tree);
    if (tree.kind === 'pem' || tree.kind === 'cert') { const r = await verifyChain(v, { host: o.host }); if (o.json) console.log(JSON.stringify(r, null, 2)); else r.steps.forEach((s) => say(s.ok, s.detail)); return r.ok ? 0 : 1; }
    if (!jwt) throw new Nothing('There is no token or certificate here to check. Use --hash to check data against a hash.');
    const k = key(); if (!k) throw new Usage('Checking a token needs a key: --key-file PATH, or UNWRAP_KEY.');
    const r = await verifyJwt(jwt.input, k); if (o.json) console.log(JSON.stringify(r)); else { say(r.ok, r.detail); jwt.warnings.forEach((w) => say(null, w)); }
    return r.ok ? 0 : 1;
  }

  if (command === 'redact') {
    const v = await input(args); if (!v.length) throw new Nothing('The input is empty.');
    const r = await redact(v, { personal: o.personal, strict: o.strict });
    if (o.json) { console.log(JSON.stringify({ ...r, value: typeof r.value === 'string' ? r.value : undefined, base64: typeof r.value === 'string' ? undefined : Buffer.from(r.value).toString('base64') }, null, 2)); return 0; }
    if (typeof r.value !== 'string' && process.stdout.isTTY) throw new Usage('The result is binary. Send it to a file or another program.');
    process.stdout.write(typeof r.value === 'string' && process.stdout.isTTY ? safe(r.value) + (r.value.endsWith('\n') ? '' : '\n') : r.value);
    console.error((process.stdout.isTTY ? '\n' : '') + renderRedaction(r, { color: !o['no-color'] && !process.env.NO_COLOR && process.stderr.isTTY }));
    return 0;
  }
  if (command === 'scan') {
    if (o.file && args.length) throw new Usage('Give the files or --file, not both.');
    const files = args.length ? args : [o.file || '-'], all = []; let bad = false;
    if (files.includes('-') && process.stdin.isTTY) throw new Usage('Nothing to read. Name a file: unwrap scan app.log');
    for (const [i, f] of files.entries()) {
      const v = asInput(f === '-' ? await stdin() : readFile(f)); if (typeof v !== 'string') throw new Usage(`${f} is not a text file.`);
      const r = await scan(v, { personal: o.personal }); bad ||= r.attention.length > 0;
      if (o.json) all.push({ file: f, ...r }); else console.log(`${files.length > 1 ? `${i ? '\n' : ''}${paint('green', safe(f))}\n` : ''}${renderScan(r, view)}`);
    }
    if (o.json) console.log(JSON.stringify(files.length > 1 ? all : all[0], null, 2));
    return bad ? 1 : 0;
  }

  const tree = await open(await input(args));
  if (o.split && tree.kind !== 'list') throw new Nothing('There is only one value here.');
  if (o.as && o.as !== 'whole' && tree.kind !== o.as) throw new Nothing(`This value cannot be read as "${o.as}". It looks like: ${[tree.kind, ...(tree.alts || []).map((a) => a.kind)].join(', ')}.`);
  if (o.pick) {
    let hit = null; const kinds = new Set();
    (function walk(n) { kinds.add(n.kind); if (!hit && n.kind === o.pick) hit = n; n.children.forEach(walk); })(tree);
    if (!hit) throw new Nothing(`No "${o.pick}" layer. Found: ${[...kinds].join(', ')}.`);
    const out = hit.kind === 'jwt' ? hit.input : hit.jsonText ?? (hit.json !== undefined ? JSON.stringify(hit.json, null, 2) : hit.text ?? hit.input ?? hit.bytes ?? hit.image?.bytes);
    if (typeof out === 'string') console.log(process.stdout.isTTY ? safe(out) : out);
    else if (process.stdout.isTTY) throw new Usage('That layer is binary. Send it to a file or another program.');
    else process.stdout.write(out);
    return 0;
  }
  console.log(o.json ? JSON.stringify(toPlain(tree), null, 2) : renderTree(tree, view));
  return 0;
}
main().then((code) => { process.exitCode = code; }, (e) => {
  console.error(`unwrap: ${safe(e.message)}`);
  process.exitCode = e instanceof Usage ? 2 : 1;
});
