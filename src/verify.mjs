// Checks that need cryptography: token signatures, certificate chains, file hashes. All local, through WebCrypto.
import { analyze, b64ToBytes, bytesToB64, bytesToHex, toBytes, rel } from './core.mjs';

const b64u = (b) => bytesToB64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const CURVE = { ES256: 'P-256', ES384: 'P-384', ES512: 'P-521' };
function algParams(alg) {
  const m = String(alg).match(/^(HS|RS|PS|ES)(256|384|512)$/);
  if (m) {
    const hash = `SHA-${m[2]}`;
    if (m[1] === 'HS') return { hmac: true, imp: { name: 'HMAC', hash }, use: { name: 'HMAC' } };
    if (m[1] === 'RS') return { imp: { name: 'RSASSA-PKCS1-v1_5', hash }, use: { name: 'RSASSA-PKCS1-v1_5' } };
    if (m[1] === 'PS') return { imp: { name: 'RSA-PSS', hash }, use: { name: 'RSA-PSS', saltLength: m[2] / 8 } };
    return { imp: { name: 'ECDSA', namedCurve: CURVE[alg] }, use: { name: 'ECDSA', hash } };
  }
  if (alg === 'EdDSA' || alg === 'Ed25519') return { imp: { name: 'Ed25519' }, use: { name: 'Ed25519' } };
  throw new Error(alg === 'none' ? 'This token uses alg "none", so there is no signature to check.' : `Unwrap cannot check ${alg} signatures.`);
}
async function importKey(text, alg, usage, kid) {
  const p = algParams(alg), t = text.trim();
  if (!t) throw new Error('Enter a key first.');
  const sub = crypto.subtle, fail = (what) => (e) => { throw new Error(`That ${what} does not fit ${alg}${e?.message ? ` (${e.message})` : ''}.`); };
  if (t[0] === '{') {
    let j; try { j = JSON.parse(t); } catch { j = null; }
    if (j) {
      let k = j;
      if (Array.isArray(j.keys)) { k = kid ? j.keys.find((x) => x.kid === kid) : j.keys.length === 1 ? j.keys[0] : null; if (!k) throw new Error(kid ? `That key set has no key with ID "${kid}".` : 'That key set has several keys and the token does not say which one to use.'); }
      if (k.kty) {
        if ((k.kty === 'oct') !== !!p.hmac) throw new Error(`That key type does not fit ${alg}.`);
        const { use, key_ops, alg: _, ...clean } = k; // these can veto a legitimate check
        if (usage === 'verify' && !p.hmac) for (const f of ['d', 'p', 'q', 'dp', 'dq', 'qi']) delete clean[f];
        return sub.importKey('jwk', clean, p.imp, false, [usage]).catch(fail('key'));
      }
    }
  }
  if (t.startsWith('-----BEGIN')) {
    if (p.hmac) throw new Error(`This token is signed with a shared secret (${alg}), not a key pair. A server that accepts a public key here can be fooled into trusting forged tokens.`);
    const type = t.match(/^-----BEGIN ([A-Z0-9 ]+)-----/)?.[1], body = b64ToBytes(t.replace(/-----[^-]+-----[\s\S]*$/, (m) => m.replace(/^-----[^-]+-----/, '').replace(/-----END[\s\S]*$/, '')));
    if (!body) throw new Error('That key is not a readable PEM block.');
    if (usage === 'sign') {
      if (type !== 'PRIVATE KEY') throw new Error(/PRIVATE/.test(type) ? `Convert this ${type.toLowerCase()} first: openssl pkcs8 -topk8 -nocrypt -in key.pem` : 'Signing needs a private key.');
      return sub.importKey('pkcs8', body, p.imp, false, ['sign']).catch(fail('private key'));
    }
    if (type === 'CERTIFICATE') { const c = await analyze(body); if (!c?.cert) throw new Error('That certificate could not be read.'); return sub.importKey('spki', c.cert.spki, p.imp, false, ['verify']).catch(fail('certificate')); }
    if (type !== 'PUBLIC KEY') throw new Error('Checking needs the public key or certificate, not the private key.');
    return sub.importKey('spki', body, p.imp, false, ['verify']).catch(fail('public key'));
  }
  if (!p.hmac) throw new Error(`${alg} needs a PEM key, a certificate, a JWK or a JWKS.`);
  return sub.importKey('raw', toBytes(text), p.imp, false, [usage]);
}
/** { ok, detail } */
export async function verifyJwt(token, key) {
  const [h, p, sig] = token.trim().split('.');
  let header;
  try { header = JSON.parse(new TextDecoder().decode(b64ToBytes(h))); } catch { /* reported below */ }
  if (typeof header?.alg !== 'string') throw new Error('That text is not a JSON Web Token: it has no readable header that names an algorithm.');
  const { use, hmac } = algParams(header.alg);
  if (!sig) return { ok: false, detail: 'The token has no signature.' };
  const bytes = b64ToBytes(sig), data = toBytes(`${h}.${p}`);
  if (!bytes) return { ok: false, detail: 'The signature is not readable base64.' };
  const check = async (k) => crypto.subtle.verify(use, await importKey(k, header.alg, 'verify', header.kid), bytes, data);
  if (await check(key)) return { ok: true, detail: `Signature is valid (${header.alg}).` };
  // Copied secrets often carry a stray newline, or are themselves base64.
  if (hmac && key.trim()[0] !== '{') {
    if (key !== key.trim() && await check(key.trim())) return { ok: true, detail: `Signature is valid (${header.alg}), ignoring the spaces around your secret.` };
    const raw = b64ToBytes(key.trim());
    if (raw?.length) { const k = await crypto.subtle.importKey('raw', raw, algParams(header.alg).imp, false, ['verify']); if (await crypto.subtle.verify(use, k, bytes, data)) return { ok: true, detail: `Signature is valid (${header.alg}), reading your secret as base64.` }; }
  }
  return { ok: false, detail: 'Signature does not match this key. The token was changed, or it was signed with a different key.' };
}
/** A signer for rewrap(): (signingInput, alg) => base64url signature. */
export const signer = (key) => async (input, alg) => b64u(new Uint8Array(await crypto.subtle.sign(algParams(alg).use, await importKey(key, alg, 'sign'), toBytes(input))));

function rawEcdsa(sig, size) { // DER SEQUENCE { r, s } -> r || s
  let o = sig[1] & 0x80 ? 2 + (sig[1] & 0x7f) : 2; const out = new Uint8Array(size * 2);
  for (let i = 0; i < 2; i++) { const n = sig[o + 1]; let v = sig.subarray(o + 2, o + 2 + n); while (v.length > size) v = v.subarray(1); out.set(v, size * (i + 1) - v.length); o += 2 + n; }
  return out;
}
async function signedBy(cert, issuer) {
  const hash = (cert.sigAlg.match(/SHA-\d+/) || [])[0]; let imp, use, sig = cert.signature;
  if (/with RSA$/.test(cert.sigAlg)) { imp = { name: 'RSASSA-PKCS1-v1_5', hash }; use = { name: 'RSASSA-PKCS1-v1_5' }; }
  else if (/^ECDSA/.test(cert.sigAlg)) { const curve = issuer.key.replace('EC ', ''); imp = { name: 'ECDSA', namedCurve: curve }; use = { name: 'ECDSA', hash }; sig = rawEcdsa(sig, { 'P-256': 32, 'P-384': 48, 'P-521': 66 }[curve]); }
  else if (cert.sigAlg === 'Ed25519') imp = use = { name: 'Ed25519' };
  else throw new Error(`cannot check ${cert.sigAlg} signatures`);
  return crypto.subtle.verify(use, await crypto.subtle.importKey('spki', issuer.spki, imp, false, ['verify']), sig, cert.tbs);
}
// An IPv6 address has many spellings, so compare the one the URL parser writes. Other names stay as they are.
const oneSpelling = (name) => { if (name.includes(':')) try { return new URL(`http://[${name}]`).hostname; } catch { /* not an address */ } return name.toLowerCase(); };
// The host in what people type: a name, an address, a [bracketed] address with a port, or the start of a URL.
const hostOnly = (typed) => { const t = typed.trim().replace(/^https?:\/\//i, ''), bracketed = t.match(/^\[([^\]]*)\]/); return bracketed ? bracketed[1] : /^[^/]*:[^/]*:/.test(t) ? t.replace(/\/.*$/, '') : t.replace(/[:/].*$/, ''); };
const hostFits = (host, san) => { const h = oneSpelling(host), s = oneSpelling(san); return h === s || (s.startsWith('*.') && h.split('.').slice(1).join('.') === s.slice(2)); };
/** Check a PEM bundle, leaf first. { ok, steps:[{ ok, detail }] } */
export async function verifyChain(pem, { host, now = Date.now() } = {}) {
  const tree = await analyze(pem, { now });
  const certs = (tree?.kind === 'cert' ? [tree] : tree?.children || []).map((c) => c.cert).filter(Boolean);
  if (!certs.length) throw new Error('No certificates found.');
  const steps = [], add = (ok, detail) => steps.push({ ok, detail });
  const leaf = certs[0], names = leaf.sans.length ? leaf.sans : [leaf.cn];
  if (host) { const h = hostOnly(host); const fits = names.some((s) => hostFits(h, s)); add(fits, fits ? `${h} is covered by ${leaf.cn}.` : `${h} is not covered. The certificate is for ${names.join(', ')}.`); }
  for (const c of certs) if (c.na < now) add(false, `${c.cn} expired ${rel(c.na, now)}.`); else if (c.nb > now) add(false, `${c.cn} is not valid until ${rel(c.nb, now)}.`); else add(true, `${c.cn} is within its dates (expires ${rel(c.na, now)}).`);
  for (const [i, c] of certs.entries()) {
    const up = certs[i + 1] || (c.selfSigned ? c : null);
    if (!up) { add(null, `${c.cn} was issued by ${c.issuer}, which is not in this bundle.`); continue; }
    let ok = false, why = '';
    try { ok = c.issuerRaw === up.subjectRaw && await signedBy(c, up); } catch (e) { why = ` (${e.message})`; }
    if (up === c) add(ok, ok ? `${c.cn} is self-signed, and its signature is valid.` : `${c.cn} has a broken self-signature${why}.`);
    else { add(ok, ok ? `${c.cn} was signed by ${up.cn}.` : `${c.cn} was not signed by ${up.cn}${why}. The order may be wrong.`); if (!up.ca) add(false, `${up.cn} is not a certificate authority, so it may not sign other certificates.`); }
  }
  add(null, 'Whether the top certificate is trusted by your system was not checked.');
  return { ok: steps.every((s) => s.ok !== false), steps };
}

/** Compare data with an expected SHA hash in hex, base64, "sha256:…" or "sha256-…" form. */
export async function verifyHash(data, expected) {
  const t = expected.trim(), body = t.replace(/^sha-?(1|256|384|512)[-:=]\s*/i, '').split(/\s/)[0];
  const want = /^[0-9a-f]+$/i.test(body) && [32, 40, 64, 96, 128].includes(body.length) ? Uint8Array.from(body.match(/../g), (h) => parseInt(h, 16)) : b64ToBytes(body);
  const alg = { 20: 'SHA-1', 32: 'SHA-256', 48: 'SHA-384', 64: 'SHA-512' }[want?.length];
  if (!alg) throw new Error(want?.length === 16 ? 'MD5 is not supported. Use a SHA-256 hash if one is offered.' : 'That is not a SHA-1, SHA-256, SHA-384 or SHA-512 hash.');
  const got = bytesToHex(new Uint8Array(await crypto.subtle.digest(alg, toBytes(data))));
  const ok = got === bytesToHex(want);
  return { ok, alg, actual: got, detail: ok ? `${alg} matches.` : `${alg} does not match. This data hashes to ${got}` };
}
