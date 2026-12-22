// Runs in the DevTools panel. Requests stay in this panel's memory and go when it closes or the page moves on.
const api = chrome.devtools, seen = [];
let picked = null, side = 'request', turn = 0; // bodies arrive late, so only the newest choice may fill the box
input.addEventListener('input', () => turn++);
const pairs = (list) => (list || []).filter((h) => h.name[0] !== ':').map((h) => `${h.name}: ${h.value}`).join('\n');
const unpack = (body, encoding) => { if (encoding !== 'base64' || !body) return body || ''; const t = tryText(b64ToBytes(body) || new Uint8Array()); return t ?? body; };
const body = (e) => new Promise((ok) => { try { e.getContent((text, encoding) => ok(unpack(text, encoding))); } catch { ok(''); } });
const path = (url) => { try { const u = new URL(url); return u.pathname + u.search; } catch { return url; } };
async function message(e, which) {
  if (which === 'request') return [`${e.request.method} ${path(e.request.url)} HTTP/1.1`, `Host: ${(() => { try { return new URL(e.request.url).host; } catch { return ''; } })()}`, pairs(e.request.headers.filter((h) => !/^host$/i.test(h.name)))].filter(Boolean).join('\n') + (e.request.postData?.text ? `\n\n${e.request.postData.text}` : '');
  return `HTTP/1.1 ${e.response.status} ${e.response.statusText || ''}`.trimEnd() + `\n${pairs(e.response.headers)}\n\n${(await body(e)).slice(0, 1e6)}`;
}
const sides = el('div', 'row modes', ...['request', 'response', 'address'].map((s) => { const b = button(s[0].toUpperCase() + s.slice(1), () => { side = s; open(); }); b.dataset.side = s; return b; }));
sides.setAttribute('role', 'group'); sides.setAttribute('aria-label', 'Part of the request'); sides.hidden = true; input.before(sides);
async function open() {
  const e = picked; if (!e) return;
  const mine = ++turn;
  sides.hidden = false; for (const b of sides.children) b.setAttribute('aria-pressed', String(b.dataset.side === side));
  for (const { e: x, row } of seen) row.firstChild.setAttribute('aria-pressed', String(x === e));
  if (mode === 'scan') setMode('decode');
  const text = side === 'address' ? e.request.url : await message(e, side);
  if (mine === turn) load(text);
}
const wanted = (e) => e.request.url.toLowerCase().includes($('filter').value.trim().toLowerCase());
function add(e) {
  if (!e?.request || /^(data|blob):/.test(e.request.url)) return;
  const b = button('', () => { picked = e; open(); }), bad = e.response.status >= 400 || !e.response.status;
  b.append(el('span', '', e.request.method), el('span', bad ? 'bad' : '', String(e.response.status || '–')), el('span', '', e.request.url.replace(/^https?:\/\//, ''))); b.title = e.request.url.slice(0, 500);
  const row = el('li', '', b); row.hidden = !wanted(e); seen.push({ e, row }); $('list').append(row);
  if (seen.length > 2000) seen.shift().row.remove();
}
function forget() { turn++; seen.length = 0; picked = null; $('list').replaceChildren(); sides.hidden = true; setMode('decode'); load(''); }
$('forget').onclick = forget;
$('filter').oninput = () => { for (const { e, row } of seen) row.hidden = !wanted(e); };
$('scan-all').onclick = async () => {
  const mine = ++turn; picked = null; sides.hidden = true; for (const { row } of seen) row.firstChild.setAttribute('aria-pressed', 'false');
  const entries = []; let cut = 0;
  for (const { e } of seen.filter((x) => wanted(x.e))) {
    const text = await body(e); if (text.length > 2e5) cut++;
    entries.push({ startedDateTime: e.startedDateTime, request: { method: e.request.method, url: e.request.url, headers: e.request.headers, postData: e.request.postData }, response: { status: e.response.status, headers: e.response.headers, content: { text: text.slice(0, 2e5) } } });
  }
  if (mine !== turn) return;
  setMode('scan'); clearTimeout(timer); fileBytes = null; sealed = null; input.value = ''; bigText = JSON.stringify({ log: { entries } }); fileName = 'requests.har'; input.placeholder = `${plural(entries.length, 'request')} checked${cut ? `. Only the first 200,000 characters of ${plural(cut, 'long response')} were read` : ''}`; show();
};
const theme = (t) => { document.documentElement.dataset.theme = t === 'dark' ? 'dark' : 'light'; };
theme(api.panels.themeName); api.panels.setThemeChangeHandler?.(theme);
api.network.getHAR((har) => { const done = new Set(seen.map((x) => x.e.request.url + x.e.startedDateTime)); for (const e of har?.entries || []) if (!done.has(e.request.url + e.startedDateTime)) add(e); });
api.network.onRequestFinished.addListener(add);
api.network.onNavigated.addListener(forget);
emptyText = 'Pick a request to open its cookies, headers and body. If the list is empty, reload the page you are looking at.';
show();
