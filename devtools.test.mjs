import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// Runs the DevTools panel script against stand-ins for the page and for Chrome.
function panel() {
  const loaded = [], bodies = [], on = {}, ids = {};
  const el = (tag, cls, ...kids) => ({ children: kids, dataset: {}, get firstChild() { return this.children[0]; }, setAttribute() {}, append(...x) { this.children.push(...x); }, replaceChildren() { this.children = []; }, addEventListener() {}, before(x) { on.sides = x; }, remove() {} });
  const button = (label, onclick) => Object.assign(el(), { onclick });
  const $ = (id) => (ids[id] ||= Object.assign(el(), { value: '' }));
  const chrome = { devtools: { panels: {}, network: { getHAR() {}, onRequestFinished: { addListener: (f) => { on.add = f; } }, onNavigated: { addListener: (f) => { on.gone = f; } } } } };
  const scope = { chrome, el, button, $, input: el(), load: (t) => loaded.push(t), show() {}, setMode() {}, mode: 'decode', emptyText: '', document: { documentElement: { dataset: {} } }, tryText: () => null, b64ToBytes: () => null, plural: () => '', timer: 0, fileBytes: null, bigText: null, sealed: null, fileName: '' };
  new Function(...Object.keys(scope), readFileSync(new URL('src/start-devtools.js', import.meta.url), 'utf8'))(...Object.values(scope));
  on.add({ request: { method: 'GET', url: 'https://a.example.test/', headers: [] }, response: { status: 200, headers: [] }, getContent: (f) => bodies.push(f) });
  return { loaded, bodies, on, $, pick: () => $('list').children[0].firstChild.onclick(), side: (i) => on.sides.children[i].onclick() };
}
const later = () => new Promise((r) => setImmediate(r));

test('a body that arrives late does not replace a newer view', async () => {
  const p = panel(); p.pick(); await later();
  p.side(1); p.side(0); await later(); p.bodies[0]('late body'); await later();
  assert.match(p.loaded.at(-1), /^GET \//);
});
test('nothing arrives after the list is cleared', async () => {
  const p = panel(); p.pick(); await later(); p.side(1); p.on.gone(); p.bodies[0]('old page'); await later();
  assert.equal(p.loaded.at(-1), '');
});
