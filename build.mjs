// Builds, from the same sources: unwrap.html (one file, works offline), the browser extension and the Mac app's page.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
const read = (p) => readFileSync(p, 'utf8');
// The modules share no top-level names, so joining them and dropping import/export lines is enough. node --check guards that.
const engine = ['core', 'formats', 'schema', 'compare', 'verify', 'redact', 'scan'].map((n) => read(`src/${n}.mjs`).replace(/^import [^;]+;\n/gm, '').replace(/^export (?=(async )?(const|function|class|let)\b)/gm, '')).join('\n');
if (/^(import|export) /m.test(engine) || /<\/script/i.test(engine)) throw new Error('engine cannot be inlined');
const page = read('src/page.html').replace('/*CORE*/', () => engine).replace('/*CERT*/', () => JSON.stringify(read('src/sample-cert.pem')));
const fill = (start) => page.replace('/*START*/', () => start);
const [, script] = page.match(/<script type="module">\n([\s\S]*)<\/script>/);
// In a side panel or small window: no web fonts, and no examples between the box and the result.
const offline = (html) => { const out = html.replace(/<link rel="stylesheet" href="https:[^>]+>\n/, '').replace('<body', '<body class="embedded"'); if (!out.includes('<body class="embedded"')) throw new Error('no body tag'); return out; };

writeFileSync('unwrap.html', fill(`const first = await oauthSample();
if (!input.value && !fileBytes) load(first); else show();`));

// Extension pages may not run inline scripts, and this one makes no network requests at all.
mkdirSync('extension', { recursive: true });
writeFileSync('extension/panel.html', offline(page).replace(/<script type="module">\n[\s\S]*<\/script>/, '<script type="module" src="panel.js"></script>'));
writeFileSync('extension/panel.js', script.replace('/*START*/', () => read('src/start-extension.js')));

// The DevTools panel is the same page with a list of requests in front.
const listed = `<section id="requests" aria-label="Requests">
  <div class="row"><input id="filter" type="text" placeholder="Filter by address" aria-label="Filter by address"><button id="scan-all" type="button">Check all requests</button><button id="forget" type="button">Clear list</button></div>
  <ol id="list"></ol>
</section>
<main>`;
writeFileSync('extension/requests.html', offline(page).replace('class="embedded"', 'class="embedded devtools"').replace('<main>', () => listed).replace(/<script type="module">\n[\s\S]*<\/script>/, '<script type="module" src="requests.js"></script>'));
writeFileSync('extension/requests.js', script.replace('/*START*/', () => read('src/start-devtools.js')));

mkdirSync('mac/Resources', { recursive: true });
writeFileSync('mac/Resources/unwrap.html', offline(fill(`document.body.classList.add('nosave'); // the app window cannot save files
globalThis.unwrapText = (t) => { if (!$('other').hidden) setCompare(false); load(t); scrollTo({ top: 0 }); };
show();`)));
console.log(`unwrap.html ${(readFileSync('unwrap.html').length / 1024).toFixed(0)} KB, extension and Mac page written`);
