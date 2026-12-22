// Checked by `npm run typecheck`, never run.
import { analyze, redact, scan, setValue, signer, compareTrees, editable, rewrap, addDetector, addByteDetector, setFormats, setSchemas, harRequests, verifyChain, type Layer, type Kind } from '@johnhenry/unwrap';
import { renderTree, toPlain, renderRedaction, renderScan, renderDiff } from '@johnhenry/unwrap/render';

const tree: Layer | null = await analyze('x', { now: 0, maxNodes: 5, as: 'whole' });
if (tree) {
  const kind: Kind = tree.kind;
  if (kind === 'jwt') tree.fields.map((f) => f.tone === 'bad');
  const { value, layer } = await setValue(tree, '$.a', 'b', { in: 'json', sign: signer('k') });
  const out: string | Uint8Array = value; layer.trim(); void out;
  const e = editable(tree); if (e) (await rewrap(tree, e.text)).notes.join();
  renderTree(tree, { color: true, width: 80 }); JSON.stringify(toPlain(tree).children?.[0].fields[0].name);
  renderDiff(compareTrees(tree, tree)).trim();
}
// @ts-expect-error the result may be null
(await analyze('x')).kind;

const text = await redact('x', { personal: true }); text.value.toUpperCase(); renderRedaction(text);
const bytes = await redact(new Uint8Array(1)); bytes.value.subarray(1);
// @ts-expect-error bytes in, bytes out
bytes.value.toUpperCase();

const report = await scan('x', { now: 1 }); report.times?.first.trim(); renderScan(report);
for (const a of report.attention) if (a.level === 'secret') a.at.at(-1)?.toFixed();
(await verifyChain('x', { host: 'a' })).steps[0].ok === null;
harRequests('x')?.[0].text.trim();
setFormats([{ name: 'a', pattern: 'b', secret: true }]);
// @ts-expect-error a pattern is required
setFormats([{ name: 'a' }]);
setSchemas(['message A {}'], { message: 'A' }).join();
addDetector((t) => (t ? { kind: 'mine', label: 'Mine', confidence: 1, children: [{ label: 'x', input: t }] } : null));
addByteDetector(async (b, _, magic) => (magic ? null : { kind: 'mine', label: `${b.length}`, confidence: 1 }));
