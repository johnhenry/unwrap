// The service worker leaves the selection in session storage, which is memory only and never reaches disk.
async function takeSelection() {
  const { selection } = await chrome.storage.session.get('selection');
  if (selection === undefined) return false;
  await chrome.storage.session.remove('selection');
  if (!$('other').hidden) setCompare(false);
  load(selection); scrollTo({ top: 0 });
  return true;
}
chrome.storage.session.onChanged.addListener((c) => { if (c.selection?.newValue !== undefined) takeSelection(); });
if (!await takeSelection()) show();
