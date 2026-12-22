chrome.runtime.onInstalled.addListener(async () => {
  await chrome.contextMenus.removeAll();
  chrome.contextMenus.create({ id: 'selection', title: 'Unwrap selection', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'link', title: 'Unwrap link', contexts: ['link'] });
  await chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });
});

// The menu hands over the selection with its line breaks removed. Reading it from the page keeps them,
// which matters for certificates, HTTP messages and logs. Some pages refuse, so fall back to the menu's copy.
async function selectedText(info, tab) {
  try {
    const [hit] = await chrome.scripting.executeScript({
      target: { tabId: tab.id, frameIds: [info.frameId ?? 0] },
      func: () => {
        const e = document.activeElement;
        if (e && /^(TEXTAREA|INPUT)$/.test(e.tagName) && e.type !== 'password' && e.selectionStart !== e.selectionEnd) return e.value.slice(e.selectionStart, e.selectionEnd);
        return String(getSelection());
      },
    });
    if (hit?.result?.trim()) return hit.result;
  } catch (e) { console.info('Using the menu selection:', e.message); }
  return info.selectionText ?? '';
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const opening = chrome.sidePanel.open({ windowId: tab.windowId }); // must start before any await, while the click still counts
  opening.catch(() => {}); // reported below, once the selection is saved
  const selection = info.menuItemId === 'link' ? info.linkUrl : await selectedText(info, tab);
  await chrome.storage.session.set({ selection });
  try { await opening; } catch (e) { console.warn('The side panel did not open:', e.message); }
});
