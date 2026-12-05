/* Site Recon Lens — service worker: context menu "Recon this domain". (c) 2026 w8eyzzz — MIT */
importScripts('lib.js');

const MENU_ID = 'srl-recon';

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: MENU_ID,
      title: 'Recon this domain',
      contexts: ['link', 'selection']
    });
  });
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId !== MENU_ID) return;
  const candidates = [info.linkUrl, info.selectionText].filter(Boolean);
  let target = null, lastError = 'No domain found';
  for (const c of candidates) {
    const r = self.SRL.extractDomain(c);
    if (r.ok) { target = r.host; break; }
    lastError = r.error;
  }
  const qs = target ? '?q=' + encodeURIComponent(target) : '?error=' + encodeURIComponent(lastError);
  const opts = { url: chrome.runtime.getURL('popup.html' + qs) };
  if (tab && tab.index != null) opts.index = tab.index + 1;
  if (tab && tab.windowId != null) opts.windowId = tab.windowId;
  chrome.tabs.create(opts);
});
