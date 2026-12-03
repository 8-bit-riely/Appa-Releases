'use strict';

const byId = id => document.getElementById(id);
const address = byId('address');
const go = byId('go');
const star = byId('star');
const panel = byId('saved-links');
const bookmarks = byId('bookmarks');
const filter = byId('filter');
const expand = byId('expand');
const tools = byId('tools');
const findText = byId('find-text');
const tabList = byId('tab-list');
const drafts = new Map();
let currentTab = 1;
let currentMode = '';
let currentURL = '';
let editing = false;
let composing = false;
let submitted = null;
let protectionAction = null;

function send(action, url, tab = currentTab) {
  window.appaNavigation.send({action, tab, url});
}

function label(button, name, hint = name) {
  button.setAttribute('aria-label', name);
  button.title = hint;
}

function scopeKey() {
  return currentMode === 'web' ? currentTab : 'research';
}

// Only ordinary search terms go to Appa Explore. Ambiguous addresses, local paths,
// credential-like strings and failed navigations never fall back to web search.
function destination(value) {
  const text = value.trim();
  if (!text) return {error:'Enter a public HTTPS address or search words.'};
  const normalized = text.normalize('NFKC');
  const looksLikeAddress = /[.:/\\@#\[\]。\uFF61]/u.test(normalized)
    || /^(?:localhost|intranet|router|local)(?:\s|$)/iu.test(normalized);
  if (looksLikeAddress) {
    const url = /^https:\/\//iu.test(text) ? text : 'https://' + text;
    const invalid = {error:'Check the address. Appa opens public HTTPS pages.'};
    if (/[\s\\\u0000-\u001f\u007f]/u.test(text) || new TextEncoder().encode(url).length > 8192) return invalid;
    try {
      const parsed = new URL(url);
      if (parsed.username || parsed.password || !parsed.hostname ||
          (!parsed.hostname.includes('.') && !parsed.hostname.startsWith('[')) ||
          /^[^/?#]+:\/\//u.test(text) && !/^https:\/\//iu.test(text)) return invalid;
    } catch {
      return invalid;
    }
    return {action:'go', url};
  }
  const terms = normalized.replace(/\?$/u, '');
  if (!/^[\p{L}\p{M}\p{N}\p{Zs}’'",()\-]+$/u.test(terms)
      || !/\p{L}/u.test(terms)
      || /\b(?:password|passphrase|passwd|secret|token|bearer|authorization|api[ -]?key|private key|otp|pin)\b/iu.test(terms)
      || /(?:\d[ -]?){8,}|[a-zA-Z0-9]{28,}/u.test(terms)
      || terms.split(/\s+/u).some(word => word.length >= 12 && /\d/u.test(word) && /[A-Za-z]/u.test(word))) {
    return {error:'This may contain private text. Use Saved or enter plain search words.'};
  }
  if (Array.from(text).length > 500) return {error:'Use up to 500 characters for an Appa search.'};
  return {action:'explore-search', url:text, search:true};
}

function updateIntent() {
  const result = destination(address.value);
  const host = hostOf(currentURL);
  const note = editing ? 'Draft. Press Escape to discard.' : 'Search with the current Appa Explore source.';
  byId('address-note').textContent = note + (host ? ' Current site is ' + host + '.' : '');
  byId('draft').hidden = !editing;
  address.setCustomValidity('');
  go.textContent = result.search ? 'Search' : 'Go';
  go.setAttribute('aria-label', result.search ? 'Search Appa' : 'Go');
  go.title = result.error || (result.search ? 'Search using the current Appa Explore source' : 'Open address');
}

function displayAddress() {
  const key = scopeKey();
  editing = drafts.has(key);
  address.value = drafts.get(key) ?? currentURL;
  address.scrollLeft = 0;
  updateIntent();
}

function restoreAddress() {
  drafts.delete(scopeKey());
  submitted = null;
  displayAddress();
}

address.addEventListener('input', () => {
  editing = true;
  submitted = null;
  drafts.set(scopeKey(), address.value);
  updateIntent();
});
address.addEventListener('compositionstart', () => { composing = true; });
address.addEventListener('compositionend', () => { composing = false; });
address.addEventListener('keydown', event => {
  if (event.isComposing || event.keyCode === 229) return;
  if (event.key === 'Escape' && editing) {
    event.preventDefault();
    restoreAddress();
  }
});
byId('navigation').addEventListener('submit', event => {
  event.preventDefault();
  if (composing) return;
  const result = destination(address.value);
  if (result.error) {
    address.setCustomValidity(result.error);
    address.reportValidity();
    return;
  }
  if (result.action === 'explore-search') restoreAddress();
  else submitted = scopeKey();
  send(result.action, result.url);
});

function hostOf(url) {
  if (!url) return '';
  try { return new URL(url).host; } catch { return ''; }
}

function makeTab(id) {
  const item = document.createElement('div');
  item.className = 'tab';
  item.dataset.tab = String(id);
  item.setAttribute('role', 'presentation');
  const select = document.createElement('button');
  select.type = 'button';
  select.setAttribute('role', 'tab');
  select.addEventListener('click', () => send('select-tab', undefined, id));
  const close = document.createElement('button');
  close.type = 'button';
  close.className = 'close-tab';
  close.textContent = '×';
  close.addEventListener('click', () => send('close-tab', undefined, id));
  item.addEventListener('auxclick', event => {
    if (event.button === 1) send('close-tab', undefined, id);
  });
  item.append(select, close);
  return item;
}

function updateOverflow() {
  if (byId('tabs').hidden) return;
  const left = byId('tabs-left');
  const right = byId('tabs-right');
  const fullWidth = tabList.parentElement.clientWidth - 12;
  const overflow = tabList.children.length * 132 + Math.max(0, tabList.children.length - 1) * 4 > fullWidth;
  left.hidden = right.hidden = !overflow;
  left.disabled = tabList.scrollLeft < 1;
  right.disabled = tabList.scrollLeft + tabList.clientWidth >= tabList.scrollWidth - 1;
}
tabList.addEventListener('scroll', updateOverflow);
window.addEventListener('resize', updateOverflow);
for (const [id, step] of [['tabs-left', -1], ['tabs-right', 1]]) {
  byId(id).addEventListener('click', () => tabList.scrollBy(step * tabList.clientWidth * 0.75, 0));
}
tabList.addEventListener('keydown', event => {
  const item = event.target.closest('.tab');
  if (!item || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  if (event.key === 'Delete' && event.target.matches('[role="tab"]')) {
    event.preventDefault();
    item.lastElementChild.click();
    return;
  }
  const targets = {
    ArrowLeft:item.previousElementSibling || tabList.lastElementChild,
    ArrowRight:item.nextElementSibling || tabList.firstElementChild,
    Home:tabList.firstElementChild, End:tabList.lastElementChild
  };
  const target = targets[event.key];
  if (!target) return;
  event.preventDefault();
  target.firstElementChild.focus();
  target.firstElementChild.click();
});

function renderTabs(tabs, reveal) {
  const focused = document.activeElement.closest('.tab');
  const ids = new Set(tabs.map(tab => tab.tab));
  for (const key of drafts.keys()) {
    if (key !== 'research' && !ids.has(key)) {
      drafts.delete(key);
    }
  }
  for (const item of [...tabList.children]) {
    if (!ids.has(Number(item.dataset.tab))) item.remove();
  }
  byId('tabs').hidden = currentMode !== 'web' || tabs.length < 2;
  let selected;
  tabs.forEach((tab, index) => {
    const item = tabList.querySelector('[data-tab="' + tab.tab + '"]') || makeTab(tab.tab);
    if (tabList.children[index] !== item) tabList.insertBefore(item, tabList.children[index] || null);
    const [select, close] = item.children;
    const host = hostOf(tab.url);
    const title = (tab.title || '').replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/gu, '').trim();
    let caption = host || 'New tab';
    if (tab.blocked) caption = 'Blocked · ' + host;
    else if (title && host && title !== host) caption += ' · ' + title;
    if (select.textContent !== caption) select.textContent = caption;
    select.title = caption;
    label(close, 'Close ' + caption);
    const active = currentTab === tab.tab;
    select.setAttribute('aria-selected', String(active));
    select.tabIndex = active ? 0 : -1;
    close.tabIndex = active ? 0 : -1;
    if (active) selected = item;
  });
  updateOverflow();
  if (reveal && selected && !byId('tabs').hidden) selected.scrollIntoView({block:'nearest', inline:'nearest'});
  if (focused && (!focused.isConnected || byId('tabs').hidden)) {
    if (selected && !byId('tabs').hidden) selected.firstElementChild.focus();
    else address.focus();
  }
}

let requestId = 0;
let offset = 0;
let bookmarkTimer;
let bookmarkReady = false;
let saved = false;
let bookmarkRevision = 0;

function updateStar() {
  const name = saved ? 'Remove bookmark' : 'Save bookmark';
  star.disabled = !bookmarkReady || !currentURL;
  star.setAttribute('aria-pressed', String(saved));
  label(star, name);
  byId('more-star').disabled = star.disabled;
  byId('more-star').textContent = name;
}
function showBookmarkError(message) {
  byId('bookmark-error').textContent = message;
  if (panel.hidden) send('bookmarks');
}
function requestBookmarks(action = 'list') {
  const id = ++requestId;
  clearTimeout(bookmarkTimer);
  bookmarkReady = false;
  updateStar();
  const failed = () => {
    if (id !== requestId) return;
    clearTimeout(bookmarkTimer);
    const message = 'Bookmarks are unavailable. Reopen Bookmarks to try again.';
    if (action !== 'list' || !panel.hidden) showBookmarkError(message);
    else star.title = message;
  };
  bookmarkTimer = setTimeout(failed, 5000);
  const request = {action, url:currentURL, offset, requestId:id};
  if (filter.value && action === 'list') request.query = filter.value;
  window.appaNavigation.bookmarks(request).catch(failed);
}
window.addEventListener('appa-bookmarks-result', event => {
  const result = event.detail;
  if (result.requestId !== requestId || currentMode !== 'web') return;
  clearTimeout(bookmarkTimer);
  saved = result.saved;
  bookmarkReady = true;
  updateStar();
  if (result.error) showBookmarkError(result.error);
  offset = result.offset;
  byId('previous').hidden = offset === 0;
  byId('next').hidden = offset + result.items.length >= result.total;
  const links = byId('links');
  links.replaceChildren();
  links.scrollTop = 0;
  if (!result.total) links.textContent = filter.value ? 'No matching bookmarks' : 'No bookmarks yet';
  for (const item of result.items) {
    const button = document.createElement('button');
    button.type = 'button';
    label(button, 'Open ' + item.url, item.url);
    const title = document.createElement('span');
    title.textContent = item.title;
    const url = document.createElement('small');
    url.dir = 'ltr';
    url.textContent = item.url;
    button.append(title, url);
    button.addEventListener('click', () => {
      restoreAddress();
      send('go', item.url);
    });
    links.append(button);
  }
});
star.addEventListener('click', () => {
  byId('bookmark-error').textContent = '';
  filter.value = '';
  offset = 0;
  requestBookmarks(saved ? 'remove' : 'save');
});
bookmarks.addEventListener('click', () => {
  byId('bookmark-error').textContent = '';
  send(panel.hidden ? 'bookmarks' : 'dismiss-bookmarks');
});
filter.addEventListener('input', () => {
  offset = 0;
  byId('bookmark-error').textContent = '';
  requestBookmarks();
});
byId('show-saved').addEventListener('click', () => send('show-saved', filter.value));
byId('close-links').addEventListener('click', () => {
  send('dismiss-bookmarks');
  focusVisible(bookmarks, tools);
});
for (const [id, step] of [['previous', -12], ['next', 12]]) {
  byId(id).addEventListener('click', () => {
    offset = Math.max(0, offset + step);
    requestBookmarks();
  });
}

function focusVisible(preferred, fallback) {
  (preferred.getClientRects().length ? preferred : fallback).focus();
}
for (const action of ['new-tab', 'close-tab', 'reopen-tab', 'research', 'web', 'copy-file', 'expand',
                      'find', 'stop-find', 'zoom-in', 'zoom-out', 'zoom-reset']) {
  byId(action).addEventListener('click', () => {
    if (action === 'stop-find') tools.focus();
    send(action);
  });
}
for (const action of ['back', 'forward', 'reload']) {
  byId(action).addEventListener('click', () => {
    restoreAddress();
    send(action);
  });
}
byId('more-new').addEventListener('click', () => send('new-tab'));
for (const id of ['research', 'back', 'forward', 'reload', 'star', 'bookmarks']) {
  byId('more-' + id).addEventListener('click', () => byId(id).click());
}
// The controller issues a single-use address for the current tab and state.
// Keep it in toolbar memory. It never becomes a link, address draft or bookmark.
function requestProtection(event, enable) {
  if (!event.isTrusted || !protectionAction || protectionAction.enable !== enable ||
      protectionAction.tab !== currentTab || currentMode !== 'web') return;
  if (enable ? byId('resolver-recovery').hidden : byId('commands').hidden) return;
  const {url, tab} = protectionAction;
  protectionAction = null;
  event.currentTarget.disabled = true;
  send('go', url, tab);
}
byId('use-local-protection').addEventListener('click', event => requestProtection(event, true));
byId('require-online-protection').addEventListener('click', event => requestProtection(event, false));
tools.addEventListener('click', () => send(byId('commands').hidden ? 'tools' : 'dismiss-tools'));
byId('close-tools').addEventListener('click', () => {
  send('dismiss-tools');
  tools.focus();
});
for (const action of ['find-next', 'find-previous']) {
  byId(action).addEventListener('click', () => send(action, findText.value));
}
findText.addEventListener('input', event => {
  if (!event.isComposing) send('find-next', findText.value);
});
findText.addEventListener('keydown', event => {
  if (event.key !== 'Enter' || event.isComposing || event.keyCode === 229) return;
  event.preventDefault();
  send(event.shiftKey ? 'find-previous' : 'find-next', findText.value);
});
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && !event.defaultPrevented && !event.isComposing && currentMode === 'web') {
    event.preventDefault();
    if (!byId('commands').hidden) tools.focus();
    else if (!panel.hidden) focusVisible(bookmarks, tools);
    else if (!byId('find-bar').hidden) tools.focus();
    send('escape');
  }
});

let pendingPaint = 0;
function acknowledgePaint(id, switched) {
  if (switched) pendingPaint = 0;
  if (!Number.isInteger(id) || id <= 0 || id === pendingPaint) return;
  pendingPaint = id;
  // A switched document stays covered until the matching trusted address has
  // had a frame to paint. Never let an older frame reveal a newer selection.
  requestAnimationFrame(() => requestAnimationFrame(() => {
    if (pendingPaint !== id) return;
    window.appaNavigation.painted(id).then(() => {
      if (pendingPaint === id) pendingPaint = 0;
    }).catch(() => {
      if (pendingPaint === id) {
        pendingPaint = 0;
        byId('status').textContent = 'Could not show the page. Select the tab again.';
      }
    });
  }));
}

window.addEventListener('appa-state', event => {
  const state = event.detail;
  const onWeb = state.mode === 'web';
  const block = onWeb && state.blocked;
  const switched = currentMode !== state.mode || currentTab !== state.tab;
  const url = onWeb ? state.url : '';
  const changed = switched || currentURL !== url;
  const opening = panel.hidden && state.bookmarks;
  const showingTools = byId('commands').hidden && state.tools;
  const finding = onWeb && state.finding && !state.tools && !state.bookmarks;
  currentTab = state.tab;
  currentMode = state.mode;
  currentURL = url;
  const accepted = submitted !== null && (changed || block || state.discardDraft || state.status === 'Loading…');
  if (accepted) {
    drafts.delete(submitted);
    submitted = null;
  }
  if (state.discardDraft && !switched) drafts.delete(scopeKey());
  if (changed || accepted || state.discardDraft) displayAddress();

  document.body.classList.toggle('expanded', state.expanded);
  document.body.classList.toggle('compact', state.compact);
  document.body.classList.toggle('on-web', onWeb);
  renderTabs(state.tabs, switched);
  byId('protection').hidden = !block;
  byId('blocked-title').textContent = block && (['unknown','unavailable','unclassified','resolver-offline','resolver-tls','resolver-invalid'].includes(block.verdict) || block.verdict.startsWith('resolver-win-'))
    ? 'Site could not be opened' : 'Site blocked';
  byId('blocked-host').textContent = block ? block.host : '';
  byId('blocked-reason').textContent = block ? block.reason : '';
  const local = onWeb && state.localProtection === true;
  const offer = state.protectionAction;
  protectionAction = null;
  if (onWeb && Number.isSafeInteger(currentTab) && currentTab > 0 && offer &&
      typeof offer.url === 'string' && /^appa-settings:live-web\/[A-Za-z0-9_-]{1,256}$/.test(offer.url) &&
      ((offer.enable === true && !local && block && block.verdict === 'resolver-offline') ||
       (offer.enable === false && local && state.tools === true))) {
    protectionAction = {url:offer.url, enable:offer.enable, tab:currentTab};
  }
  const canEnable = protectionAction?.enable === true;
  const canRestore = protectionAction?.enable === false;
  byId('resolver-recovery').hidden = !canEnable;
  byId('use-local-protection').disabled = !canEnable;
  byId('require-online-protection').hidden = !canRestore;
  byId('require-online-protection').disabled = !canRestore;
  byId('local-protection-status').hidden = !local;
  tools.title = local ? 'Browser tools · Local fallback enabled' : 'Browser tools';
  label(expand, state.expanded ? 'Restore window' : 'Expand Live Web',
        state.expanded ? 'Restore window (Esc or F11)' : 'Expand Live Web (F11)');
  star.hidden = bookmarks.hidden = expand.hidden = tools.hidden = byId('new-tab').hidden = !onWeb;
  panel.hidden = !onWeb || !state.bookmarks;
  bookmarks.setAttribute('aria-expanded', String(!panel.hidden));
  byId('commands').hidden = !onWeb || !state.tools;
  tools.setAttribute('aria-expanded', String(!byId('commands').hidden));
  byId('reopen-tab').disabled = !state.canReopen;
  byId('zoom-reset').textContent = state.zoom + '%';
  byId('zoom-reset').setAttribute('aria-label', 'Reset zoom, currently ' + state.zoom + '%');
  byId('find').disabled = !url;
  byId('close-tab').title = state.tabs.length === 1 ? 'Close tab and return to Research (Ctrl+W)' : 'Close tab (Ctrl+W)';
  if (finding && (switched || byId('find-bar').hidden)) findText.value = state.findQuery || '';
  byId('find-bar').hidden = !finding;
  byId('find-status').textContent = finding && state.findQuery === findText.value ? state.findStatus : '';
  if (changed || panel.hidden && !state.tools) filter.value = '';
  if (changed) {
    ++requestId;
    clearTimeout(bookmarkTimer);
    saved = false;
    byId('bookmark-error').textContent = '';
    byId('links').replaceChildren();
  }
  if (onWeb && (changed || state.bookmarkRevision !== bookmarkRevision || (opening && !byId('bookmark-error').textContent))) {
    offset = 0;
    requestBookmarks();
  }
  bookmarkRevision = state.bookmarkRevision;

  // Only the committed URL supplies the trusted origin, including its port.
  const host = hostOf(currentURL);
  for (const id of ['site-origin', 'active-host']) {
    const origin = byId(id);
    origin.textContent = host;
    origin.title = host ? 'Current site · ' + host : '';
    origin.hidden = !host;
  }
  byId('status').textContent = state.status;
  byId('context').textContent = onWeb ? state.context + ' browsing' : 'Research workspace';
  byId('research').setAttribute('aria-pressed', String(!onWeb));
  byId('web').setAttribute('aria-pressed', String(onWeb));
  byId('copy-file').hidden = !onWeb || !state.file;
  byId('back').disabled = byId('more-back').disabled = !onWeb || !state.back;
  byId('forward').disabled = byId('more-forward').disabled = !onWeb || !state.forward;
  byId('reload').disabled = byId('more-reload').disabled = !onWeb || !(state.retry || state.url);
  if (opening) filter.focus();
  if (showingTools) (url ? byId('find') : byId('close-tab')).focus();
  acknowledgePaint(state.transitionId, switched);
});
window.addEventListener('appa-address-focus', () => {
  address.focus();
  address.select();
});
window.addEventListener('appa-find-focus', () => {
  findText.focus();
  findText.select();
});
window.addEventListener('DOMContentLoaded', () => {
  if (typeof require === 'undefined' && typeof process === 'undefined' && window.trustedTypes &&
      Object.isFrozen(window.appaNavigation) && address && byId('research')) {
    void fetch('/native/ready', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'});
  }
});
