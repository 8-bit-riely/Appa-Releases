'use strict';
// Only the interface is eligible for this cache. Queries, sources, model
// responses, and all API routes always bypass the service worker.
const CACHE = 'appa-shell-offline-library-v1';
const SHELL = ['/', '/index.html', '/style.css', '/app.js', '/library.js', '/import-worker.js', '/theme.js', '/manifest.webmanifest', '/icons/appa.svg', '/icons/appa-compact.svg', '/icons/appa-original.png', '/icons/appa-192.png', '/icons/appa-512.png'];
const ALLOWED = new Set(SHELL);
self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(SHELL)));
});
self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(key => key.startsWith('appa-shell-') && key !== CACHE).map(key => caches.delete(key)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', event => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin || url.search || !ALLOWED.has(url.pathname)) return;
  event.respondWith(fetch(request).then(response => {
    if (response.ok && response.type === 'basic') {
      const copy = response.clone();
      event.waitUntil(caches.open(CACHE).then(cache => cache.put(request, copy)));
    }
    return response;
  }).catch(() => caches.match(request).then(cached => cached || Response.error())));
});
