'use strict';
// Bump this version when publishing a new app shell.
const CACHE = 'aws-drill-shell-20261206-v3';
const SHELL = ['./index.html', './promo-links.js', './manifest.webmanifest', './icons/icon.svg', './icons/icon-192.png', './icons/icon-512.png'];
self.addEventListener('install', event => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    await cache.addAll(SHELL.filter(url => url !== './promo-links.js'));
    try { await cache.add('./promo-links.js'); } catch { /* optional promotion data */ }
    // Missing question data must not prevent the shell from installing.
    try { await cache.add('./questions.js'); } catch { /* supplied later by owner */ }
    await self.skipWaiting();
  })());
});
self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    for (const name of await caches.keys()) {
      if (name.startsWith('aws-drill-shell-') && name !== CACHE) await caches.delete(name);
    }
    await self.clients.claim();
  })());
});
self.addEventListener('fetch', event => {
  const request = event.request;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  const local = url.origin === self.location.origin && url.href.startsWith(self.registration.scope);
  const font = ['fonts.googleapis.com', 'fonts.gstatic.com'].includes(url.hostname);
  if (!local && !font) return;
  if (url.searchParams.get('sample') === '1' || url.pathname.includes('/dev/')) return;
  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    // Network first: fresh BANK and shell online, saved copies offline.
    try {
      const response = await fetch(request);
      if (response.ok || (font && response.type === 'opaque')) await cache.put(request, response.clone());
      if (response.ok || response.type === 'opaque') return response;
      return (await cache.match(request)) || response;
    } catch {
      const cached = await cache.match(request);
      if (cached) return cached;
      if (request.mode === 'navigate') return (await cache.match('./index.html')) || Response.error();
      return Response.error();
    }
  })());
});
