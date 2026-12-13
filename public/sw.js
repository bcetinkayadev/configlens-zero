'use strict';

const CACHE = 'configlens-zero-shell-v2';
const SHELL = ['./', './index.html', './manifest.webmanifest'];
const STATIC_DESTINATIONS = new Set(['script', 'style', 'worker', 'font', 'image', 'manifest']);

self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE)
      .then(cache => cache.addAll(SHELL))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(key => key !== CACHE).map(key => caches.delete(key))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', event => {
  const request = event.request;
  if (request.method !== 'GET') return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  // Cache only the application shell and static app assets. Never cache arbitrary
  // fetches or user-selected configuration content.
  const isNavigation = request.mode === 'navigate';
  const isStaticAsset = STATIC_DESTINATIONS.has(request.destination)
    || url.pathname.endsWith('/index.html')
    || url.pathname.endsWith('/manifest.webmanifest');
  if (!isNavigation && !isStaticAsset) return;

  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const cached = await cache.match(request);
    if (cached) return cached;

    try {
      const response = await fetch(request);
      if (response.ok && response.type === 'basic') {
        await cache.put(request, response.clone());
      }
      return response;
    } catch {
      if (isNavigation) {
        return (await cache.match('./index.html')) || new Response('Application shell is not cached yet.', { status: 503 });
      }
      return new Response('Offline asset is not cached.', { status: 503 });
    }
  })());
});
