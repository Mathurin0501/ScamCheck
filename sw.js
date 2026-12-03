'use strict';

const scope = self.registration.scope;
const prefix = 'scamcheck-static:' + scope + ':';
const cacheName = prefix + '2';
const url = path => new URL(path, scope).href;
const entry = url('./index.html');
const assets = new Set([
  './index.html', './styles.css', './logo.png', './install.js', './manifest.webmanifest',
  './icon-192.png', './icon-512.png', './analyse.js', './app.js', './files.js',
  './pdf-content.js', './zip-content.js', './file-scan.js', './file-ui.js', './file-worker.js'
].map(url));

self.addEventListener('install', event => {
  event.waitUntil(caches.open(cacheName).then(cache => cache.addAll(
    [...assets].map(asset => new Request(asset, { cache: 'reload' }))
  )));
});

self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    const names = await caches.keys();
    await Promise.all(names.filter(name => name.startsWith(prefix) && name !== cacheName)
      .map(name => caches.delete(name)));
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', event => {
  const request = event.request;
  if (request.method !== 'GET') return;
  const isEntry = request.mode === 'navigate' && (request.url === scope || request.url === entry);
  if (!isEntry && !assets.has(request.url)) return;
  const key = isEntry ? entry : request.url;
  event.respondWith((async () => {
    try {
      // Keep deployed project files current when a connection is available.
      const response = await fetch(request);
      if (response.ok && response.type === 'basic' && !response.redirected) {
        try {
          const cache = await caches.open(cacheName);
          await cache.put(key, response.clone());
        } catch {
          // A storage error does not prevent normal online access.
        }
      }
      return response;
    } catch {
      return (await caches.match(key, { cacheName })) || Response.error();
    }
  })());
});
