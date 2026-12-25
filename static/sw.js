'use strict';

// Minimal pass-through Service Worker for PWA installability.
// Security policy: never cache or intercept /gate/*, /sub/*, /probe/*,
// cookies, credentials, or any dynamic/sensitive payloads.

const SAFE_SHELL_PATHS = new Set([
  '/',
  '/site.css',
  '/app.js',
  '/manifest.webmanifest',
  '/icon-192.png',
  '/icon-512.png',
  '/icon-maskable-512.png',
  '/apple-touch-icon.png',
]);

self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.map(key => caches.delete(key))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;

  let url;
  try {
    url = new URL(req.url);
  } catch {
    return;
  }

  if (url.origin !== self.location.origin) return;

  const p = url.pathname;
  if (p.startsWith('/gate/') || p.startsWith('/sub/') || p.startsWith('/probe/')) {
    return;
  }

  if (!SAFE_SHELL_PATHS.has(p)) return;

  event.respondWith(fetch(req));
});
