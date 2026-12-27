"""Offline PWA verification: manifest, icons, service worker security, and HTTP routes."""
import http.client
import importlib.util
import json
from pathlib import Path
import re
import secrets
import struct
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

import access
import enrollment
import monitor
import server
import sources

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / 'static'
PNG_SIG = b'\x89PNG\r\n\x1a\n'
FORBIDDEN_PNG_CHUNKS = {b'tEXt', b'iTXt', b'zTXt', b'eXIf', b'tIME'}
EXPECTED_ICONS = {
    'icon-192.png': (192, 192),
    'icon-512.png': (512, 512),
    'icon-maskable-512.png': (512, 512),
    'apple-touch-icon.png': (180, 180),
}
PWA_PATHS = (
    '/manifest.webmanifest',
    '/sw.js',
    '/icon-192.png',
    '/icon-512.png',
    '/icon-maskable-512.png',
    '/apple-touch-icon.png',
)


def parse_png(data):
    if not data.startswith(PNG_SIG) or len(data) < 33:
        raise AssertionError('Invalid PNG signature or truncated file')
    width, height = struct.unpack('>II', data[16:24])
    chunks = []
    pos = 8
    while pos < len(data):
        length = struct.unpack('>I', data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        chunks.append(ctype)
        pos += 12 + length
    return width, height, chunks


class PwaAssetTests(unittest.TestCase):
    def test_manifest_fields_and_icons(self):
        raw = (STATIC / 'manifest.webmanifest').read_text(encoding='utf-8')
        manifest = json.loads(raw)
        self.assertEqual(manifest['id'], '/')
        self.assertEqual(manifest['start_url'], '/')
        self.assertEqual(manifest['scope'], '/')
        self.assertEqual(manifest['display'], 'standalone')
        self.assertEqual(manifest['orientation'], 'any')
        self.assertEqual(manifest['name'], 'Mantispa')
        self.assertEqual(manifest['short_name'], 'Mantispa')
        self.assertEqual(manifest['description'], 'Unified VPS Telemetry & Multi-Client Subscriptions')
        self.assertRegex(manifest['background_color'], r'^#[0-9a-fA-F]{6}$')
        self.assertRegex(manifest['theme_color'], r'^#[0-9a-fA-F]{6}$')

        icons = {urlsplit(item['src']).path: item for item in manifest['icons']}
        self.assertIn('/icon-192.png', icons)
        self.assertIn('/icon-512.png', icons)
        self.assertIn('/icon-maskable-512.png', icons)
        self.assertEqual(icons['/icon-192.png']['sizes'], '192x192')
        self.assertEqual(icons['/icon-192.png']['purpose'], 'any')
        self.assertEqual(icons['/icon-512.png']['sizes'], '512x512')
        self.assertEqual(icons['/icon-512.png']['purpose'], 'any')
        self.assertEqual(icons['/icon-maskable-512.png']['sizes'], '512x512')
        self.assertEqual(icons['/icon-maskable-512.png']['purpose'], 'maskable')
        for item in manifest['icons']:
            self.assertEqual(item['type'], 'image/png')
            self.assertTrue((STATIC / urlsplit(item['src']).path.lstrip('/')).is_file())

    def test_png_headers_dimensions_and_clean_metadata(self):
        for filename, expected_size in EXPECTED_ICONS.items():
            with self.subTest(icon=filename):
                raw = (STATIC / filename).read_bytes()
                width, height, chunks = parse_png(raw)
                self.assertEqual((width, height), expected_size)
                self.assertEqual(chunks[0], b'IHDR')
                self.assertEqual(chunks[-1], b'IEND')
                self.assertFalse(set(chunks) & FORBIDDEN_PNG_CHUNKS)
                self.assertTrue(set(chunks) <= {b'IHDR', b'IDAT', b'IEND'})

    def test_service_worker_security_policy(self):
        sw = (STATIC / 'sw.js').read_text(encoding='utf-8')
        self.assertIn("addEventListener('install'", sw)
        self.assertIn('skipWaiting', sw)
        self.assertIn("addEventListener('activate'", sw)
        self.assertIn('clients.claim', sw)
        self.assertIn("addEventListener('fetch'", sw)
        for sensitive_prefix in ('/gate/', '/sub/', '/probe/'):
            self.assertIn(sensitive_prefix, sw)
        # Strict no-cache invariant: never open/put/add into CacheStorage
        for forbidden in ('caches.open', '.put(', '.add(', '.addAll('):
            self.assertNotIn(forbidden, sw)

    def test_index_html_pwa_head_tags(self):
        html = (STATIC / 'index.html').read_text(encoding='utf-8')
        required_snippets = (
            'viewport-fit=cover',
            'rel="manifest" href="/manifest.webmanifest"',
            'href="/icon-192.png',
            'href="/icon-512.png',
            'rel="apple-touch-icon"',
            'href="/apple-touch-icon.png',
            'name="theme-color"',
            'name="mobile-web-app-capable" content="yes"',
            'name="apple-mobile-web-app-capable" content="yes"',
            'name="apple-mobile-web-app-status-bar-style"',
            'name="apple-mobile-web-app-title" content="Mantispa"',
            '<title>Mantispa</title>',
        )
        for snippet in required_snippets:
            self.assertIn(snippet, html)


class PwaHttpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        private = root / 'private'
        private.mkdir(mode=0o700)
        self.password = secrets.token_urlsafe(24).encode()
        (private / 'password').write_bytes(self.password)
        (private / 'password').chmod(0o600)

        p1 = patch.object(sources, 'CONFIG', private)
        p2 = patch.object(access, 'CONFIG', private)
        p3 = patch.object(monitor, 'STATE', root / 'state')
        for p in (p1, p2, p3):
            p.start()
            self.addCleanup(p.stop)

    def _start_server(self, handler_cls=server.Handler):
        httpd = server.Server(('127.0.0.1', 0), handler_cls)
        self.addCleanup(httpd.server_close)
        httpd.gate = access.Access()
        httpd.monitor = monitor.Monitor('test')
        self.addCleanup(httpd.monitor.close)
        thread = threading.Thread(target=httpd.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        self.addCleanup(httpd.shutdown)
        return httpd

    def _req(self, port, method, path, headers=None, body=None):
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
        conn.request(method, path, body=body, headers=headers or {})
        res = conn.getresponse()
        data = res.read()
        conn.close()
        return res, data

    def test_unauthenticated_pwa_routes_and_headers_on_server(self):
        httpd = self._start_server(server.Handler)
        port = httpd.server_port

        # Manifest without login cookie
        res, body = self._req(port, 'GET', '/manifest.webmanifest')
        self.assertEqual(res.status, 200)
        self.assertEqual(res.getheader('Content-Type'), 'application/manifest+json; charset=utf-8')
        self.assertEqual(res.getheader('Cache-Control'), 'no-cache')
        csp = res.getheader('Content-Security-Policy') or ''
        self.assertIn("manifest-src 'self'", csp)
        self.assertIn("worker-src 'self'", csp)
        self.assertIn("img-src 'self' data:", csp)
        self.assertEqual(json.loads(body)['display'], 'standalone')

        # Service Worker without login cookie
        res, body = self._req(port, 'GET', '/sw.js')
        self.assertEqual(res.status, 200)
        self.assertEqual(res.getheader('Content-Type'), 'application/javascript; charset=utf-8')
        self.assertEqual(res.getheader('Cache-Control'), 'no-cache')
        self.assertEqual(res.getheader('Service-Worker-Allowed'), '/')
        self.assertIn(b'skipWaiting', body)

        # PNG icons without login cookie (bare and cache-busted, even with cross-site Sec-Fetch-Site)
        for filename, expected_size in EXPECTED_ICONS.items():
            disk_bytes = (STATIC / filename).read_bytes()
            for req_path in ('/' + filename, '/' + filename + '?v=1.6.2'):
                res, body = self._req(port, 'GET', req_path, headers={'Sec-Fetch-Site': 'cross-site'})
                self.assertEqual(res.status, 200)
                self.assertEqual(res.getheader('Content-Type'), 'image/png')
                self.assertEqual(res.getheader('Cache-Control'), 'public, no-cache')
                etag = res.getheader('ETag')
                self.assertTrue(etag and etag.startswith('"') and etag.endswith('"'))
                self.assertEqual(body, disk_bytes)
                w, h, chunks = parse_png(body)
                self.assertEqual((w, h), expected_size)
                self.assertTrue(set(chunks) <= {b'IHDR', b'IDAT', b'IEND'})
                res304, body304 = self._req(
                    port, 'GET', req_path,
                    headers={'Sec-Fetch-Site': 'cross-site', 'If-None-Match': etag},
                )
                self.assertEqual(res304.status, 304)
                self.assertEqual(body304, b'')
                self.assertEqual(res304.getheader('ETag'), etag)

        # Authenticated endpoints remain strictly protected (401 without cookie)
        for gate_path in ('/gate/status', '/gate/sources', '/gate/subs'):
            res, _ = self._req(port, 'GET', gate_path)
            self.assertEqual(res.status, 401)
        res, _ = self._req(
            port, 'POST', '/gate/login',
            headers={'Origin': 'https://evil.example.com', 'Content-Type': 'text/plain'},
            body=self.password,
        )
        self.assertEqual(res.status, 403)

    def test_unauthenticated_pwa_routes_on_nas_server(self):
        nas_path = ROOT / 'nas_server.py'
        if not nas_path.is_file():
            nas_path = ROOT / 'deployment' / 'unraid' / 'nas_server.py'
        self.assertTrue(nas_path.is_file(), 'nas_server.py not found')

        with patch.object(enrollment, 'public_url', return_value='https://monitor.example.com'):
            spec = importlib.util.spec_from_file_location('test_nas_server_mod', nas_path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)

        with patch.object(mod, '_resolve_target_ips', return_value={'127.0.0.1'}):
            mod.PROXY_RESOLVER.clear()
            httpd = self._start_server(mod.SiteHandler)
            port = httpd.server_port
            proxy_headers = {
                'Host': 'monitor.example.com',
                'X-Forwarded-Proto': 'https',
            }

            # All PWA routes succeed unauthenticated behind reverse proxy
            res, body = self._req(port, 'GET', '/manifest.webmanifest', headers=proxy_headers)
            self.assertEqual(res.status, 200)
            self.assertEqual(res.getheader('Content-Type'), 'application/manifest+json; charset=utf-8')
            self.assertEqual(res.getheader('Cache-Control'), 'no-cache')
            self.assertEqual(json.loads(body)['id'], '/')

            res, _ = self._req(port, 'GET', '/sw.js', headers=proxy_headers)
            self.assertEqual(res.status, 200)
            self.assertEqual(res.getheader('Content-Type'), 'application/javascript; charset=utf-8')
            self.assertEqual(res.getheader('Cache-Control'), 'no-cache')
            self.assertEqual(res.getheader('Service-Worker-Allowed'), '/')

            for filename in EXPECTED_ICONS:
                for req_path in ('/' + filename, '/' + filename + '?v=1.6.2'):
                    res, body = self._req(
                        port, 'GET', req_path,
                        headers={**proxy_headers, 'Sec-Fetch-Site': 'cross-site'},
                    )
                    self.assertEqual(res.status, 200)
                    self.assertEqual(res.getheader('Content-Type'), 'image/png')
                    self.assertEqual(res.getheader('Cache-Control'), 'public, no-cache')
                    self.assertTrue(res.getheader('ETag'))
                    self.assertTrue(body.startswith(PNG_SIG))

            # /gate/* still requires session cookie (401)
            res, _ = self._req(port, 'GET', '/gate/status', headers=proxy_headers)
            self.assertEqual(res.status, 401)

            # Wrong Host or missing X-Forwarded-Proto still rejected (403)
            res, _ = self._req(port, 'GET', '/manifest.webmanifest', headers={'Host': 'evil.example.com', 'X-Forwarded-Proto': 'https'})
            self.assertEqual(res.status, 403)

            # Authenticated reorder behind nas_server HTTPS proxy works end-to-end
            sid_a = httpd.monitor.change({'action': 'add', 'kind': 'vps', 'push': True, 'name': 'Node A', 'revision': 0})
            sid_b = httpd.monitor.change({'action': 'add', 'kind': 'vps', 'push': True, 'name': 'Node B', 'revision': 1})
            res, _ = self._req(
                port, 'POST', '/gate/login',
                headers={**proxy_headers, 'Origin': 'https://monitor.example.com', 'Content-Type': 'text/plain'},
                body=self.password,
            )
            self.assertEqual(res.status, 200)
            cookie = res.getheader('Set-Cookie')
            self.assertIn('Secure', cookie)
            auth_hdr = {
                **proxy_headers,
                'Origin': 'https://monitor.example.com',
                'Cookie': cookie.split(';')[0],
                'Content-Type': 'application/json',
            }
            desired = [sid_b, sid_a]
            res, raw = self._req(
                port, 'POST', '/gate/services',
                headers=auth_hdr,
                body=json.dumps({'action': 'reorder', 'order': desired, 'revision': 2}).encode(),
            )
            self.assertEqual(res.status, 200)
            self.assertEqual([c['id'] for c in json.loads(raw)['cards']], desired)
            res, raw = self._req(port, 'GET', '/gate/status', headers={**proxy_headers, 'Cookie': cookie.split(';')[0]})
            self.assertEqual(res.status, 200)
            self.assertEqual([c['id'] for c in json.loads(raw)['cards']], desired)


if __name__ == '__main__':
    unittest.main()
