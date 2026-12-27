"""Loopback preview or a container with a loopback-only published port."""
import hashlib
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import sys
import threading
from urllib.parse import parse_qs, urlsplit

import access
import auth
import catalog
import enrollment
from monitor import Monitor
import sub_parser
import subscriptions

PORT = 8080
STATIC = Path(__file__).resolve().parent/'static'
FILES = {
    '/': ('index.html', 'text/html'),
    '/site.css': ('site.css', 'text/css'),
    '/app.js': ('app.js', 'text/javascript'),
    '/manifest.webmanifest': ('manifest.webmanifest', 'application/manifest+json'),
    '/sw.js': ('sw.js', 'application/javascript'),
    '/icon-192.png': ('icon-192.png', 'image/png'),
    '/icon-512.png': ('icon-512.png', 'image/png'),
    '/icon-maskable-512.png': ('icon-maskable-512.png', 'image/png'),
    '/apple-touch-icon.png': ('apple-touch-icon.png', 'image/png'),
}
PWA_ICON_PATHS = frozenset({
    '/icon-192.png',
    '/icon-512.png',
    '/icon-maskable-512.png',
    '/apple-touch-icon.png',
})
PWA_PUBLIC_PATHS = frozenset({
    '/manifest.webmanifest',
    '/sw.js',
    *PWA_ICON_PATHS,
})


def is_pwa_public_path(raw_path):
    if raw_path in PWA_PUBLIC_PATHS:
        return True
    return urlsplit(raw_path).path in PWA_ICON_PATHS


def _static_file_key(raw_path):
    if raw_path in FILES:
        return raw_path
    path = urlsplit(raw_path).path
    return path if path in PWA_ICON_PATHS else None
COOKIE = 'vm_gate_8080'
_SUBS_INIT_LOCK = threading.Lock()
_AUTH_INIT_LOCK = threading.Lock()
SUB_MAX_BODY = 72000
AUTH_MAX_BODY = 16384


class Server(ThreadingHTTPServer):
    request_queue_size = 64

    def handle_error(self, request, client_address):
        pass  # Never print request headers, endpoints or upstream exceptions.

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(15)
        return sock, addr


class Handler(BaseHTTPRequestHandler):
    server_version = 'Monitor'
    sys_version = ''

    def log_message(self, *args):
        pass

    def reply(self, status, obj=None, mime='application/json', cookie=None,
              cache_control='private, no-store', extra_headers=None):
        body = b'' if status == 304 else (obj if isinstance(obj, bytes) else json.dumps(obj or {}).encode())
        self.send_response(status)
        if status != 304:
            content_type = mime if mime.startswith('image/') else mime+'; charset=utf-8'
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.send_header('Cache-Control', cache_control)
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
        self.send_header('Content-Security-Policy', "default-src 'none'; script-src 'self'; "
                         "style-src 'self'; img-src 'self' data:; connect-src 'self'; "
                         "manifest-src 'self'; worker-src 'self'; base-uri 'none'; "
                         "form-action 'none'; frame-ancestors 'none'")
        if self.is_https():
            self.send_header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        if cookie is not None:
            age = access.LIFETIME if cookie else 0
            self.send_header('Set-Cookie', f'{COOKIE}={cookie}; Path=/gate/; '
                             f'Max-Age={age}; HttpOnly; SameSite=Strict')
        self.end_headers()
        if status != 304 and body:
            self.wfile.write(body)

    def allowed(self):
        host = self.headers.get('Host')
        port = self.server.server_port
        if host not in (f'127.0.0.1:{port}', f'localhost:{port}'):
            return False
        origin = self.headers.get('Origin')
        if origin or self.command == 'POST':
            return origin == 'http://'+host
        return (self.headers.get('Sec-Fetch-Site') in (None, 'none', 'same-origin')
                or self.path == '/'
                or is_pwa_public_path(self.path))

    def token(self):
        c = SimpleCookie(self.headers.get('Cookie',''))
        return c[COOKIE].value if COOKIE in c else ''

    def get_subs(self):
        subs = getattr(self.server, 'subs', None)
        if subs is None:
            with _SUBS_INIT_LOCK:
                subs = getattr(self.server, 'subs', None)
                if subs is None:
                    mon = getattr(self.server, 'monitor', None)
                    state_dir = getattr(mon, 'state_dir', None)
                    subs = subscriptions.SubscriptionManager(state_dir=state_dir)
                    if mon is not None:
                        try:
                            subs.update_health(subscriptions.health_from_monitor_view(mon.view()))
                            subs.update_known_ips(mon.known_exit_ips())
                            mon.health_listener = subs.update_health
                            mon.known_ips_listener = subs.update_known_ips
                        except Exception:
                            pass
                    self.server.subs = subs
        return subs

    def current_vps_options(self):
        mon = getattr(self.server, 'monitor', None)
        if mon is None:
            return []
        subs = self.get_subs()
        if subs is not None:
            try:
                subs.update_known_ips(mon.known_exit_ips())
            except Exception:
                pass
        try:
            health = subscriptions.health_from_monitor_view(mon.view())
            if subs is not None:
                subs.update_health(health)
            return [
                {'id': v['id'], 'name': v['name'], 'status': v['status'], 'quotaExhausted': v['quotaExhausted']}
                for v in health.values()
            ]
        except Exception:
            return []

    def export_origin(self):
        pub = enrollment.public_url()
        if pub.startswith('https://'):
            return pub
        host = self.headers.get('Host')
        if host:
            return 'http://' + host
        return f'http://127.0.0.1:{self.server.server_port}'

    def get_auth(self):
        mgr = getattr(self.server, 'auth', None)
        if mgr is None:
            with _AUTH_INIT_LOCK:
                mgr = getattr(self.server, 'auth', None)
                if mgr is None:
                    mon = getattr(self.server, 'monitor', None)
                    state_dir = getattr(mon, 'state_dir', None)
                    mgr = auth.AuthManager(state_dir=state_dir)
                    self.server.auth = mgr
        return mgr

    def expected_origin(self):
        host = self.headers.get('Host')
        if host:
            return 'http://' + host
        return f'http://127.0.0.1:{self.server.server_port}'

    def expected_rp_id(self):
        return urlsplit(self.expected_origin()).hostname or 'localhost'

    def is_https(self):
        return self.trust_proxy() and self.headers.get('X-Forwarded-Proto') == 'https'

    def _read_chunked_body(self, max_bytes):
        buf = bytearray()
        while True:
            line = self.rfile.readline(64)
            if not line or not line.endswith(b'\n'):
                return None
            size_token = line.split(b';', 1)[0].strip()
            if not size_token or len(size_token) > 16:
                return None
            try:
                chunk_size = int(size_token, 16)
            except ValueError:
                return None
            if chunk_size < 0 or len(buf) + chunk_size > max_bytes:
                return None
            if chunk_size == 0:
                for _ in range(32):
                    trailer = self.rfile.readline(4096)
                    if not trailer:
                        return None
                    if trailer in (b'\r\n', b'\n'):
                        return bytes(buf)
                return None
            chunk = self.rfile.read(chunk_size)
            if len(chunk) != chunk_size:
                return None
            if self.rfile.read(2) != b'\r\n':
                return None
            buf.extend(chunk)

    def read_raw_body(self, max_bytes, *, allow_empty=False, require_framing=False):
        te_vals = self.headers.get_all('Transfer-Encoding', [])
        cl_vals = self.headers.get_all('Content-Length', [])
        if len(te_vals) > 1 or len(cl_vals) > 1:
            return None
        if te_vals:
            if cl_vals or te_vals[0].strip().lower() != 'chunked':
                return None
            data = self._read_chunked_body(max_bytes)
            if data is None:
                return None
            if not data and not allow_empty:
                return None
            return data
        size = cl_vals[0].strip() if cl_vals else ''
        if not size:
            if require_framing or not allow_empty:
                return None
            return b''
        if not size.isdigit() or len(size) > 6:
            return None
        n = int(size)
        if n == 0:
            return b'' if allow_empty else None
        if n > max_bytes:
            return None
        data = self.rfile.read(n)
        return data if len(data) == n else None

    def drain_get_chunked_if_present(self):
        te_vals = self.headers.get_all('Transfer-Encoding', [])
        if not te_vals:
            return True
        if len(te_vals) > 1 or self.headers.get_all('Content-Length', []):
            return False
        if te_vals[0].strip().lower() != 'chunked':
            return False
        return self._read_chunked_body(0) == b''

    def read_json_body(self, max_bytes=AUTH_MAX_BODY, *, allow_empty=False):
        raw = self.read_raw_body(max_bytes, allow_empty=allow_empty)
        if raw is None:
            return None
        if not raw:
            return {} if allow_empty else None
        if self.headers.get_content_type() != 'application/json':
            return None
        try:
            body = json.loads(raw)
        except Exception:
            return None
        return body if isinstance(body, dict) else None

    def trust_proxy(self):
        return os.environ.get('MONITOR_TRUST_PROXY') == '1'

    def client_ip(self):
        return subscriptions.resolve_client_ip(
            self.headers, self.client_address[0], trust_proxy=self.trust_proxy()
        )

    def reply_sub(self, status, body, mime, filename=''):
        self.send_response(status)
        self.send_header('Content-Type', mime + '; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.send_header('Cache-Control', 'no-store, no-cache, must-revalidate')
        self.send_header('Pragma', 'no-cache')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        if self.is_https():
            self.send_header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
        if status == 200 and filename:
            self.send_header('Content-Disposition', f'inline; filename="{filename}"')
            self.send_header('Profile-Update-Interval', '1')
        self.end_headers()
        if status != 304 and body:
            self.wfile.write(body)

    def do_GET(self):
        if not self.drain_get_chunked_if_present():
            return self.reply(400)
        parsed = urlsplit(self.path)
        path = parsed.path
        if path == '/health' and not parsed.query and self.client_address[0] == '127.0.0.1':
            return self.reply(200)
        if path == '/probe/agent.py' and not parsed.query:
            return self.reply(200, enrollment.script(), 'text/plain')
        if path.startswith('/sub/'):
            provided = path[5:]
            if '/' in provided:
                return self.reply_sub(403, b'Forbidden\n', 'text/plain')
            subs = self.get_subs()
            qs = parse_qs(parsed.query, keep_blank_values=False)
            client_param = (qs.get('client') or qs.get('target') or [''])[0]
            peer = self.client_ip()
            status, body, mime, filename = subs.export(
                provided,
                client_param=client_param,
                user_agent=self.headers.get('User-Agent', ''),
                client_ip=peer,
            )
            return self.reply_sub(status, body, mime, filename)
        if not self.allowed():
            return self.reply(403)
        file_key = _static_file_key(self.path)
        if file_key is not None:
            name, mime = FILES[file_key]
            data = (STATIC/name).read_bytes()
            cache_control = 'private, no-store'
            extra_headers = None
            if file_key == '/manifest.webmanifest':
                cache_control = 'no-cache'
            elif file_key == '/sw.js':
                cache_control = 'no-cache'
                extra_headers = {'Service-Worker-Allowed': '/'}
            elif mime.startswith('image/'):
                etag = f'"{hashlib.sha256(data).hexdigest()[:16]}"'
                cache_control = 'public, no-cache'
                extra_headers = {'ETag': etag}
                inm = self.headers.get('If-None-Match', '')
                tags = [t.strip() for t in inm.split(',') if t.strip()]
                if '*' in tags or etag in tags or f'W/{etag}' in tags:
                    return self.reply(304, b'', mime,
                                      cache_control=cache_control, extra_headers=extra_headers)
            return self.reply(200, data, mime,
                              cache_control=cache_control, extra_headers=extra_headers)
        if self.path == '/gate/auth/meta':
            try:
                return self.reply(200, self.get_auth().public_meta())
            except OSError:
                return self.reply(503, {'error': '认证配置暂不可用'})
        if self.path not in ('/gate/status', '/gate/sources', '/gate/subs', '/gate/auth'):
            return self.reply(404)
        if not self.server.gate.current(self.token()):
            return self.reply(401)
        if self.path == '/gate/auth':
            try:
                return self.reply(200, self.get_auth().overview())
            except OSError:
                return self.reply(503, {'error': '认证存储不可用，请检查服务端文件权限'})
        if self.path == '/gate/subs':
            try:
                subs = self.get_subs()
                return self.reply(200, subs.overview(vps_options=self.current_vps_options()))
            except OSError:
                return self.reply(503, {'error': '订阅存储不可用，请检查服务端文件权限'})
        if self.path == '/gate/sources':
            try:
                return self.reply(200,self.server.monitor.choices())
            except Exception:
                return self.reply(503,{'error':'暂时无法读取采集来源'})
        return self.reply(200,self.server.monitor.view())

    def do_POST(self):
        if self.path in ('/probe/enroll','/probe/report'):
            auth=self.headers.get('Authorization','')
            if (not auth.startswith('Bearer ') or len(auth)!=50
                    or self.headers.get_content_type()!='application/json'):
                return self.reply(403)
            raw = self.read_raw_body(8192)
            if raw is None:
                return self.reply(403)
            try:
                body=json.loads(raw)
                peer=self.client_address[0]
                if os.environ.get('MONITOR_TRUST_PROXY')=='1':
                    peer=self.headers.get('X-Real-IP','')
                self.server.monitor.receive(self.path.split('/')[-1],auth[7:],body,peer)
            except Exception:
                return self.reply(403)
            return self.reply(200)
        if not self.allowed():
            return self.reply(403)
        token = self.token()
        if self.path == '/gate/logout':
            if not self.drain_get_chunked_if_present():
                return self.reply(400)
            self.server.gate.revoke(token)
            return self.reply(200, cookie='')
        if self.path in ('/gate/services','/gate/install'):
            if not self.server.gate.current(token):
                return self.reply(401)
            if self.headers.get_content_type()!='application/json':
                return self.reply(400,{'error':'请求无效'})
            raw = self.read_raw_body(8192)
            if raw is None:
                return self.reply(400,{'error':'请求无效'})
            try:
                body=json.loads(raw)
                if self.path=='/gate/install':
                    return self.reply(200,{'command':self.server.monitor.issue(body['id'])})
                changed=self.server.monitor.change(body)
            except catalog.Invalid as e:
                return self.reply(409,{'error':str(e)})
            except (ValueError,TypeError,KeyError,RecursionError):
                return self.reply(400,{'error':'服务信息无效'})
            except OSError:
                return self.reply(503,{'error':'保存失败，请检查服务端文件权限'})
            return self.reply(200,dict(self.server.monitor.view(),changed=changed))
        if self.path.startswith('/gate/subs/'):
            if not self.server.gate.current(token):
                return self.reply(401)
            sub_action = self.path[len('/gate/subs/'):]
            if sub_action not in ('nodes', 'upstreams', 'profiles', 'clients', 'devices', 'settings', 'validate-template', 'export-url', 'rotate-token'):
                return self.reply(404)
            if self.headers.get_content_type() != 'application/json':
                return self.reply(400, {'error': '请求无效'})
            raw = self.read_raw_body(SUB_MAX_BODY)
            if raw is None:
                return self.reply(400, {'error': '请求无效'})
            try:
                body = json.loads(raw)
                if not isinstance(body, dict):
                    return self.reply(400, {'error': '请求内容无效'})
                subs = self.get_subs()
                if sub_action == 'validate-template':
                    try:
                        warnings = sub_parser.validate_yaml_template(body.get('template', ''))
                        return self.reply(200, {'ok': True, 'warnings': warnings})
                    except sub_parser.ParseError as e:
                        return self.reply(200, {'ok': False, 'error': str(e)})
                if sub_action == 'export-url':
                    return self.reply(200, subs.export_url(
                        self.export_origin(),
                        body.get('client', 'shadowrocket'),
                        sub_id=body.get('subId') or None,
                        device_id=body.get('deviceId') or None,
                    ))
                vps_opts = self.current_vps_options()
                if sub_action == 'rotate-token':
                    return self.reply(200, subs.rotate_token(
                        confirm=body.get('confirm'),
                        sub_id=body.get('subId') or None,
                        vps_options=vps_opts,
                    ))
                if sub_action == 'profiles':
                    return self.reply(200, subs.mutate_profile(body, vps_options=vps_opts))
                if sub_action == 'clients':
                    return self.reply(200, subs.mutate_clients(body, vps_options=vps_opts))
                if sub_action == 'devices':
                    return self.reply(200, subs.mutate_device(body, vps_options=vps_opts))
                if sub_action == 'nodes':
                    return self.reply(200, subs.mutate_node(body, vps_options=vps_opts))
                if sub_action == 'upstreams':
                    return self.reply(200, subs.mutate_upstream(body, vps_options=vps_opts))
                if sub_action == 'settings':
                    return self.reply(200, subs.update_settings(body, vps_options=vps_opts))
            except subscriptions.SubError as e:
                return self.reply(e.status, {'error': str(e)})
            except (ValueError, TypeError, KeyError, RecursionError):
                return self.reply(400, {'error': '提交参数无效'})
            except OSError:
                return self.reply(503, {'error': '保存失败，请检查服务端文件权限'})
        if self.path.startswith('/gate/auth/'):
            return self.handle_auth_post(token)
        if self.path != '/gate/login':
            return self.reply(404)
        if self.headers.get_content_type() != 'text/plain':
            return self.reply(400)
        raw_pw = self.read_raw_body(128, allow_empty=True, require_framing=True)
        if raw_pw is None:
            return self.reply(400)
        peer = self.client_ip()
        if self.server.gate.is_rate_limited(peer):
            return self.reply(429)
        try:
            mgr = self.get_auth()
        except OSError:
            return self.reply(503, {'error': '认证存储不可用'})
        if mgr.password_disabled():
            return self.reply(403, {'error': '已启用仅通行密钥登录，密码登录已禁用'})
        status = self.server.gate.verify_password(raw_pw, client_ip=peer)
        if status != 200:
            return self.reply(status)
        if mgr.totp_enabled():
            chal = mgr.issue_pending_totp_challenge()
            return self.reply(200, {'requiresTotp': True, 'challenge': chal})
        session = self.server.gate.issue_session(revoke_token=token)
        return self.reply(200, cookie=session)

    def handle_auth_post(self, token):
        action = self.path[len('/gate/auth/'):]
        peer = self.client_ip()
        try:
            mgr = self.get_auth()
        except OSError:
            return self.reply(503, {'error': '认证存储不可用，请检查服务端文件权限'})

        # Unauthenticated auth completion endpoints
        if action == 'totp/verify':
            if self.server.gate.is_rate_limited(peer):
                return self.reply(429, {'error': '尝试过多，请稍后再试'})
            body = self.read_json_body(4096)
            if body is None:
                return self.reply(400, {'error': '请求无效'})
            try:
                res = mgr.verify_login_totp(body)
            except auth.AuthError as e:
                self.server.gate.record_failure(peer)
                return self.reply(e.status, {'error': str(e)})
            except OSError:
                return self.reply(503, {'error': '保存验证状态失败'})
            self.server.gate.clear_failures(peer)
            session = self.server.gate.issue_session(revoke_token=token)
            return self.reply(200, res, cookie=session)

        if action == 'passkey/login/options':
            if self.read_json_body(1024, allow_empty=True) is None:
                return self.reply(400, {'error': '请求无效'})
            try:
                opts = mgr.begin_passkey_login(origin=self.expected_origin(), rp_id=self.expected_rp_id())
                return self.reply(200, opts)
            except auth.AuthError as e:
                return self.reply(e.status, {'error': str(e)})

        if action == 'passkey/login/verify':
            if self.server.gate.is_rate_limited(peer):
                return self.reply(429, {'error': '尝试过多，请稍后再试'})
            body = self.read_json_body(AUTH_MAX_BODY)
            if body is None:
                return self.reply(400, {'error': '请求无效'})
            try:
                res = mgr.finish_passkey_login(body, origin=self.expected_origin(), rp_id=self.expected_rp_id())
            except auth.AuthError as e:
                self.server.gate.record_failure(peer)
                return self.reply(e.status, {'error': str(e)})
            self.server.gate.clear_failures(peer)
            session = self.server.gate.issue_session(revoke_token=token)
            return self.reply(200, res, cookie=session)

        # Authenticated auth management endpoints
        if action not in (
            'passkey/register/options', 'passkey/register/verify', 'passkey/remove',
            'policy', 'totp/setup', 'totp/confirm', 'totp/disable',
        ):
            return self.reply(404)
        if not self.server.gate.current(token):
            return self.reply(401)

        try:
            if action == 'passkey/register/options':
                if self.read_json_body(1024, allow_empty=True) is None:
                    return self.reply(400, {'error': '请求无效'})
                return self.reply(200, mgr.begin_passkey_registration(
                    origin=self.expected_origin(), rp_id=self.expected_rp_id()
                ))
            if action == 'passkey/register/verify':
                body = self.read_json_body(AUTH_MAX_BODY)
                if body is None:
                    return self.reply(400, {'error': '请求无效'})
                return self.reply(200, mgr.finish_passkey_registration(
                    body, origin=self.expected_origin(), rp_id=self.expected_rp_id()
                ))
            if action == 'passkey/remove':
                body = self.read_json_body(4096)
                if body is None:
                    return self.reply(400, {'error': '请求无效'})
                return self.reply(200, mgr.remove_passkey(body))
            if action == 'policy':
                body = self.read_json_body(4096)
                if body is None:
                    return self.reply(400, {'error': '请求无效'})
                return self.reply(200, mgr.update_policy(body))
            if action == 'totp/setup':
                if self.read_json_body(1024, allow_empty=True) is None:
                    return self.reply(400, {'error': '请求无效'})
                return self.reply(200, mgr.begin_totp_setup())
            if action == 'totp/confirm':
                body = self.read_json_body(4096)
                if body is None:
                    return self.reply(400, {'error': '请求无效'})
                return self.reply(200, mgr.confirm_totp_setup(body))
            if action == 'totp/disable':
                if self.server.gate.is_rate_limited(peer):
                    return self.reply(429, {'error': '尝试过多，请稍后再试'})
                body = self.read_json_body(4096)
                if body is None:
                    return self.reply(400, {'error': '请求无效'})
                pw = body.get('password')
                pw_ok = False
                pw_attempted = isinstance(pw, str) and len(pw) > 0
                if pw_attempted:
                    pw_status = self.server.gate.verify_password(pw.encode('utf-8'), client_ip=peer)
                    if pw_status == 429:
                        return self.reply(429, {'error': '尝试过多，请稍后再试'})
                    pw_ok = pw_status == 200
                try:
                    res = mgr.disable_totp(body, password_ok=pw_ok)
                except auth.AuthError as e:
                    if e.status == 401 and not pw_attempted:
                        self.server.gate.record_failure(peer)
                    return self.reply(e.status, {'error': str(e)})
                self.server.gate.clear_failures(peer)
                return self.reply(200, res)
        except auth.AuthError as e:
            return self.reply(e.status, {'error': str(e)})
        except (ValueError, TypeError, KeyError, RecursionError):
            return self.reply(400, {'error': '提交参数无效'})
        except OSError:
            return self.reply(503, {'error': '保存失败，请检查服务端文件权限'})


def main():
    os.umask(0o077)
    container = os.getenv('MONITOR_CONTAINER') == '1'
    addr = '0.0.0.0' if container else '127.0.0.1'
    with Server((addr, PORT), Handler) as httpd:
        enrollment.public_url()
        httpd.gate = access.Access()
        monitor = Monitor('容器' if container else '本机 Mac' if sys.platform=='darwin' else '本机')
        subs = subscriptions.SubscriptionManager(state_dir=monitor.state_dir)
        subs.update_health(subscriptions.health_from_monitor_view(monitor.view()))
        subs.update_known_ips(monitor.known_exit_ips())
        monitor.health_listener = subs.update_health
        monitor.known_ips_listener = subs.update_known_ips
        httpd.monitor = monitor
        httpd.subs = subs
        httpd.auth = auth.AuthManager(state_dir=monitor.state_dir)
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        try:
            monitor.thread.start()
            subs.start()
            httpd.serve_forever()
        finally:
            subs.close()
            monitor.close()


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        pass
    except Exception:
        sys.exit('启动失败，请检查端口、私有配置、目录权限及是否已有采集进程。')
