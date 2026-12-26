"""Production entry point for a single HTTPS site, only behind the NAS proxy."""
import ipaddress
import os
import socket
import threading
import time
from urllib.parse import urlsplit

import server
import enrollment

ORIGIN = enrollment.public_url()
HOST = urlsplit(ORIGIN).netloc
PROXY = os.environ.get('MONITOR_PROXY', 'CaddyV2')
PROXY_CACHE_TTL = 30.0
PROXY_STALE_TTL = 300.0
PROXY_MISS_REFRESH_INTERVAL = 1.0
PROXY_ERROR_RETRY_INTERVAL = 5.0


def _proxy_targets(spec):
    return [item.strip() for item in str(spec or '').split(',') if item.strip()]


def _resolve_target_ips(target):
    try:
        return {str(ipaddress.ip_address(target))}
    except ValueError:
        pass
    infos = socket.getaddrinfo(target, None, socket.AF_INET, socket.SOCK_STREAM)
    return {info[4][0] for info in infos if info and len(info) >= 5 and info[4]}


class ProxyResolver:
    """Thread-safe TTL cache for MONITOR_PROXY IPs with stale-on-error fallback.

    Avoids calling blocking DNS on every HTTP request (which stalls 5s on a single
    dropped Docker DNS packet and falsely returns 403 on transient gaierror), while
    still detecting recreated proxy containers immediately via rate-limited miss refresh.
    """

    def __init__(self, target_spec=None, *, cache_ttl=PROXY_CACHE_TTL,
                 stale_ttl=PROXY_STALE_TTL, miss_refresh_interval=PROXY_MISS_REFRESH_INTERVAL,
                 error_retry_interval=PROXY_ERROR_RETRY_INTERVAL):
        self._target_spec = target_spec
        self._cache_ttl = float(cache_ttl)
        self._stale_ttl = float(stale_ttl)
        self._miss_refresh_interval = float(miss_refresh_interval)
        self._error_retry_interval = float(error_retry_interval)
        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._ips = frozenset()
        self._fetched_at = 0.0
        self._last_attempt = 0.0
        self._last_error_at = 0.0
        self._cached_spec = None

    def _current_spec(self):
        return PROXY if self._target_spec is None else self._target_spec

    def clear(self):
        with self._lock:
            self._ips = frozenset()
            self._fetched_at = 0.0
            self._last_attempt = 0.0
            self._last_error_at = 0.0
            self._cached_spec = None

    def _resolve_all(self, spec):
        resolved = set()
        last_err = None
        targets = _proxy_targets(spec)
        if not targets:
            return frozenset(), OSError('empty MONITOR_PROXY')
        for target in targets:
            try:
                resolved.update(_resolve_target_ips(target))
            except OSError as exc:
                last_err = exc
        if resolved:
            return frozenset(resolved), last_err
        return frozenset(), last_err or OSError('proxy resolution returned no addresses')

    def _fast_decision(self, client_ip, now, ips, fetched_at, last_attempt, last_error_at):
        if not ips:
            return None
        fresh = (now - fetched_at) < self._cache_ttl
        if fresh and client_ip in ips:
            return True
        stale_backoff = (
            last_error_at > 0.0
            and (now - fetched_at) < self._stale_ttl
            and (now - last_error_at) < self._error_retry_interval
        )
        if stale_backoff and client_ip in ips:
            return True
        if (fresh or stale_backoff) and (now - last_attempt) < self._miss_refresh_interval:
            return False
        return None

    def is_trusted_peer(self, client_ip):
        if not client_ip:
            return False
        spec = self._current_spec()
        now = time.monotonic()
        with self._lock:
            same_spec = (self._cached_spec == spec)
            ips = self._ips if same_spec else frozenset()
            fetched_at = self._fetched_at if same_spec else 0.0
            last_attempt = self._last_attempt if same_spec else 0.0
            last_error_at = self._last_error_at if same_spec else 0.0

        decision = self._fast_decision(client_ip, now, ips, fetched_at, last_attempt, last_error_at)
        if decision is not None:
            return decision

        # Single-flight refresh without holding self._lock during blocking DNS I/O.
        with self._refresh_lock:
            now = time.monotonic()
            with self._lock:
                same_spec = (self._cached_spec == spec)
                ips = self._ips if same_spec else frozenset()
                fetched_at = self._fetched_at if same_spec else 0.0
                last_attempt = self._last_attempt if same_spec else 0.0
                last_error_at = self._last_error_at if same_spec else 0.0

            decision = self._fast_decision(client_ip, now, ips, fetched_at, last_attempt, last_error_at)
            if decision is not None:
                return decision

            new_ips, err = self._resolve_all(spec)
            done = time.monotonic()
            with self._lock:
                self._cached_spec = spec
                self._last_attempt = done
                if new_ips and err is None:
                    self._ips = new_ips
                    self._fetched_at = done
                    self._last_error_at = 0.0
                elif new_ips:
                    # Partial success across comma-separated targets: keep valid stale IPs too.
                    self._ips = (new_ips | ips) if (ips and (done - fetched_at) < self._stale_ttl) else new_ips
                    self._fetched_at = done if not ips else fetched_at
                    self._last_error_at = done
                elif ips and (done - fetched_at) < self._stale_ttl:
                    # Keep last-known-good proxy IPs across transient DNS blips.
                    self._ips = ips
                    self._fetched_at = fetched_at
                    self._last_error_at = done
                else:
                    self._ips = frozenset()
                    self._fetched_at = 0.0
                    self._last_error_at = done
                current = self._ips
            return client_ip in current


PROXY_RESOLVER = ProxyResolver()


class SiteHandler(server.Handler):
    def send_header(self, name, value):
        if name.lower() == 'set-cookie':
            value += '; Secure'
        super().send_header(name, value)

    def trust_proxy(self):
        return bool(getattr(self, '_proxy_verified', False)) or super().trust_proxy()

    def is_https(self):
        return True

    def expected_origin(self):
        return ORIGIN

    def expected_rp_id(self):
        return urlsplit(ORIGIN).hostname or ''

    def parse_request(self):
        self._proxy_verified = False
        if not super().parse_request():
            return False
        # Docker resolves the proxy by container name even after recreation.
        # A loopback-only GET is reserved for the container's health check.
        peer_ip = self.client_address[0]
        if peer_ip == '127.0.0.1':
            if self.command == 'GET' and self.path == '/health':
                self.reply(200)
                return False
            if PROXY_RESOLVER.is_trusted_peer(peer_ip):
                self._proxy_verified = True
        else:
            if not PROXY_RESOLVER.is_trusted_peer(peer_ip):
                self.reply(403)
                return False
            self._proxy_verified = True
        proto_vals = [v.lower() for v in self.headers.get_all('X-Forwarded-Proto', [])]
        if (self.headers.get_all('Host') != [HOST]
                or proto_vals != ['https']
                or len(self.headers.get_all('Origin', [])) > 1
                or len(self.headers.get_all('Authorization', [])) > 1
                or len(self.headers.get_all('Content-Length', [])) > 1
                or self.headers.get('Transfer-Encoding') is not None):
            self.reply(403)
            return False
        return True

    def allowed(self):
        origin = self.headers.get('Origin')
        if origin is not None or self.command == 'POST':
            return origin == ORIGIN
        return (self.headers.get('Sec-Fetch-Site') in (None, 'none', 'same-origin')
                or self.path == '/'
                or self.path in server.PWA_PUBLIC_PATHS)


if __name__ == '__main__':
    if not ORIGIN.startswith('https://') or os.getenv('MONITOR_CONTAINER') != '1':
        raise SystemExit('Configure HTTPS first')
    server.Handler = SiteHandler
    server.COOKIE = '__Secure-vps_monitor'
    try:
        server.main()
    except KeyboardInterrupt:
        pass
    except Exception:
        raise SystemExit('Check the protected configuration and state mounts') from None
