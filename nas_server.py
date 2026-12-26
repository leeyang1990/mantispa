"""Production entry point for a single HTTPS site, only behind the NAS proxy."""
import os
import socket
from urllib.parse import urlsplit

import server
import enrollment

ORIGIN = enrollment.public_url()
HOST = urlsplit(ORIGIN).netloc
PROXY = os.environ.get('MONITOR_PROXY', 'CaddyV2')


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
        if self.client_address[0] == '127.0.0.1':
            if self.command == 'GET' and self.path == '/health':
                self.reply(200)
                return False
            try:
                if self.client_address[0] == socket.gethostbyname(PROXY):
                    self._proxy_verified = True
            except OSError:
                pass
        else:
            try:
                if self.client_address[0] != socket.gethostbyname(PROXY):
                    raise ValueError
            except (OSError, ValueError):
                self.reply(403)
                return False
            self._proxy_verified = True
        if (self.headers.get_all('Host') != [HOST]
                or self.headers.get_all('X-Forwarded-Proto') != ['https']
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
