"""Single local password, ephemeral sessions, and per-IP brute-force rate limiting."""
from collections import deque
from hashlib import sha256
import secrets
import threading
import time

from sources import CONFIG, check

LIFETIME = 7 * 86400
FAIL_WINDOW = 60
FAIL_PER_IP = 8
FAIL_GLOBAL = 32
MAX_TRACKED_IPS = 512


class Access:
    def __init__(self):
        path = CONFIG/'password'
        check(CONFIG, True)
        check(path)
        password = path.read_bytes().strip()
        if not 16 <= len(password) <= 128:
            raise ValueError('密码长度应为 16 至 128 字节')
        self.password = sha256(password).digest()
        self.sessions = {}
        self.failed = deque()
        self.failed_by_ip = {}
        self.lock = threading.Lock()

    def _prune_failures_locked(self, now, ip_key=None):
        cutoff = now - FAIL_WINDOW
        while self.failed and self.failed[0] <= cutoff:
            self.failed.popleft()
        if ip_key is not None:
            bucket = self.failed_by_ip.get(ip_key)
            if bucket is not None:
                while bucket and bucket[0] <= cutoff:
                    bucket.popleft()
                if not bucket:
                    self.failed_by_ip.pop(ip_key, None)
        if len(self.failed_by_ip) > MAX_TRACKED_IPS:
            for k in list(self.failed_by_ip.keys()):
                b = self.failed_by_ip[k]
                while b and b[0] <= cutoff:
                    b.popleft()
                if not b:
                    self.failed_by_ip.pop(k, None)
            while len(self.failed_by_ip) > MAX_TRACKED_IPS:
                self.failed_by_ip.pop(next(iter(self.failed_by_ip)), None)

    def is_rate_limited(self, client_ip='local'):
        ip_key = str(client_ip or 'local')
        now = time.monotonic()
        with self.lock:
            self._prune_failures_locked(now, ip_key)
            bucket = self.failed_by_ip.get(ip_key)
            return len(self.failed) >= FAIL_GLOBAL or (bucket is not None and len(bucket) >= FAIL_PER_IP)

    def record_failure(self, client_ip='local'):
        ip_key = str(client_ip or 'local')
        now = time.monotonic()
        with self.lock:
            self._prune_failures_locked(now, ip_key)
            self.failed.append(now)
            bucket = self.failed_by_ip.get(ip_key)
            if bucket is None:
                bucket = deque()
                self.failed_by_ip[ip_key] = bucket
            bucket.append(now)

    def clear_failures(self, client_ip='local'):
        ip_key = str(client_ip or 'local')
        with self.lock:
            self.failed_by_ip.pop(ip_key, None)
            if not self.failed_by_ip:
                self.failed.clear()

    def verify_password(self, password, client_ip='local'):
        ip_key = str(client_ip or 'local')
        now = time.monotonic()
        with self.lock:
            self._prune_failures_locked(now, ip_key)
            bucket = self.failed_by_ip.get(ip_key)
            if len(self.failed) >= FAIL_GLOBAL or (bucket is not None and len(bucket) >= FAIL_PER_IP):
                return 429
            if not secrets.compare_digest(sha256(password).digest(), self.password):
                self.failed.append(now)
                if bucket is None:
                    bucket = deque()
                    self.failed_by_ip[ip_key] = bucket
                bucket.append(now)
                return 401
            self.failed_by_ip.pop(ip_key, None)
            if not self.failed_by_ip:
                self.failed.clear()
            return 200

    def issue_session(self, revoke_token=''):
        now = time.monotonic()
        with self.lock:
            if revoke_token:
                self.sessions.pop(revoke_token, None)
            self.sessions = {k: v for k, v in self.sessions.items() if v > now}
            if len(self.sessions) >= 16:
                del self.sessions[next(iter(self.sessions))]
            token = secrets.token_urlsafe(32)
            self.sessions[token] = now + LIFETIME
            return token

    def login(self, password, client_ip='local'):
        status = self.verify_password(password, client_ip=client_ip)
        if status != 200:
            return status, None
        return 200, self.issue_session()

    def current(self, token):
        with self.lock:
            return self.sessions.get(token, 0) > time.monotonic()

    def revoke(self, token):
        with self.lock:
            self.sessions.pop(token, None)
