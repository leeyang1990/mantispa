"""Single local password, ephemeral sessions. A restart invalidates browser access."""
from collections import deque
from hashlib import sha256
import secrets
import threading
import time

from sources import CONFIG, check

LIFETIME = 7 * 86400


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
        self.lock = threading.Lock()

    def login(self, password):
        now = time.monotonic()
        with self.lock:
            while self.failed and self.failed[0] <= now-60:
                self.failed.popleft()
            if len(self.failed) >= 8:
                return 429, None
            if not secrets.compare_digest(sha256(password).digest(), self.password):
                self.failed.append(now)
                return 401, None
            self.failed.clear()
            self.sessions = {k:v for k,v in self.sessions.items() if v>now}
            if len(self.sessions)>=16:
                del self.sessions[next(iter(self.sessions))]
            token = secrets.token_urlsafe(32)
            self.sessions[token] = now+LIFETIME
            return 200, token

    def current(self, token):
        with self.lock:
            return self.sessions.get(token, 0) > time.monotonic()

    def revoke(self, token):
        with self.lock:
            self.sessions.pop(token, None)
