"""Isolated multi-subscription vault, upstream sync, monitor linkage, and 4-format snapshots.

Security & decoupling guarantees:
- Secrets live in STATE/subs_vault.json (0600, owner-only, atomic write), isolated from status.json.
- Supports multiple independent subscription profiles, each with its own high-entropy 32-byte
  export token, node scope, custom ordering, linkage policy, and optional custom Clash YAML template.
- Automatically migrates legacy single-subscription v1 vaults to v2 ('我的VPS') preserving the
  existing export token and all settings with zero downtime.
- Export requests read a precompiled immutable in-memory SnapshotBundle with zero disk I/O,
  zero lock contention with the monitor collector, and constant-time token lookup across all profiles.
- Management GET responses never return plaintext node secrets, upstream URLs, or export tokens.
"""
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import threading
import time
from urllib.parse import urljoin, urlsplit

import sources
import sub_parser as sp

VAULT_FILE = 'subs_vault.json'
TELEMETRY_FILE = 'sub_telemetry.json'
MAX_UPSTREAM_BYTES = 1024 * 1024  # 1 MiB
MAX_CUSTOM_NODES = 200
MAX_UPSTREAMS = 24
MAX_SUBSCRIPTIONS = 16
MAX_REDIRECTS = 3
TOKEN_FAIL_WINDOW = 60
TOKEN_FAIL_PER_IP = 12
TOKEN_FAIL_GLOBAL = 60
DEFAULT_SUB_NAME = '我的VPS'
ALLOWED_LIMIT_ACTIONS = ('warn', 'block')
ALLOWED_CLIENT_HINTS = ('auto', 'clash', 'shadowrocket', 'surge', 'singbox')
MAX_DEVICES_CAP = 1000
MAX_NAMED_DEVICES = 32
MAX_RECENT_EXITS = 8
MAX_TELEMETRY_DEVICES = 50
TELEMETRY_RETENTION_SECONDS = 30 * 86400
TELEMETRY_FLUSH_INTERVAL = 20.0

_LAN_V4_NETS = (
    ipaddress.IPv4Network('10.0.0.0/8'),
    ipaddress.IPv4Network('172.16.0.0/12'),
    ipaddress.IPv4Network('192.168.0.0/16'),
    ipaddress.IPv4Network('127.0.0.0/8'),
    ipaddress.IPv4Network('169.254.0.0/16'),
)
_LAN_V6_NETS = (
    ipaddress.IPv6Network('::1/128'),
    ipaddress.IPv6Network('fc00::/7'),
    ipaddress.IPv6Network('fe80::/10'),
)
_UA_VPREFIX_RE = re.compile(r'/v(?=\d)', re.IGNORECASE)


class SubError(ValueError):
    """User-facing validation or state conflict error."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class DeviceTokenEntry:
    device_id: str
    name: str
    enabled: bool
    token_digest: bytes
    client_hint: str = 'auto'


@dataclass(frozen=True)
class SubSnapshot:
    sub_id: str
    name: str
    enabled: bool
    token_digest: bytes
    shadowrocket_bytes: bytes
    clash_bytes: bytes
    surge_bytes: bytes
    singbox_bytes: bytes
    preview: tuple
    stats: dict
    etag: str
    max_devices: int = 0
    limit_action: str = 'warn'
    allow_shared_link: bool = True
    device_entries: tuple = ()


@dataclass(frozen=True)
class SnapshotBundle:
    items: tuple
    compiled_at: int
    total_compile_ms: float


def allow_local_upstream():
    return os.environ.get('MONITOR_SUB_ALLOW_LOCAL') == '1'


def mask_url(url):
    try:
        parts = urlsplit(url)
        scheme = parts.scheme or 'https'
        host = parts.hostname or '***'
        port = f':{parts.port}' if parts.port else ''
        return f'{scheme}://{host}{port}/••••'
    except Exception:
        return 'https://••••'


def _is_public_ip(ip_obj):
    return (
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def _is_loopback_host(host):
    if host.lower() == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_upstream_url(url, *, allow_local=None):
    """Validate an upstream subscription URL against scheme and SSRF rules."""
    if allow_local is None:
        allow_local = allow_local_upstream()
    if not isinstance(url, str):
        raise SubError('上游订阅链接必须是文本')
    clean = url.strip()
    if not clean or len(clean) > 1024 or any(ord(c) < 33 or ord(c) == 127 for c in clean):
        raise SubError('上游订阅链接格式或长度无效')
    parts = urlsplit(clean)
    if parts.username or parts.password:
        raise SubError('上游订阅链接不允许包含内嵌认证用户名')
    host = parts.hostname or ''
    if not host or len(host) > 253:
        raise SubError('上游订阅链接缺少有效主机名')
    try:
        port = parts.port
    except ValueError:
        raise SubError('上游订阅链接端口无效') from None
    if port is not None and not 1 <= port <= 65535:
        raise SubError('上游订阅链接端口无效')

    if parts.scheme == 'https':
        if not allow_local:
            ip_obj = None
            try:
                ip_obj = ipaddress.ip_address(host)
            except ValueError:
                pass
            if ip_obj is not None:
                if not _is_public_ip(ip_obj):
                    raise SubError('上游订阅地址禁止指向内网或保留 IP')
            elif host.lower() == 'localhost' or host.lower().endswith(('.local', '.internal', '.lan')):
                raise SubError('上游订阅地址禁止指向本机或内网域名')
        return clean

    if parts.scheme == 'http' and allow_local and _is_loopback_host(host):
        return clean

    raise SubError('上游订阅链接仅支持 HTTPS 公网地址')


def _connect_verified(host, port, use_tls, timeout, *, allow_local=False):
    """Resolve DNS once, verify resolved IPs against SSRF rules, and open socket."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise OSError('域名解析失败') from exc
    if not infos:
        raise OSError('域名解析失败')

    allowed = []
    for family, socktype, proto, _, sockaddr in infos:
        ip_obj = ipaddress.ip_address(sockaddr[0])
        if _is_public_ip(ip_obj) or (allow_local and ip_obj.is_loopback):
            allowed.append((family, socktype, proto, sockaddr))
    if not allowed:
        raise PermissionError('上游地址解析到受限内网 IP，已拦截')

    last_err = None
    for family, socktype, proto, sockaddr in allowed:
        raw = socket.socket(family, socktype, proto)
        raw.settimeout(timeout)
        try:
            raw.connect(sockaddr)
            if use_tls:
                ctx = ssl.create_default_context()
                return ctx.wrap_socket(raw, server_hostname=host)
            return raw
        except Exception as exc:
            raw.close()
            last_err = exc
    raise last_err or OSError('连接上游失败')


def fetch_upstream(url, *, allow_local=None, timeout=15):
    """Fetch an upstream subscription payload with SSRF protection and bounded size."""
    if allow_local is None:
        allow_local = allow_local_upstream()
    current = validate_upstream_url(url, allow_local=allow_local)

    for _ in range(MAX_REDIRECTS + 1):
        parts = urlsplit(current)
        use_tls = parts.scheme == 'https'
        host = parts.hostname
        port = parts.port or (443 if use_tls else 80)
        path = parts.path or '/'
        if parts.query:
            path += '?' + parts.query

        sock = _connect_verified(host, port, use_tls, timeout, allow_local=allow_local)
        conn_cls = http.client.HTTPSConnection if use_tls else http.client.HTTPConnection
        con = conn_cls(host, port=port, timeout=timeout)
        con.sock = sock
        try:
            con.request('GET', path, headers={
                'Host': parts.netloc,
                'User-Agent': 'Shadowrocket/2.2.50',
                'Accept': 'text/plain, */*',
                'Accept-Encoding': 'identity',
                'Connection': 'close',
            })
            res = con.getresponse()
            if res.status in (301, 302, 303, 307, 308):
                loc = res.getheader('Location', '')
                res.read(1024)
                if not loc:
                    raise OSError('上游重定向缺少目标地址')
                current = validate_upstream_url(urljoin(current, loc), allow_local=allow_local)
                continue
            if res.status != 200:
                raise OSError(f'上游返回 HTTP {res.status}')
            body = res.read(MAX_UPSTREAM_BYTES + 1)
            if len(body) > MAX_UPSTREAM_BYTES:
                raise ValueError('上游订阅体积超过 1 MiB 限制')
            return body
        finally:
            con.close()

    raise OSError('上游重定向次数过多')


def normalize_client_format(client_param):
    """Normalize an explicit client format query parameter."""
    hint = (client_param or '').strip().lower()
    if hint in ('clash', 'mihomo', 'openclash', 'yaml', 'meta'):
        return 'clash'
    if hint in ('surge', 'surge4', 'surge5', 'surge6', 'conf'):
        return 'surge'
    if hint in ('singbox', 'sing-box', 'sfa', 'sfi', 'sfm', 'json'):
        return 'singbox'
    if hint in ('v2ray', 'shadowrocket', 'base64', 'raw', 'uri', 'sr'):
        return 'shadowrocket'
    return ''


def detect_client_format(client_param, user_agent):
    """Decide export format ('shadowrocket'|'clash'|'surge'|'singbox') from query param or UA."""
    explicit = normalize_client_format(client_param)
    if explicit:
        return explicit

    ua = (user_agent or '').lower()
    if any(k in ua for k in ('sing-box', 'singbox', 'sfa/', 'sfi/', 'sfm/')) or ua in ('sfa', 'sfi', 'sfm'):
        return 'singbox'
    if 'surge' in ua:
        return 'surge'
    if any(k in ua for k in ('clash', 'mihomo', 'openclash', 'stash', 'flclash', 'verge', 'meta')):
        return 'clash'
    return 'shadowrocket'


def normalize_ip(value):
    """Normalize an IPv4/IPv6 string (unwrapping brackets, port, or IPv4-mapped IPv6)."""
    if not isinstance(value, str):
        return ''
    text = value.strip()
    if not text or len(text) > 128 or any(ord(c) < 33 or ord(c) == 127 for c in text):
        return ''
    if text.startswith('['):
        end = text.find(']')
        if end < 0:
            return ''
        text = text[1:end]
    elif text.count(':') == 1:
        host, port = text.rsplit(':', 1)
        if port.isdigit():
            text = host
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return ''
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.compressed


def _header_value(headers, name):
    if headers is None:
        return ''
    if hasattr(headers, 'get'):
        val = headers.get(name)
        if val is not None:
            return str(val)
    if isinstance(headers, dict):
        low = name.lower()
        for k, v in headers.items():
            if str(k).lower() == low:
                return str(v)
    return ''


def resolve_client_ip(headers, socket_ip, *, trust_proxy=False):
    """Safely extract downstream client IP.

    When trust_proxy is True (verified MONITOR_PROXY in nas_server.py or explicit
    MONITOR_TRUST_PROXY=1), checks CF-Connecting-IP -> first valid hop of
    X-Forwarded-For -> X-Real-IP -> socket peer IP.
    When trust_proxy is False, strictly ignores all forwarded headers.
    """
    fallback = normalize_ip(str(socket_ip or '')) or 'unknown'
    if not trust_proxy or headers is None:
        return fallback

    cf_ip = normalize_ip(_header_value(headers, 'CF-Connecting-IP'))
    if cf_ip:
        return cf_ip

    xff = _header_value(headers, 'X-Forwarded-For')
    if xff:
        first_hop = xff.split(',', 1)[0].strip()
        xff_ip = normalize_ip(first_hop)
        if xff_ip:
            return xff_ip

    real_ip = normalize_ip(_header_value(headers, 'X-Real-IP'))
    if real_ip:
        return real_ip

    return fallback


def sanitize_ua_summary(user_agent, max_len=80):
    """Return a clean, injection-safe, truncated plain-text User-Agent summary."""
    raw = str(user_agent or '')
    cleaned_chars = []
    for ch in raw:
        code = ord(ch)
        if code < 32 or code == 127:
            cleaned_chars.append(' ')
        elif ch in '<>"\'`':
            continue
        else:
            cleaned_chars.append(ch)
    summary = ' '.join(''.join(cleaned_chars).split())
    if not summary:
        return 'Unknown'
    if len(summary) > max_len:
        return summary[:max_len - 1].rstrip() + '…'
    return summary


def classify_client_ua(user_agent):
    """Classify User-Agent into (client_family, readable_label, sanitized_summary)."""
    summary = sanitize_ua_summary(user_agent)
    low = summary.lower()
    if 'shadowrocket' in low:
        return 'shadowrocket', 'Shadowrocket', summary
    if any(k in low for k in ('sing-box', 'singbox', 'sfa/', 'sfi/', 'sfm/')) or low in ('sfa', 'sfi', 'sfm'):
        return 'singbox', 'Sing-box', summary
    if 'surge' in low:
        return 'surge', 'Surge', summary
    if any(k in low for k in ('clash', 'mihomo', 'openclash', 'stash', 'flclash', 'verge', 'meta')):
        return 'clash', 'Clash / Mihomo', summary
    return 'other', 'Browser / Other', summary


def make_device_key(normalized_ip, client_family, ua_summary):
    """Build a compact deterministic device key from (ip, client_family, ua_fingerprint)."""
    ua_fp = sha256(str(ua_summary or '').lower().encode('utf-8')).hexdigest()[:12]
    raw = f'{normalized_ip}|{client_family}|{ua_fp}'.encode('utf-8')
    return sha256(raw).hexdigest()[:16]


def normalize_ua_summary(ua_summary):
    """Normalize minor UA differences such as clash-verge/v2.6.0 vs clash-verge/2.6.0."""
    clean = sanitize_ua_summary(ua_summary)
    return _UA_VPREFIX_RE.sub('/', clean)


def _is_lan_ip(ip_obj):
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _LAN_V4_NETS)
    return any(ip_obj in net for net in _LAN_V6_NETS)


def classify_exit_ip(ip_str, *, vps_ips=None, node_ips=None):
    """Pure-local exit IP translation (zero external calls, zero hardcoded IPs).

    Returns (exit_label, exit_kind) where exit_kind is one of:
    'known_vps' | 'known_node' | 'lan' | 'public' | 'unknown'.
    """
    norm = normalize_ip(str(ip_str or ''))
    if not norm:
        return '未知出口', 'unknown'
    try:
        ip_obj = ipaddress.ip_address(norm)
    except ValueError:
        return '未知出口', 'unknown'
    ver = 'IPv6' if ip_obj.version == 6 else 'IPv4'
    if vps_ips and norm in vps_ips:
        return f'经 {vps_ips[norm]} · {ver}', 'known_vps'
    if node_ips and norm in node_ips:
        return f'经节点 {node_ips[norm]}', 'known_node'
    if _is_lan_ip(ip_obj):
        return '局域网直连', 'lan'
    return f'公网 {ver}', 'public'


def _utc_iso_now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _all_used_tokens(vault):
    used = set()
    for sub in vault.get('subscriptions', []):
        if isinstance(sub, dict):
            tok = sub.get('token')
            if isinstance(tok, str) and tok:
                used.add(tok)
            for dev in sub.get('devices') or []:
                if isinstance(dev, dict):
                    dtok = dev.get('token')
                    if isinstance(dtok, str) and dtok:
                        used.add(dtok)
    return used


def _generate_unique_token(used_tokens):
    while True:
        tok = secrets.token_urlsafe(32)
        if tok not in used_tokens:
            used_tokens.add(tok)
            return tok


def _validate_client_hint(value):
    hint = str(value if value is not None else 'auto').strip().lower()
    if not hint:
        return 'auto'
    if hint in ALLOWED_CLIENT_HINTS:
        return hint
    norm = normalize_client_format(hint)
    if norm in ALLOWED_CLIENT_HINTS:
        return norm
    raise SubError('客户端格式提示无效，仅支持 auto / clash / shadowrocket / surge / singbox')


def _clean_device_name(value):
    return sp._clean_line(value, '设备名称', max_len=48, required=True)


def _clean_device_note(value):
    return sp._clean_line(value, '设备备注', max_len=80, required=False)


def _clean_alias(value):
    return sp._clean_line(value, '设备别名', max_len=48, required=False)


def health_from_monitor_view(view):
    """Extract lightweight VPS health map from Monitor.view() without exposing secrets."""
    health = {}
    if not isinstance(view, dict):
        return health
    hosts = view.get('hosts', {})
    quotas = view.get('quotas', {})
    for card in view.get('cards', []):
        if card.get('kind') != 'vps':
            continue
        vid = card.get('id', '')
        if not vid:
            continue
        h = hosts.get(vid, {})
        q = quotas.get(vid, {})
        presence = h.get('presence', {}) if isinstance(h, dict) else {}
        status = presence.get('status', 'unknown')
        used = q.get('used')
        limit = q.get('limit')
        exhausted = bool(
            isinstance(used, (int, float))
            and isinstance(limit, (int, float))
            and limit > 0
            and not q.get('expired')
            and used >= limit
        )
        health[vid] = {
            'id': vid,
            'name': card.get('name', vid),
            'status': status,
            'quotaExhausted': exhausted,
        }
    return health


def _new_profile(*, name=DEFAULT_SUB_NAME, token=None, rotated_at=None, policy='demote',
                 scope='all', node_ids=None, upstream_ids=None, auto_include_new=True,
                 order_mode='global', custom_order=None, use_global_template=True, template='',
                 max_devices=0, limit_action='warn', allow_shared_link=True, devices=None):
    return {
        'id': 's' + secrets.token_hex(8),
        'name': name,
        'enabled': True,
        'token': token or secrets.token_urlsafe(32),
        'tokenRotatedAt': int(rotated_at or time.time()),
        'allowSharedLink': bool(allow_shared_link),
        'devices': list(devices or []),
        'scope': scope if scope in ('all', 'selected') else 'all',
        'nodeIds': list(node_ids or []),
        'upstreamIds': list(upstream_ids or []),
        'autoIncludeNew': bool(auto_include_new),
        'orderMode': order_mode if order_mode in ('global', 'custom') else 'global',
        'customOrder': list(custom_order or []),
        'policy': policy if policy in sp.ALLOWED_GLOBAL_POLICIES else 'demote',
        'useGlobalTemplate': bool(use_global_template),
        'template': str(template or ''),
        'maxDevices': max_devices if isinstance(max_devices, int) and not isinstance(max_devices, bool) and 0 <= max_devices <= MAX_DEVICES_CAP else 0,
        'limitAction': limit_action if limit_action in ALLOWED_LIMIT_ACTIONS else 'warn',
    }


def _default_vault():
    default_sub = _new_profile(name=DEFAULT_SUB_NAME, policy='demote')
    return {
        'version': 2,
        'revision': 0,
        'policy': 'demote',
        'nodes': [],
        'upstreams': [],
        'template': sp.DEFAULT_CLASH_TEMPLATE,
        'subscriptions': [default_sub],
    }


def _save_vault(state_dir, vault):
    state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    sources.check(state_dir, True)
    tmp = state_dir / (VAULT_FILE + '.tmp')
    with tmp.open('w', encoding='utf-8') as fh:
        os.fchmod(fh.fileno(), 0o600)
        json.dump(vault, fh, ensure_ascii=False, allow_nan=False)
        fh.flush()
        os.fsync(fh.fileno())
    tmp.replace(state_dir / VAULT_FILE)


def _save_telemetry(state_dir, telemetry_data):
    state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    sources.check(state_dir, True)
    tmp = state_dir / (TELEMETRY_FILE + '.tmp')
    with tmp.open('w', encoding='utf-8') as fh:
        os.fchmod(fh.fileno(), 0o600)
        json.dump(telemetry_data, fh, ensure_ascii=False, allow_nan=False)
        fh.flush()
        os.fsync(fh.fileno())
    tmp.replace(state_dir / TELEMETRY_FILE)


def _normalize_device(raw, *, used_tokens, seen_ids):
    if not isinstance(raw, dict):
        return None
    token = raw.get('token', '')
    if not isinstance(token, str) or len(token) < 24 or token in used_tokens:
        return None
    used_tokens.add(token)
    did = str(raw.get('id') or '').strip()
    if not did or len(did) > 40 or did in seen_ids:
        did = 'dev_' + secrets.token_hex(6)
    seen_ids.add(did)
    name = str(raw.get('name') or '').strip()[:48]
    if not name:
        name = '未命名设备'
    hint = str(raw.get('clientHint') or 'auto').strip().lower()
    if hint not in ALLOWED_CLIENT_HINTS:
        hint = normalize_client_format(hint) or 'auto'
    note = str(raw.get('note') or '').strip()[:80]
    created_at = str(raw.get('createdAt') or '').strip()[:32] or _utc_iso_now()
    rotated_at = raw.get('tokenRotatedAt')
    rotated_at = int(rotated_at) if isinstance(rotated_at, (int, float)) and not isinstance(rotated_at, bool) else int(time.time())
    return {
        'id': did,
        'name': name,
        'token': token,
        'enabled': bool(raw.get('enabled', True)),
        'clientHint': hint,
        'note': note,
        'createdAt': created_at,
        'tokenRotatedAt': rotated_at,
    }


def _normalize_profile(raw, *, valid_node_ids, valid_up_ids, used_tokens=None):
    if not isinstance(raw, dict):
        raise ValueError('订阅配置项无效')
    token = raw.get('token', '')
    if not isinstance(token, str) or len(token) < 24:
        raise ValueError('订阅 Token 格式无效')
    if used_tokens is None:
        used_tokens = set()
    used_tokens.add(token)
    sid = raw.get('id') or ('s' + secrets.token_hex(8))
    name = str(raw.get('name') or DEFAULT_SUB_NAME).strip()[:40] or DEFAULT_SUB_NAME
    scope = raw.get('scope', 'all')
    if scope not in ('all', 'selected'):
        scope = 'all'
    order_mode = raw.get('orderMode', 'global')
    if order_mode not in ('global', 'custom'):
        order_mode = 'global'
    policy = raw.get('policy', 'demote')
    if policy not in sp.ALLOWED_GLOBAL_POLICIES:
        policy = 'demote'
    raw_max = raw.get('maxDevices', 0)
    if isinstance(raw_max, bool) or not isinstance(raw_max, int) or not 0 <= raw_max <= MAX_DEVICES_CAP:
        raw_max = 0
    limit_action = str(raw.get('limitAction', 'warn') or 'warn').strip().lower()
    if limit_action not in ALLOWED_LIMIT_ACTIONS:
        limit_action = 'warn'
    node_ids = [x for x in (raw.get('nodeIds') or []) if x in valid_node_ids]
    up_ids = [x for x in (raw.get('upstreamIds') or []) if x in valid_up_ids]
    custom_order = [x for x in (raw.get('customOrder') or []) if x in valid_node_ids]
    # Deduplicate preserving order
    node_ids = list(dict.fromkeys(node_ids))
    up_ids = list(dict.fromkeys(up_ids))
    custom_order = list(dict.fromkeys(custom_order))
    seen_dev_ids = set()
    devices = []
    if isinstance(raw.get('devices'), list):
        for item in raw['devices'][:MAX_NAMED_DEVICES]:
            norm_dev = _normalize_device(item, used_tokens=used_tokens, seen_ids=seen_dev_ids)
            if norm_dev is not None:
                devices.append(norm_dev)
    return {
        'id': str(sid),
        'name': name,
        'enabled': bool(raw.get('enabled', True)),
        'token': token,
        'tokenRotatedAt': int(raw.get('tokenRotatedAt') or time.time()),
        'allowSharedLink': bool(raw.get('allowSharedLink', True)),
        'devices': devices,
        'scope': scope,
        'nodeIds': node_ids,
        'upstreamIds': up_ids,
        'autoIncludeNew': bool(raw.get('autoIncludeNew', True)),
        'orderMode': order_mode,
        'customOrder': custom_order,
        'policy': policy,
        'useGlobalTemplate': bool(raw.get('useGlobalTemplate', True)),
        'template': str(raw.get('template') or ''),
        'maxDevices': raw_max,
        'limitAction': limit_action,
    }


class SubscriptionManager:
    """Thread-safe multi-subscription vault and atomic 4-format in-memory snapshot store."""

    def __init__(self, state_dir=None, *, fetcher=None):
        self.state_dir = Path(state_dir) if state_dir is not None else sources.STATE
        self._fetcher = fetcher or fetch_upstream
        self._lock = threading.Lock()
        self._rate_lock = threading.Lock()
        self._telemetry_lock = threading.Lock()
        self._ip_fails = {}
        self._global_fails = deque()
        self._health = {}
        self._known_vps_ips = {}
        self._stop = threading.Event()
        self._sync_thread = None
        self._telemetry_dirty = False
        self._telemetry_timer = None

        self._vault = self._load_or_init()
        self._telemetry = self._load_telemetry()
        self._bundle = self._compile_bundle(self._vault, self._health)

    def _load_or_init(self):
        self.state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        sources.check(self.state_dir, True)
        path = self.state_dir / VAULT_FILE
        if not path.exists():
            vault = _default_vault()
            _save_vault(self.state_dir, vault)
            return vault
        sources.check(path)
        data = json.loads(path.read_bytes())
        if not isinstance(data, dict):
            raise ValueError('订阅密钥库格式无效')

        data.setdefault('revision', 0)
        if data.get('policy') not in sp.ALLOWED_GLOBAL_POLICIES:
            data['policy'] = 'demote'
        data.setdefault('nodes', [])
        data.setdefault('upstreams', [])
        if not isinstance(data.get('template'), str) or not data['template'].strip():
            data['template'] = sp.DEFAULT_CLASH_TEMPLATE

        valid_node_ids = {n['id'] for n in data['nodes'] if isinstance(n, dict) and n.get('id')}
        valid_up_ids = {u['id'] for u in data['upstreams'] if isinstance(u, dict) and u.get('id')}

        migrated = False
        if 'subscriptions' not in data or not isinstance(data.get('subscriptions'), list) or not data['subscriptions']:
            # Seamless v1 -> v2 migration: preserve existing token, rotatedAt, and policy
            old_token = data.pop('token', None)
            if not isinstance(old_token, str) or len(old_token) < 24:
                raise ValueError('订阅密钥库格式无效')
            old_rotated = data.pop('tokenRotatedAt', int(time.time()))
            default_sub = _new_profile(
                name=DEFAULT_SUB_NAME,
                token=old_token,
                rotated_at=old_rotated,
                policy=data['policy'],
                scope='all',
                order_mode='global',
                use_global_template=True,
            )
            data['subscriptions'] = [default_sub]
            data['version'] = 2
            migrated = True
        else:
            data.pop('token', None)
            data.pop('tokenRotatedAt', None)
            used_tokens = set()
            data['subscriptions'] = [
                _normalize_profile(s, valid_node_ids=valid_node_ids, valid_up_ids=valid_up_ids, used_tokens=used_tokens)
                for s in data['subscriptions'][:MAX_SUBSCRIPTIONS]
            ]
            data['version'] = 2

        if migrated:
            _save_vault(self.state_dir, data)
        return data

    def _load_telemetry(self):
        path = self.state_dir / TELEMETRY_FILE
        empty = {'version': 1, 'subscriptions': {}}
        if not path.exists():
            return empty
        try:
            sources.check(path)
            raw = json.loads(path.read_bytes())
        except Exception:
            return empty
        if not isinstance(raw, dict):
            return empty
        raw_subs = raw.get('subscriptions')
        if not isinstance(raw_subs, dict):
            return empty
        now = int(time.time())
        cleaned_subs = {}
        for sid, bucket in raw_subs.items():
            if not isinstance(sid, str) or not isinstance(bucket, dict):
                continue
            devices = {}
            raw_devs = bucket.get('devices')
            if isinstance(raw_devs, dict):
                for dkey, dev in raw_devs.items():
                    if not isinstance(dkey, str) or not isinstance(dev, dict):
                        continue
                    norm_ip = normalize_ip(str(dev.get('ip') or '')) or str(dev.get('ip') or 'unknown')[:64]
                    fam = str(dev.get('clientFamily') or 'other')
                    if fam not in ('shadowrocket', 'clash', 'surge', 'singbox', 'other'):
                        fam = 'other'
                    label_map = {
                        'shadowrocket': 'Shadowrocket',
                        'clash': 'Clash / Mihomo',
                        'surge': 'Surge',
                        'singbox': 'Sing-box',
                        'other': 'Browser / Other',
                    }
                    fmt = str(dev.get('format') or 'shadowrocket')
                    if fmt not in ('shadowrocket', 'clash', 'surge', 'singbox'):
                        fmt = 'shadowrocket'
                    first_seen = int(dev.get('firstSeenAt') or now)
                    last_seen = int(dev.get('lastSeenAt') or first_seen)
                    last_allowed = dev.get('lastAllowedAt')
                    last_allowed = int(last_allowed) if isinstance(last_allowed, (int, float)) else None
                    last_blocked = dev.get('lastBlockedAt')
                    last_blocked = int(last_blocked) if isinstance(last_blocked, (int, float)) else None
                    blocked_reason = str(dev.get('blockedReason') or '')
                    if blocked_reason not in ('', 'manual', 'limit_exceeded'):
                        blocked_reason = ''
                    devices[dkey[:32]] = {
                        'deviceKey': dkey[:32],
                        'ip': norm_ip,
                        'clientFamily': fam,
                        'clientLabel': label_map[fam],
                        'format': fmt,
                        'uaSummary': sanitize_ua_summary(dev.get('uaSummary', '')),
                        'firstSeenAt': first_seen,
                        'lastSeenAt': last_seen,
                        'lastAllowedAt': last_allowed,
                        'pullCount': max(0, int(dev.get('pullCount') or 0)),
                        'blocked': bool(dev.get('blocked', False)),
                        'blockedReason': blocked_reason,
                        'lastBlockedAt': last_blocked,
                        'blockedCount': max(0, int(dev.get('blockedCount') or 0)),
                    }
            hourly_pulls = {}
            if isinstance(bucket.get('hourlyPulls'), dict):
                for hk, hv in bucket['hourlyPulls'].items():
                    if str(hk).isdigit() and isinstance(hv, int) and hv > 0:
                        hourly_pulls[str(hk)] = hv
            hourly_blocks = {}
            if isinstance(bucket.get('hourlyLimitBlocks'), dict):
                for hk, hv in bucket['hourlyLimitBlocks'].items():
                    if str(hk).isdigit() and isinstance(hv, int) and hv > 0:
                        hourly_blocks[str(hk)] = hv
            named_devices = {}
            raw_named = bucket.get('namedDevices')
            if isinstance(raw_named, dict):
                label_map = {
                    'shadowrocket': 'Shadowrocket',
                    'clash': 'Clash / Mihomo',
                    'surge': 'Surge',
                    'singbox': 'Sing-box',
                    'other': 'Browser / Other',
                }
                for did, nd in raw_named.items():
                    if not isinstance(did, str) or not isinstance(nd, dict):
                        continue
                    fam = str(nd.get('lastClientFamily') or 'other')
                    if fam not in label_map:
                        fam = 'other'
                    fmt = str(nd.get('lastFormat') or 'shadowrocket')
                    if fmt not in ('shadowrocket', 'clash', 'surge', 'singbox'):
                        fmt = 'shadowrocket'
                    last_ip = normalize_ip(str(nd.get('lastIp') or '')) or (str(nd.get('lastIp') or '')[:64])
                    first_seen = int(nd['firstSeenAt']) if isinstance(nd.get('firstSeenAt'), (int, float)) else None
                    last_seen = int(nd['lastSeenAt']) if isinstance(nd.get('lastSeenAt'), (int, float)) else first_seen
                    last_allowed = int(nd['lastAllowedAt']) if isinstance(nd.get('lastAllowedAt'), (int, float)) else None
                    last_blocked = int(nd['lastBlockedAt']) if isinstance(nd.get('lastBlockedAt'), (int, float)) else None
                    blocked_reason = str(nd.get('blockedReason') or '')
                    if blocked_reason not in ('', 'disabled', 'limit_exceeded'):
                        blocked_reason = ''
                    cleaned_exits = []
                    seen_exit_ips = set()
                    if isinstance(nd.get('recentExits'), list):
                        for ex in nd['recentExits']:
                            if not isinstance(ex, dict):
                                continue
                            eip = normalize_ip(str(ex.get('ip') or '')) or str(ex.get('ip') or '')[:64]
                            if not eip or eip in seen_exit_ips:
                                continue
                            seen_exit_ips.add(eip)
                            efirst = int(ex['firstSeenAt']) if isinstance(ex.get('firstSeenAt'), (int, float)) else (last_seen or now)
                            elast = int(ex['lastSeenAt']) if isinstance(ex.get('lastSeenAt'), (int, float)) else efirst
                            cleaned_exits.append({
                                'ip': eip,
                                'firstSeenAt': efirst,
                                'lastSeenAt': elast,
                                'pullCount': max(1, int(ex.get('pullCount') or 1)),
                            })
                    cleaned_exits.sort(key=lambda item: -int(item['lastSeenAt'] or 0))
                    cleaned_exits = cleaned_exits[:MAX_RECENT_EXITS]
                    named_devices[did[:40]] = {
                        'deviceId': did[:40],
                        'pullCount': max(0, int(nd.get('pullCount') or 0)),
                        'blockedCount': max(0, int(nd.get('blockedCount') or 0)),
                        'firstSeenAt': first_seen,
                        'lastSeenAt': last_seen,
                        'lastAllowedAt': last_allowed,
                        'lastBlockedAt': last_blocked,
                        'blockedReason': blocked_reason,
                        'lastIp': last_ip,
                        'lastClientFamily': fam,
                        'lastClientLabel': label_map[fam],
                        'lastFormat': fmt,
                        'lastUa': sanitize_ua_summary(nd.get('lastUa', '')) if nd.get('lastUa') else '',
                        'recentExits': cleaned_exits,
                    }
            aliases = {}
            raw_aliases = bucket.get('aliases')
            if isinstance(raw_aliases, dict):
                for dk, aval in raw_aliases.items():
                    if isinstance(dk, str) and isinstance(aval, str):
                        clean_a = aval.strip()[:48]
                        if clean_a:
                            aliases[dk[:32]] = clean_a
            cleaned_bucket = {
                'totalPulls': max(0, int(bucket.get('totalPulls') or 0)),
                'lastPullAt': int(bucket['lastPullAt']) if isinstance(bucket.get('lastPullAt'), (int, float)) else None,
                'hourlyPulls': hourly_pulls,
                'hourlyLimitBlocks': hourly_blocks,
                'devices': devices,
                'namedDevices': named_devices,
                'aliases': aliases,
            }
            self._prune_bucket_locked(cleaned_bucket, now)
            cleaned_subs[sid] = cleaned_bucket
        return {'version': 1, 'subscriptions': cleaned_subs}

    def _prune_bucket_locked(self, bucket, now):
        cutoff_hour = now - 86400 - 3600
        for field in ('hourlyPulls', 'hourlyLimitBlocks'):
            hmap = bucket.get(field)
            if isinstance(hmap, dict) and hmap:
                stale = [k for k in hmap if not k.isdigit() or int(k) < cutoff_hour]
                for k in stale:
                    hmap.pop(k, None)
        devices = bucket.get('devices')
        if not isinstance(devices, dict) or not devices:
            return
        retention_cutoff = now - TELEMETRY_RETENTION_SECONDS
        stale_keys = [
            k for k, d in devices.items()
            if not d.get('blocked') and int(d.get('lastSeenAt') or 0) < retention_cutoff
        ]
        for k in stale_keys:
            devices.pop(k, None)
        if len(devices) > MAX_TELEMETRY_DEVICES:
            # Evict oldest unblocked devices first; only evict blocked if cap still exceeded.
            ranked = sorted(
                devices.items(),
                key=lambda item: (bool(item[1].get('blocked')), int(item[1].get('lastSeenAt') or 0)),
            )
            excess = len(devices) - MAX_TELEMETRY_DEVICES
            for k, _ in ranked[:excess]:
                devices.pop(k, None)
        aliases = bucket.get('aliases')
        if isinstance(aliases, dict) and aliases:
            orphan_aliases = [k for k in aliases if k not in devices]
            for k in orphan_aliases:
                aliases.pop(k, None)

    def _schedule_telemetry_flush_locked(self):
        self._telemetry_dirty = True
        if self._stop.is_set():
            return
        if self._telemetry_timer is None or not self._telemetry_timer.is_alive():
            timer = threading.Timer(TELEMETRY_FLUSH_INTERVAL, self._debounced_telemetry_flush)
            timer.daemon = True
            timer.name = 'sub-telemetry-flush'
            self._telemetry_timer = timer
            timer.start()

    def _debounced_telemetry_flush(self):
        try:
            self.flush_telemetry()
        except Exception:
            pass

    def flush_telemetry(self, *, force=False):
        """Atomically persist pending downstream telemetry to state/sub_telemetry.json."""
        with self._telemetry_lock:
            if not force and not self._telemetry_dirty:
                return False
            snapshot = json.loads(json.dumps(self._telemetry))
            self._telemetry_dirty = False
            self._telemetry_timer = None
        try:
            _save_telemetry(self.state_dir, snapshot)
            return True
        except OSError:
            with self._telemetry_lock:
                self._telemetry_dirty = True
            raise

    def _save_telemetry_now_locked(self):
        timer = self._telemetry_timer
        if timer is not None:
            timer.cancel()
            self._telemetry_timer = None
        snapshot = json.loads(json.dumps(self._telemetry))
        self._telemetry_dirty = False
        _save_telemetry(self.state_dir, snapshot)

    def _reset_sub_telemetry(self, sub_id, *, keep_blocked=False, keep_named=False):
        with self._telemetry_lock:
            subs_map = self._telemetry.setdefault('subscriptions', {})
            old = subs_map.get(sub_id) if isinstance(subs_map.get(sub_id), dict) else None
            if keep_blocked or keep_named:
                if old is not None:
                    kept_devs = {
                        k: dict(v)
                        for k, v in (old.get('devices') or {}).items()
                        if keep_blocked and v.get('blocked')
                    }
                    kept_aliases = {
                        k: v for k, v in (old.get('aliases') or {}).items()
                        if k in kept_devs
                    }
                    kept_named = {
                        k: json.loads(json.dumps(v))
                        for k, v in (old.get('namedDevices') or {}).items()
                    } if keep_named else {}
                    if keep_named and kept_named:
                        total_pulls = sum(int(v.get('pullCount') or 0) for v in kept_named.values())
                        last_pull = max(
                            (int(v['lastAllowedAt']) for v in kept_named.values() if isinstance(v.get('lastAllowedAt'), int)),
                            default=None,
                        )
                    else:
                        total_pulls = 0
                        last_pull = None
                    subs_map[sub_id] = {
                        'totalPulls': total_pulls,
                        'lastPullAt': last_pull,
                        'hourlyPulls': {},
                        'hourlyLimitBlocks': {},
                        'devices': kept_devs,
                        'namedDevices': kept_named,
                        'aliases': kept_aliases,
                    }
            else:
                subs_map.pop(sub_id, None)
            self._save_telemetry_now_locked()

    def start(self):
        if self._sync_thread is not None and self._sync_thread.is_alive():
            return
        self._sync_thread = threading.Thread(target=self._sync_loop, daemon=True, name='sub-sync')
        self._sync_thread.start()

    def close(self):
        self._stop.set()
        with self._telemetry_lock:
            timer = self._telemetry_timer
            self._telemetry_timer = None
        if timer is not None:
            timer.cancel()
        try:
            self.flush_telemetry()
        except Exception:
            pass
        if self._sync_thread is not None and self._sync_thread.is_alive():
            self._sync_thread.join(timeout=3)

    def _sync_loop(self):
        while not self._stop.is_set():
            try:
                self.sync_due()
            except Exception:
                pass
            try:
                self.flush_telemetry()
            except Exception:
                pass
            self._stop.wait(15)

    def update_health(self, health_map):
        """Update VPS health projection from Monitor; rebuilds snapshots only if changed."""
        if not isinstance(health_map, dict):
            return
        normalized = {}
        for k, v in health_map.items():
            if isinstance(v, dict):
                normalized[str(k)] = {
                    'id': str(k),
                    'name': str(v.get('name', k)),
                    'status': str(v.get('status', 'unknown')),
                    'quotaExhausted': bool(v.get('quotaExhausted', False)),
                }
        with self._lock:
            if normalized == self._health:
                return
            self._health = normalized
            self._bundle = self._compile_bundle(self._vault, self._health)

    def update_known_ips(self, ip_map):
        """Update pure-local known VPS IP -> service name map (zero network/DNS I/O)."""
        if not isinstance(ip_map, dict):
            return
        cleaned = {}
        for raw_ip, raw_name in ip_map.items():
            norm = normalize_ip(str(raw_ip or ''))
            name = str(raw_name or '').strip()[:48]
            if norm and name:
                cleaned[norm] = name
        with self._lock:
            self._known_vps_ips = cleaned

    def _collect_node_ips_locked(self, vault):
        """Collect literal IPv4/IPv6 servers from custom and cached upstream nodes (zero DNS)."""
        found = {}
        for node in vault.get('nodes', []):
            if not isinstance(node, dict):
                continue
            norm = normalize_ip(str(node.get('server') or ''))
            name = str(node.get('name') or '').strip()
            if norm and name and norm not in found:
                found[norm] = name
        for up in vault.get('upstreams', []):
            if not isinstance(up, dict):
                continue
            for cached in up.get('cachedNodes') or []:
                if not isinstance(cached, dict):
                    continue
                norm = normalize_ip(str(cached.get('server') or ''))
                name = str(cached.get('name') or '').strip()
                if norm and name and norm not in found:
                    found[norm] = name
        return found

    def _select_nodes_for_profile(self, vault, profile):
        all_nodes = vault.get('nodes', [])
        if profile.get('scope') == 'selected':
            allowed = set(profile.get('nodeIds') or [])
            chosen = [n for n in all_nodes if n.get('id') in allowed]
        else:
            chosen = list(all_nodes)

        if profile.get('orderMode') == 'custom':
            order = profile.get('customOrder') or []
            rank = {nid: idx for idx, nid in enumerate(order)}
            chosen.sort(key=lambda n: (rank.get(n['id'], 10**9), all_nodes.index(n)))
        return chosen

    def _select_upstreams_for_profile(self, vault, profile):
        all_ups = vault.get('upstreams', [])
        if profile.get('scope') == 'selected':
            allowed = set(profile.get('upstreamIds') or [])
            return [u for u in all_ups if u.get('id') in allowed]
        return list(all_ups)

    def _compile_profile(self, vault, profile, health):
        t0 = time.perf_counter()
        sub_policy = profile.get('policy', vault.get('policy', 'demote'))
        selected_nodes = self._select_nodes_for_profile(vault, profile)
        selected_ups = self._select_upstreams_for_profile(vault, profile)

        normal_custom = []
        demoted_custom = []
        excluded_preview = []
        enabled_custom_raw = []

        for node in selected_nodes:
            if not node.get('enabled', True):
                continue
            item = dict(node)
            item['_origin'] = 'custom'
            enabled_custom_raw.append(item)

            vps_id = item.get('vpsId', '')
            vps_info = health.get(vps_id) if vps_id else None
            vps_status = vps_info['status'] if vps_info else ('unlinked' if not vps_id else 'unknown')
            vps_name = vps_info['name'] if vps_info else ''
            exhausted = bool(vps_info.get('quotaExhausted')) if vps_info else False
            offline = (vps_status == 'offline')
            unhealthy = offline or exhausted

            eff_policy = sub_policy if item.get('policy', 'inherit') == 'inherit' else item['policy']
            issue_parts = []
            if offline:
                issue_parts.append('VPS 离线')
            if exhausted:
                issue_parts.append('流量耗尽')
            issue_text = '、'.join(issue_parts)

            surge_ok, surge_note = sp.surge_compat(item)
            meta = {
                'id': item.get('id', ''),
                'name': item['name'],
                'protocol': item['protocol'],
                'source': 'custom',
                'sourceLabel': '自建',
                'server': item['server'],
                'port': item['port'],
                'sni': item.get('sni', ''),
                'vpsId': vps_id,
                'vpsName': vps_name,
                'vpsStatus': vps_status,
                'quotaExhausted': exhausted,
                'policy': eff_policy,
                'surgeSupported': surge_ok,
                'surgeNote': surge_note,
            }

            if unhealthy and eff_policy == 'exclude':
                meta.update(action='excluded', reason=f'{issue_text} · 已排除')
                excluded_preview.append(meta)
            elif unhealthy and eff_policy == 'demote':
                meta.update(action='demoted', reason=f'{issue_text} · 已沉底备用')
                demoted_custom.append((item, meta))
            elif unhealthy and eff_policy == 'keep':
                meta.update(action='kept', reason=f'{issue_text} · 保持顺序')
                normal_custom.append((item, meta))
            else:
                reason = '监控在线' if vps_status == 'online' else ('监控未就绪 · 默认保留' if vps_id else '独立节点')
                meta.update(action='normal', reason=reason)
                normal_custom.append((item, meta))

        upstream_entries = []
        for up in selected_ups:
            if not up.get('enabled', True):
                continue
            up_name = up.get('name', '上游')
            for cached in up.get('cachedNodes', []):
                item = dict(cached)
                item['_origin'] = 'upstream'
                surge_ok, surge_note = sp.surge_compat(item)
                meta = {
                    'id': '',
                    'name': item['name'],
                    'protocol': item['protocol'],
                    'source': 'upstream',
                    'sourceLabel': f'上游 · {up_name}',
                    'server': item['server'],
                    'port': item['port'],
                    'sni': item.get('sni', ''),
                    'vpsId': '',
                    'vpsName': '',
                    'vpsStatus': 'upstream',
                    'quotaExhausted': False,
                    'policy': 'keep',
                    'action': 'normal',
                    'reason': '上游缓存节点',
                    'surgeSupported': surge_ok,
                    'surgeNote': surge_note,
                }
                upstream_entries.append((item, meta))

        combined = normal_custom + upstream_entries + demoted_custom
        fallback_active = False
        fallback_reason = ''

        # Anti-empty safety fallback: never output an empty list solely because linkage excluded all nodes.
        if not combined and enabled_custom_raw:
            fallback_active = True
            fallback_reason = '联动排除后无剩余可用节点，已自动保底保留原始自建节点列表'
            combined = []
            for item in enabled_custom_raw:
                vps_id = item.get('vpsId', '')
                vps_info = health.get(vps_id) if vps_id else None
                surge_ok, surge_note = sp.surge_compat(item)
                combined.append((item, {
                    'id': item.get('id', ''),
                    'name': item['name'],
                    'protocol': item['protocol'],
                    'source': 'custom',
                    'sourceLabel': '自建',
                    'server': item['server'],
                    'port': item['port'],
                    'sni': item.get('sni', ''),
                    'vpsId': vps_id,
                    'vpsName': vps_info['name'] if vps_info else '',
                    'vpsStatus': vps_info['status'] if vps_info else ('unlinked' if not vps_id else 'unknown'),
                    'quotaExhausted': bool(vps_info.get('quotaExhausted')) if vps_info else False,
                    'policy': 'keep',
                    'action': 'fallback',
                    'reason': '防空兜底保留',
                    'surgeSupported': surge_ok,
                    'surgeNote': surge_note,
                }))
            excluded_preview = []

        export_nodes = [entry[0] for entry in combined]
        deduped = sp.deduplicate_nodes(export_nodes)
        preview_list = []
        for idx, (entry, final_node) in enumerate(zip(combined, deduped), start=1):
            row = dict(entry[1])
            row['order'] = idx
            row['exportedName'] = final_node['name']
            preview_list.append(row)
        for ex in excluded_preview:
            row = dict(ex)
            row['order'] = None
            row['exportedName'] = ''
            preview_list.append(row)

        tpl = vault.get('template') if profile.get('useGlobalTemplate', True) else (profile.get('template') or vault.get('template'))
        sr_bytes = sp.render_shadowrocket_base64(export_nodes)
        clash_bytes = sp.render_clash_yaml(export_nodes, tpl)
        surge_bytes, surge_meta = sp.render_surge_conf(export_nodes)
        singbox_bytes = sp.render_singbox_json(export_nodes)
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)

        token_digest = sha256(profile['token'].encode('utf-8')).digest()
        device_entries = tuple(
            DeviceTokenEntry(
                device_id=dev['id'],
                name=dev['name'],
                enabled=bool(dev.get('enabled', True)),
                token_digest=sha256(dev['token'].encode('utf-8')).digest(),
                client_hint=str(dev.get('clientHint') or 'auto'),
            )
            for dev in (profile.get('devices') or [])
            if isinstance(dev, dict) and dev.get('id') and dev.get('token')
        )
        etag = sha256(sr_bytes + b'|' + clash_bytes + b'|' + surge_bytes + b'|' + singbox_bytes).hexdigest()[:16]
        stats = {
            'totalCount': len(export_nodes),
            'customCount': len([e for e in combined if e[1]['source'] == 'custom']),
            'upstreamCount': len(upstream_entries),
            'demotedCount': 0 if fallback_active else len(demoted_custom),
            'excludedCount': len(excluded_preview),
            'surgeCount': surge_meta['exportedCount'],
            'surgeSkippedCount': surge_meta['skippedCount'],
            'fallbackActive': fallback_active,
            'fallbackReason': fallback_reason,
            'compiledAt': int(time.time()),
            'compileMs': elapsed_ms,
        }
        return SubSnapshot(
            sub_id=profile['id'],
            name=profile['name'],
            enabled=bool(profile.get('enabled', True)),
            token_digest=token_digest,
            shadowrocket_bytes=sr_bytes,
            clash_bytes=clash_bytes,
            surge_bytes=surge_bytes,
            singbox_bytes=singbox_bytes,
            preview=tuple(preview_list),
            stats=stats,
            etag=etag,
            max_devices=int(profile.get('maxDevices', 0) or 0),
            limit_action=str(profile.get('limitAction', 'warn') or 'warn'),
            allow_shared_link=bool(profile.get('allowSharedLink', True)),
            device_entries=device_entries,
        )

    def _compile_bundle(self, vault, health):
        t0 = time.perf_counter()
        snaps = tuple(
            self._compile_profile(vault, profile, health)
            for profile in vault.get('subscriptions', [])
        )
        total_ms = round((time.perf_counter() - t0) * 1000, 3)
        return SnapshotBundle(items=snaps, compiled_at=int(time.time()), total_compile_ms=total_ms)

    def _rate_check_and_record(self, client_ip, *, failed=False):
        now = time.monotonic()
        ip = str(client_ip or 'unknown')
        with self._rate_lock:
            while self._global_fails and self._global_fails[0] <= now - TOKEN_FAIL_WINDOW:
                self._global_fails.popleft()
            bucket = self._ip_fails.get(ip)
            if bucket:
                while bucket and bucket[0] <= now - TOKEN_FAIL_WINDOW:
                    bucket.popleft()
                if not bucket:
                    self._ip_fails.pop(ip, None)
                    bucket = None

            if not failed:
                if len(self._global_fails) >= TOKEN_FAIL_GLOBAL:
                    return False
                if bucket and len(bucket) >= TOKEN_FAIL_PER_IP:
                    return False
                return True

            self._global_fails.append(now)
            if bucket is None:
                if len(self._ip_fails) > 256:
                    self._ip_fails.clear()
                bucket = deque()
                self._ip_fails[ip] = bucket
            bucket.append(now)
            return True

    def _ensure_bucket_locked(self, sub_id):
        subs_map = self._telemetry.setdefault('subscriptions', {})
        bucket = subs_map.get(sub_id)
        if bucket is None:
            bucket = {
                'totalPulls': 0,
                'lastPullAt': None,
                'hourlyPulls': {},
                'hourlyLimitBlocks': {},
                'devices': {},
                'namedDevices': {},
                'aliases': {},
            }
            subs_map[sub_id] = bucket
        else:
            bucket.setdefault('devices', {})
            bucket.setdefault('namedDevices', {})
            bucket.setdefault('aliases', {})
            bucket.setdefault('hourlyPulls', {})
            bucket.setdefault('hourlyLimitBlocks', {})
        return bucket

    def _count_active_24h_locked(self, bucket, cutoff_24h, *, valid_named_ids=None):
        """Count distinct 24h active real devices: each named device counts as 1 regardless of IP switches."""
        named_map = bucket.get('namedDevices') or {}
        named_active = 0
        for did, nd in named_map.items():
            if valid_named_ids is not None and did not in valid_named_ids:
                continue
            la = nd.get('lastAllowedAt')
            if isinstance(la, int) and la >= cutoff_24h:
                named_active += 1

        aliases = bucket.get('aliases') or {}
        shared_seen = set()
        for d in (bucket.get('devices') or {}).values():
            if d.get('blocked'):
                continue
            la = d.get('lastAllowedAt')
            if not (isinstance(la, int) and la >= cutoff_24h):
                continue
            alias = str(aliases.get(d['deviceKey']) or '').strip()
            if alias:
                shared_seen.add(('alias', alias.casefold()))
            else:
                shared_seen.add(('key', d['deviceKey']))
        shared_active = len(shared_seen)
        return named_active, shared_active, named_active + shared_active

    def _record_and_check_client(self, snap, *, fmt, user_agent, client_ip):
        """Evaluate manual/limit block rules and update in-memory shared-link telemetry (zero disk I/O)."""
        now = int(time.time())
        cutoff_24h = now - 86400
        hour_key = str((now // 3600) * 3600)
        norm_ip = normalize_ip(str(client_ip or '')) or 'unknown'
        family, label, ua_summary = classify_client_ua(user_agent)
        dkey = make_device_key(norm_ip, family, ua_summary)
        valid_named_ids = {d.device_id for d in snap.device_entries}

        with self._telemetry_lock:
            bucket = self._ensure_bucket_locked(snap.sub_id)
            devices = bucket['devices']
            aliases = bucket['aliases']
            dev = devices.get(dkey)

            # 1. Manual per-device block check (immediate HTTP 403)
            if dev is not None and dev.get('blocked'):
                dev['lastSeenAt'] = now
                dev['lastBlockedAt'] = now
                dev['blockedReason'] = 'manual'
                dev['blockedCount'] = int(dev.get('blockedCount') or 0) + 1
                dev['format'] = fmt
                dev['uaSummary'] = ua_summary
                self._schedule_telemetry_flush_locked()
                return False

            # 2. Optional 24h device-limit auto-block (existing 24h allowed devices keep working)
            max_devices = int(snap.max_devices or 0)
            if max_devices > 0 and snap.limit_action == 'block':
                alias = str(aliases.get(dkey) or '').strip()
                already_allowed_24h = (
                    dev is not None
                    and isinstance(dev.get('lastAllowedAt'), int)
                    and dev['lastAllowedAt'] >= cutoff_24h
                )
                if not already_allowed_24h and alias:
                    alias_cf = alias.casefold()
                    already_allowed_24h = any(
                        not other.get('blocked')
                        and isinstance(other.get('lastAllowedAt'), int)
                        and other['lastAllowedAt'] >= cutoff_24h
                        and str(aliases.get(other['deviceKey']) or '').strip().casefold() == alias_cf
                        for other in devices.values()
                    )
                if not already_allowed_24h:
                    _, _, active_24h = self._count_active_24h_locked(
                        bucket, cutoff_24h, valid_named_ids=valid_named_ids
                    )
                    if active_24h >= max_devices:
                        if dev is None:
                            dev = {
                                'deviceKey': dkey,
                                'ip': norm_ip,
                                'clientFamily': family,
                                'clientLabel': label,
                                'format': fmt,
                                'uaSummary': ua_summary,
                                'firstSeenAt': now,
                                'lastSeenAt': now,
                                'lastAllowedAt': None,
                                'pullCount': 0,
                                'blocked': False,
                                'blockedReason': 'limit_exceeded',
                                'lastBlockedAt': now,
                                'blockedCount': 1,
                            }
                            devices[dkey] = dev
                        else:
                            dev['lastSeenAt'] = now
                            dev['format'] = fmt
                            dev['uaSummary'] = ua_summary
                            dev['blockedReason'] = 'limit_exceeded'
                            dev['lastBlockedAt'] = now
                            dev['blockedCount'] = int(dev.get('blockedCount') or 0) + 1
                        hblocks = bucket.setdefault('hourlyLimitBlocks', {})
                        hblocks[hour_key] = int(hblocks.get(hour_key) or 0) + 1
                        self._prune_bucket_locked(bucket, now)
                        self._schedule_telemetry_flush_locked()
                        return False

            # 3. Allowed pull
            if dev is None:
                dev = {
                    'deviceKey': dkey,
                    'ip': norm_ip,
                    'clientFamily': family,
                    'clientLabel': label,
                    'format': fmt,
                    'uaSummary': ua_summary,
                    'firstSeenAt': now,
                    'lastSeenAt': now,
                    'lastAllowedAt': now,
                    'pullCount': 1,
                    'blocked': False,
                    'blockedReason': '',
                    'lastBlockedAt': None,
                    'blockedCount': 0,
                }
                devices[dkey] = dev
            else:
                dev['ip'] = norm_ip
                dev['clientFamily'] = family
                dev['clientLabel'] = label
                dev['format'] = fmt
                dev['uaSummary'] = ua_summary
                dev['lastSeenAt'] = now
                dev['lastAllowedAt'] = now
                dev['pullCount'] = int(dev.get('pullCount') or 0) + 1
                if dev.get('blockedReason') == 'limit_exceeded':
                    dev['blockedReason'] = ''

            bucket['totalPulls'] = int(bucket.get('totalPulls') or 0) + 1
            bucket['lastPullAt'] = now
            hpulls = bucket.setdefault('hourlyPulls', {})
            hpulls[hour_key] = int(hpulls.get(hour_key) or 0) + 1
            self._prune_bucket_locked(bucket, now)
            self._schedule_telemetry_flush_locked()
            return True

    def _record_named_device_disabled_block(self, snap, dev_entry, *, fmt, user_agent, client_ip):
        """Record a blocked attempt on a disabled named device without leaking token existence."""
        now = int(time.time())
        norm_ip = normalize_ip(str(client_ip or '')) or 'unknown'
        family, label, ua_summary = classify_client_ua(user_agent)
        with self._telemetry_lock:
            bucket = self._ensure_bucket_locked(snap.sub_id)
            named_map = bucket['namedDevices']
            nd = named_map.get(dev_entry.device_id)
            if nd is None:
                nd = {
                    'deviceId': dev_entry.device_id,
                    'pullCount': 0,
                    'blockedCount': 1,
                    'firstSeenAt': now,
                    'lastSeenAt': now,
                    'lastAllowedAt': None,
                    'lastBlockedAt': now,
                    'blockedReason': 'disabled',
                    'lastIp': norm_ip,
                    'lastClientFamily': family,
                    'lastClientLabel': label,
                    'lastFormat': fmt,
                    'lastUa': ua_summary,
                    'recentExits': [],
                }
                named_map[dev_entry.device_id] = nd
            else:
                nd['lastSeenAt'] = now
                nd['lastBlockedAt'] = now
                nd['blockedReason'] = 'disabled'
                nd['blockedCount'] = int(nd.get('blockedCount') or 0) + 1
                nd['lastIp'] = norm_ip
                nd['lastClientFamily'] = family
                nd['lastClientLabel'] = label
                nd['lastFormat'] = fmt
                nd['lastUa'] = ua_summary
            self._schedule_telemetry_flush_locked()

    def _record_and_check_named_device(self, snap, dev_entry, *, fmt, user_agent, client_ip):
        """Aggregate all pulls for a named device strictly under device.id (zero IP fragmentation)."""
        now = int(time.time())
        cutoff_24h = now - 86400
        hour_key = str((now // 3600) * 3600)
        norm_ip = normalize_ip(str(client_ip or '')) or 'unknown'
        family, label, ua_summary = classify_client_ua(user_agent)
        valid_named_ids = {d.device_id for d in snap.device_entries}

        with self._telemetry_lock:
            bucket = self._ensure_bucket_locked(snap.sub_id)
            named_map = bucket['namedDevices']
            nd = named_map.get(dev_entry.device_id)

            max_devices = int(snap.max_devices or 0)
            if max_devices > 0 and snap.limit_action == 'block':
                already_allowed_24h = (
                    nd is not None
                    and isinstance(nd.get('lastAllowedAt'), int)
                    and nd['lastAllowedAt'] >= cutoff_24h
                )
                if not already_allowed_24h:
                    _, _, active_24h = self._count_active_24h_locked(
                        bucket, cutoff_24h, valid_named_ids=valid_named_ids
                    )
                    if active_24h >= max_devices:
                        if nd is None:
                            nd = {
                                'deviceId': dev_entry.device_id,
                                'pullCount': 0,
                                'blockedCount': 1,
                                'firstSeenAt': now,
                                'lastSeenAt': now,
                                'lastAllowedAt': None,
                                'lastBlockedAt': now,
                                'blockedReason': 'limit_exceeded',
                                'lastIp': norm_ip,
                                'lastClientFamily': family,
                                'lastClientLabel': label,
                                'lastFormat': fmt,
                                'lastUa': ua_summary,
                                'recentExits': [],
                            }
                            named_map[dev_entry.device_id] = nd
                        else:
                            nd['lastSeenAt'] = now
                            nd['lastBlockedAt'] = now
                            nd['blockedReason'] = 'limit_exceeded'
                            nd['blockedCount'] = int(nd.get('blockedCount') or 0) + 1
                            nd['lastIp'] = norm_ip
                            nd['lastClientFamily'] = family
                            nd['lastClientLabel'] = label
                            nd['lastFormat'] = fmt
                            nd['lastUa'] = ua_summary
                        hblocks = bucket.setdefault('hourlyLimitBlocks', {})
                        hblocks[hour_key] = int(hblocks.get(hour_key) or 0) + 1
                        self._prune_bucket_locked(bucket, now)
                        self._schedule_telemetry_flush_locked()
                        return False

            if nd is None:
                nd = {
                    'deviceId': dev_entry.device_id,
                    'pullCount': 1,
                    'blockedCount': 0,
                    'firstSeenAt': now,
                    'lastSeenAt': now,
                    'lastAllowedAt': now,
                    'lastBlockedAt': None,
                    'blockedReason': '',
                    'lastIp': norm_ip,
                    'lastClientFamily': family,
                    'lastClientLabel': label,
                    'lastFormat': fmt,
                    'lastUa': ua_summary,
                    'recentExits': [
                        {'ip': norm_ip, 'firstSeenAt': now, 'lastSeenAt': now, 'pullCount': 1},
                    ],
                }
                named_map[dev_entry.device_id] = nd
            else:
                if nd.get('firstSeenAt') is None:
                    nd['firstSeenAt'] = now
                nd['pullCount'] = int(nd.get('pullCount') or 0) + 1
                nd['lastSeenAt'] = now
                nd['lastAllowedAt'] = now
                nd['blockedReason'] = ''
                nd['lastIp'] = norm_ip
                nd['lastClientFamily'] = family
                nd['lastClientLabel'] = label
                nd['lastFormat'] = fmt
                nd['lastUa'] = ua_summary
                exits = list(nd.get('recentExits') or [])
                existing_ex = next((e for e in exits if e.get('ip') == norm_ip), None)
                if existing_ex is not None:
                    existing_ex['lastSeenAt'] = now
                    existing_ex['pullCount'] = int(existing_ex.get('pullCount') or 0) + 1
                else:
                    exits.append({
                        'ip': norm_ip,
                        'firstSeenAt': now,
                        'lastSeenAt': now,
                        'pullCount': 1,
                    })
                exits.sort(key=lambda item: -int(item.get('lastSeenAt') or 0))
                nd['recentExits'] = exits[:MAX_RECENT_EXITS]

            bucket['totalPulls'] = int(bucket.get('totalPulls') or 0) + 1
            bucket['lastPullAt'] = now
            hpulls = bucket.setdefault('hourlyPulls', {})
            hpulls[hour_key] = int(hpulls.get(hour_key) or 0) + 1
            self._prune_bucket_locked(bucket, now)
            self._schedule_telemetry_flush_locked()
            return True

    def _summarize_telemetry(self, profile, *, vps_ips=None, node_ips=None):
        sub_id = profile['id']
        max_devices = int(profile.get('maxDevices', 0) or 0)
        vault_devices = list(profile.get('devices') or [])
        valid_named_ids = {d['id'] for d in vault_devices}
        now = int(time.time())
        cutoff_1h = now - 3600
        cutoff_24h = now - 86400
        cutoff_7d = now - 7 * 86400
        cutoff_hour = now - 86400 - 3599

        with self._telemetry_lock:
            bucket = self._telemetry.get('subscriptions', {}).get(sub_id)
            if bucket:
                self._prune_bucket_locked(bucket, now)
            named_map = (bucket.get('namedDevices') or {}) if bucket else {}
            aliases = (bucket.get('aliases') or {}) if bucket else {}

            # 1. Build sanitized named device list with live exit IP translation
            named_rows = []
            named_active_7d = 0
            disabled_named = 0
            for dev_cfg in vault_devices:
                did = dev_cfg['id']
                enabled = bool(dev_cfg.get('enabled', True))
                nd = named_map.get(did) or {}
                last_allowed = nd.get('lastAllowedAt')
                is_active_24h = enabled and isinstance(last_allowed, int) and last_allowed >= cutoff_24h
                is_active_7d = enabled and isinstance(last_allowed, int) and last_allowed >= cutoff_7d
                if is_active_7d:
                    named_active_7d += 1
                if not enabled:
                    disabled_named += 1
                    status = 'disabled'
                elif isinstance(last_allowed, int) and last_allowed >= cutoff_1h:
                    status = 'active'
                elif isinstance(last_allowed, int) and last_allowed >= cutoff_24h:
                    status = 'today'
                else:
                    status = 'idle'

                raw_exits = list(nd.get('recentExits') or [])
                has_history = len(raw_exits) > 1
                recent_exits = []
                for ex in raw_exits[:MAX_RECENT_EXITS]:
                    eip = ex.get('ip', '')
                    elabel, ekind = classify_exit_ip(eip, vps_ips=vps_ips, node_ips=node_ips)
                    efirst = int(ex.get('firstSeenAt') or ex.get('lastSeenAt') or now)
                    epulls = int(ex.get('pullCount') or 1)
                    is_new_ex = bool(
                        ekind == 'public'
                        and has_history
                        and epulls <= 2
                        and (now - efirst) < 86400
                    )
                    recent_exits.append({
                        'ip': eip,
                        'exitLabel': elabel,
                        'exitKind': ekind,
                        'isNewExit': is_new_ex,
                        'firstSeenAt': efirst,
                        'lastSeenAt': int(ex.get('lastSeenAt') or efirst),
                        'pullCount': epulls,
                    })

                last_ip = nd.get('lastIp', '')
                if last_ip:
                    exit_label, exit_kind = classify_exit_ip(last_ip, vps_ips=vps_ips, node_ips=node_ips)
                    matched_ex = next((e for e in recent_exits if e['ip'] == last_ip), None)
                    is_new_exit = bool(matched_ex['isNewExit']) if matched_ex else False
                else:
                    exit_label, exit_kind, is_new_exit = '', 'none', False

                named_rows.append({
                    'id': did,
                    'name': dev_cfg['name'],
                    'enabled': enabled,
                    'clientHint': dev_cfg.get('clientHint', 'auto'),
                    'note': dev_cfg.get('note', ''),
                    'createdAt': dev_cfg.get('createdAt', ''),
                    'tokenMask': '••••••••••••',
                    'tokenRotatedAt': dev_cfg.get('tokenRotatedAt'),
                    'pullCount': int(nd.get('pullCount') or 0),
                    'blockedCount': int(nd.get('blockedCount') or 0),
                    'firstSeenAt': nd.get('firstSeenAt'),
                    'lastSeenAt': nd.get('lastSeenAt'),
                    'lastAllowedAt': last_allowed,
                    'lastBlockedAt': nd.get('lastBlockedAt'),
                    'blockedReason': nd.get('blockedReason', ''),
                    'lastIp': last_ip,
                    'lastClientFamily': nd.get('lastClientFamily', ''),
                    'lastClientLabel': nd.get('lastClientLabel', ''),
                    'lastFormat': nd.get('lastFormat', ''),
                    'lastUa': nd.get('lastUa', ''),
                    'exitLabel': exit_label,
                    'exitKind': exit_kind,
                    'isNewExit': is_new_exit,
                    'active24h': is_active_24h,
                    'status': status,
                    'recentExits': recent_exits,
                })

            # 2. Shared-link unnamed client telemetry rows
            raw_shared = list((bucket.get('devices') or {}).values()) if bucket else []
            shared_7d_seen = set()
            blocked_devices = 0
            client_rows = []
            for d in raw_shared:
                is_blocked = bool(d.get('blocked', False))
                last_allowed = d.get('lastAllowedAt')
                is_active_24h = (not is_blocked) and isinstance(last_allowed, int) and last_allowed >= cutoff_24h
                is_active_7d = (not is_blocked) and isinstance(last_allowed, int) and last_allowed >= cutoff_7d
                alias = str(aliases.get(d['deviceKey']) or '').strip()
                if is_blocked:
                    blocked_devices += 1
                if is_active_7d:
                    shared_7d_seen.add(('alias', alias.casefold()) if alias else ('key', d['deviceKey']))
                exit_label, exit_kind = classify_exit_ip(d['ip'], vps_ips=vps_ips, node_ips=node_ips)
                client_rows.append({
                    'deviceKey': d['deviceKey'],
                    'ip': d['ip'],
                    'alias': alias,
                    'clientFamily': d['clientFamily'],
                    'clientLabel': d['clientLabel'],
                    'format': d['format'],
                    'uaSummary': d['uaSummary'],
                    'normalizedUa': normalize_ua_summary(d['uaSummary']),
                    'exitLabel': exit_label,
                    'exitKind': exit_kind,
                    'firstSeenAt': d['firstSeenAt'],
                    'lastSeenAt': d['lastSeenAt'],
                    'pullCount': int(d.get('pullCount') or 0),
                    'blocked': is_blocked,
                    'blockedReason': d.get('blockedReason', ''),
                    'lastBlockedAt': d.get('lastBlockedAt'),
                    'blockedCount': int(d.get('blockedCount') or 0),
                    'active24h': is_active_24h,
                })
            client_rows.sort(key=lambda r: (-int(r['lastSeenAt'] or 0), -int(r['pullCount'] or 0)))

            if bucket:
                named_active_24h, shared_active_24h, active_24h = self._count_active_24h_locked(
                    bucket, cutoff_24h, valid_named_ids=valid_named_ids
                )
                pulls_24h = sum(
                    int(v) for k, v in (bucket.get('hourlyPulls') or {}).items()
                    if str(k).isdigit() and int(k) >= cutoff_hour
                )
                limit_blocked_24h = sum(
                    int(v) for k, v in (bucket.get('hourlyLimitBlocks') or {}).items()
                    if str(k).isdigit() and int(k) >= cutoff_hour
                )
                total_pulls = int(bucket.get('totalPulls') or 0)
                last_pull_at = bucket.get('lastPullAt')
            else:
                named_active_24h = shared_active_24h = active_24h = 0
                pulls_24h = limit_blocked_24h = total_pulls = 0
                last_pull_at = None

            active_7d = named_active_7d + len(shared_7d_seen)
            # Summary badges for overview card: show active/recent named devices first
            status_rank = {'active': 0, 'today': 1, 'idle': 2, 'disabled': 3}
            active_badges = [
                {
                    'id': row['id'],
                    'name': row['name'],
                    'enabled': row['enabled'],
                    'status': row['status'],
                    'lastSeenAt': row['lastSeenAt'],
                    'exitLabel': row['exitLabel'],
                    'exitKind': row['exitKind'],
                }
                for row in sorted(
                    named_rows,
                    key=lambda r: (status_rank.get(r['status'], 9), -(int(r['lastSeenAt'] or 0))),
                )
            ]

            telemetry = {
                'active24h': active_24h,
                'active7d': active_7d,
                'namedCount': len(named_rows),
                'namedActive24h': named_active_24h,
                'disabledNamed': disabled_named,
                'sharedActive24h': shared_active_24h,
                'sharedClientsCount': len(client_rows),
                'totalPulls': total_pulls,
                'pulls24h': pulls_24h,
                'blockedDevices': blocked_devices,
                'limitBlocked24h': limit_blocked_24h,
                'overLimit': bool(max_devices > 0 and active_24h > max_devices),
                'lastPullAt': last_pull_at,
                'activeDevices': active_badges,
                'clients': client_rows,
            }
            return telemetry, named_rows

    def export(self, provided_token, *, client_param='', user_agent='', client_ip='127.0.0.1'):
        """Zero-disk-I/O subscription export with constant-time multi-token lookup and client policy.

        Matches both shared subscription tokens and per-device named tokens under /sub/<token>.
        Returns (status_code, body_bytes, mime_type, filename).
        """
        if not self._rate_check_and_record(client_ip, failed=False):
            return 429, b'Too Many Requests\n', 'text/plain', ''

        if not isinstance(provided_token, str) or not 16 <= len(provided_token) <= 128:
            self._rate_check_and_record(client_ip, failed=True)
            return 403, b'Forbidden\n', 'text/plain', ''

        bundle = self._bundle
        digest = sha256(provided_token.encode('utf-8', 'ignore')).digest()
        matched_snap = None
        matched_device = None
        # Constant-time scan across all shared subscription tokens and all named device tokens (no early exit).
        for snap in bundle.items:
            if secrets.compare_digest(digest, snap.token_digest):
                matched_snap = snap
                matched_device = None
            for dev in snap.device_entries:
                if secrets.compare_digest(digest, dev.token_digest):
                    matched_snap = snap
                    matched_device = dev

        if matched_snap is None or not matched_snap.enabled:
            self._rate_check_and_record(client_ip, failed=True)
            return 403, b'Forbidden\n', 'text/plain', ''

        fmt = detect_client_format(client_param, user_agent)

        if matched_device is not None:
            if not matched_device.enabled:
                self._record_named_device_disabled_block(
                    matched_snap, matched_device, fmt=fmt, user_agent=user_agent, client_ip=client_ip
                )
                return 403, b'Forbidden\n', 'text/plain', ''
            if not self._record_and_check_named_device(
                matched_snap, matched_device, fmt=fmt, user_agent=user_agent, client_ip=client_ip
            ):
                return 403, b'Forbidden\n', 'text/plain', ''
        else:
            if not matched_snap.allow_shared_link:
                return 403, b'Forbidden\n', 'text/plain', ''
            if not self._record_and_check_client(
                matched_snap, fmt=fmt, user_agent=user_agent, client_ip=client_ip
            ):
                return 403, b'Forbidden\n', 'text/plain', ''

        if fmt == 'clash':
            return 200, matched_snap.clash_bytes, 'text/yaml', 'vps-monitor.yaml'
        if fmt == 'surge':
            return 200, matched_snap.surge_bytes, 'text/plain', 'vps-monitor.conf'
        if fmt == 'singbox':
            return 200, matched_snap.singbox_bytes, 'application/json', 'vps-monitor.json'
        return 200, matched_snap.shadowrocket_bytes, 'text/plain', 'vps-monitor.txt'

    def _sanitize_node(self, node, health):
        vps_id = node.get('vpsId', '')
        vps_info = health.get(vps_id) if vps_id else None
        surge_ok, surge_note = sp.surge_compat(node)
        out = {
            'id': node['id'],
            'name': node['name'],
            'protocol': node['protocol'],
            'server': node['server'],
            'port': node['port'],
            'sni': node.get('sni', ''),
            'udp': bool(node.get('udp', True)),
            'enabled': bool(node.get('enabled', True)),
            'vpsId': vps_id,
            'vpsName': vps_info['name'] if vps_info else '',
            'vpsStatus': vps_info['status'] if vps_info else ('unlinked' if not vps_id else 'unknown'),
            'quotaExhausted': bool(vps_info.get('quotaExhausted')) if vps_info else False,
            'policy': node.get('policy', 'inherit'),
            'hasSecret': True,
            'secretMask': '••••••••',
            'surgeSupported': surge_ok,
            'surgeNote': surge_note,
        }
        proto = node['protocol']
        if proto == 'vless':
            out.update({
                'network': node.get('network', 'tcp'),
                'security': node.get('security', 'tls'),
                'flow': node.get('flow', ''),
                'fp': node.get('fp', ''),
                'pbk': node.get('pbk', ''),
                'sid': node.get('sid', ''),
                'encryption': node.get('encryption', 'none'),
                'skipCertVerify': bool(node.get('skipCertVerify', False)),
                'path': node.get('path', ''),
                'host': node.get('host', ''),
                'serviceName': node.get('serviceName', ''),
                'alpn': node.get('alpn', ''),
            })
        elif proto == 'hysteria2':
            out.update({
                'obfs': node.get('obfs', ''),
                'hasObfsPassword': bool(node.get('obfsPassword')),
                'up': node.get('up', ''),
                'down': node.get('down', ''),
                'skipCertVerify': bool(node.get('skipCertVerify', False)),
                'alpn': node.get('alpn', ''),
            })
        elif proto == 'ss':
            out.update({
                'cipher': node.get('cipher', ''),
            })
        return out

    def _sanitize_upstream(self, up):
        cached_count = len(up.get('cachedNodes', []))
        return {
            'id': up['id'],
            'name': up['name'],
            'urlMask': mask_url(up.get('url', '')),
            'hasUrl': bool(up.get('url')),
            'enabled': bool(up.get('enabled', True)),
            'intervalMinutes': int(up.get('intervalMinutes', 60)),
            'nodeCount': cached_count,
            'lastSuccessAt': up.get('lastSuccessAt'),
            'lastAttemptAt': up.get('lastAttemptAt'),
            'lastError': up.get('lastError', ''),
            'usingCache': bool(up.get('lastError') and cached_count > 0),
        }

    def _sanitize_profile(self, profile, snap, *, vps_ips=None, node_ips=None):
        max_devices = int(profile.get('maxDevices', 0) or 0)
        limit_action = str(profile.get('limitAction', 'warn') or 'warn')
        if limit_action not in ALLOWED_LIMIT_ACTIONS:
            limit_action = 'warn'
        telemetry, named_devices = self._summarize_telemetry(
            profile, vps_ips=vps_ips, node_ips=node_ips
        )
        return {
            'id': profile['id'],
            'name': profile['name'],
            'enabled': bool(profile.get('enabled', True)),
            'allowSharedLink': bool(profile.get('allowSharedLink', True)),
            'tokenMask': '••••••••••••',
            'tokenRotatedAt': profile.get('tokenRotatedAt'),
            'scope': profile.get('scope', 'all'),
            'nodeIds': list(profile.get('nodeIds') or []),
            'upstreamIds': list(profile.get('upstreamIds') or []),
            'autoIncludeNew': bool(profile.get('autoIncludeNew', True)),
            'orderMode': profile.get('orderMode', 'global'),
            'customOrder': list(profile.get('customOrder') or []),
            'policy': profile.get('policy', 'demote'),
            'useGlobalTemplate': bool(profile.get('useGlobalTemplate', True)),
            'template': profile.get('template', ''),
            'maxDevices': max_devices,
            'limitAction': limit_action,
            'devices': named_devices,
            'telemetry': telemetry,
            'preview': list(snap.preview) if snap else [],
            'stats': dict(snap.stats) if snap else {},
        }

    def overview(self, vps_options=None):
        """Return sanitized multi-subscription state for the authenticated Settings UI."""
        with self._lock:
            vault = self._vault
            health = dict(self._health)
            vps_ips = dict(self._known_vps_ips)
            node_ips = self._collect_node_ips_locked(vault)
            bundle = self._bundle
            snap_by_id = {s.sub_id: s for s in bundle.items}
            nodes = [self._sanitize_node(n, health) for n in vault.get('nodes', [])]
            upstreams = [self._sanitize_upstream(u) for u in vault.get('upstreams', [])]
            subs_list = [
                self._sanitize_profile(
                    p, snap_by_id.get(p['id']), vps_ips=vps_ips, node_ips=node_ips
                )
                for p in vault.get('subscriptions', [])
            ]
            primary = subs_list[0] if subs_list else None
            vps_list = list(vps_options) if vps_options is not None else [
                {'id': v['id'], 'name': v['name'], 'status': v['status'], 'quotaExhausted': v['quotaExhausted']}
                for v in health.values()
            ]
            return {
                'revision': vault.get('revision', 0),
                'policy': primary['policy'] if primary else vault.get('policy', 'demote'),
                'tokenMask': '••••••••••••',
                'tokenRotatedAt': primary['tokenRotatedAt'] if primary else None,
                'nodes': nodes,
                'upstreams': upstreams,
                'subscriptions': subs_list,
                'preview': primary['preview'] if primary else [],
                'stats': primary['stats'] if primary else {},
                'template': vault.get('template', sp.DEFAULT_CLASH_TEMPLATE),
                'compileMs': bundle.total_compile_ms,
                'vpsOptions': vps_list,
            }

    def _find_profile(self, vault, sub_id=None):
        subs = vault.get('subscriptions', [])
        if not subs:
            raise SubError('未找到订阅配置', status=404)
        if not sub_id:
            return subs[0]
        match = next((s for s in subs if s['id'] == sub_id), None)
        if match is None:
            raise SubError('订阅配置不存在', status=404)
        return match

    def _find_named_device(self, profile, device_id):
        did = str(device_id or '').strip()
        if not did:
            raise SubError('设备标识无效')
        match = next((d for d in (profile.get('devices') or []) if d['id'] == did), None)
        if match is None:
            raise SubError('命名设备不存在', status=404)
        return match

    def export_url(self, origin, client='shadowrocket', *, sub_id=None, device_id=None):
        """Return a signed subscription URL for one-click copy (admin POST only)."""
        raw_client = str(client if client is not None else '').strip().lower()
        clean_origin = str(origin or '').rstrip('/')
        with self._lock:
            profile = self._find_profile(self._vault, sub_id)
            pid = profile['id']
            if device_id:
                dev = self._find_named_device(profile, device_id)
                token = dev['token']
                hint = raw_client or str(dev.get('clientHint') or 'auto')
                if hint == 'auto':
                    return {
                        'subId': pid,
                        'deviceId': dev['id'],
                        'client': 'auto',
                        'url': f'{clean_origin}/sub/{token}',
                    }
                fmt = normalize_client_format(hint) or 'shadowrocket'
                return {
                    'subId': pid,
                    'deviceId': dev['id'],
                    'client': fmt,
                    'url': f'{clean_origin}/sub/{token}?client={fmt}',
                }
            token = profile['token']
        if raw_client == 'auto':
            return {
                'subId': pid,
                'client': 'auto',
                'url': f'{clean_origin}/sub/{token}',
            }
        fmt = normalize_client_format(raw_client) or 'shadowrocket'
        return {
            'subId': pid,
            'client': fmt,
            'url': f'{clean_origin}/sub/{token}?client={fmt}',
        }

    def rotate_token(self, confirm=False, *, sub_id=None, vps_options=None):
        if confirm is not True:
            raise SubError('请确认刷新订阅 Token')
        with self._lock:
            new_vault = json.loads(json.dumps(self._vault))
            used_tokens = _all_used_tokens(new_vault)
            profile = self._find_profile(new_vault, sub_id)
            profile['token'] = _generate_unique_token(used_tokens)
            profile['tokenRotatedAt'] = int(time.time())
            new_vault['revision'] = new_vault.get('revision', 0) + 1
            _save_vault(self.state_dir, new_vault)
            self._vault = new_vault
            self._bundle = self._compile_bundle(self._vault, self._health)
            rotated_id = profile['id']
        # Reset shared-link downstream telemetry & old blocklist while preserving named device slots
        self._reset_sub_telemetry(rotated_id, keep_blocked=False, keep_named=True)
        res = self.overview(vps_options=vps_options)
        res['changed'] = rotated_id
        return res

    def mutate_device(self, body, *, vps_options=None):
        """Manage per-device named subscription slots (authenticated POST only)."""
        if not isinstance(body, dict):
            raise SubError('请求内容无效')
        action = body.get('action')
        if action not in ('add', 'edit', 'toggle', 'rotate', 'remove'):
            raise SubError('未知命名设备操作')

        removed_pair = None
        with self._lock:
            new_vault = json.loads(json.dumps(self._vault))
            used_tokens = _all_used_tokens(new_vault)
            profile = self._find_profile(new_vault, body.get('subId') or None)
            devices = profile.setdefault('devices', [])

            if action == 'add':
                if len(devices) >= MAX_NAMED_DEVICES:
                    raise SubError(f'当前订阅命名设备数量已达上限 ({MAX_NAMED_DEVICES})')
                name = _clean_device_name(body.get('name', ''))
                if any(d['name'].casefold() == name.casefold() for d in devices):
                    raise SubError('设备名称已存在', status=409)
                hint = _validate_client_hint(body.get('clientHint', 'auto'))
                note = _clean_device_note(body.get('note', ''))
                enabled = bool(body.get('enabled', True))
                existing_ids = {d['id'] for d in devices}
                while True:
                    did = 'dev_' + secrets.token_hex(6)
                    if did not in existing_ids:
                        break
                entry = {
                    'id': did,
                    'name': name,
                    'token': _generate_unique_token(used_tokens),
                    'enabled': enabled,
                    'clientHint': hint,
                    'note': note,
                    'createdAt': _utc_iso_now(),
                    'tokenRotatedAt': int(time.time()),
                }
                devices.append(entry)
                changed = did

            elif action == 'edit':
                dev = self._find_named_device(profile, body.get('deviceId') or body.get('id'))
                if 'name' in body:
                    name = _clean_device_name(body.get('name', ''))
                    if any(d is not dev and d['name'].casefold() == name.casefold() for d in devices):
                        raise SubError('设备名称已存在', status=409)
                    dev['name'] = name
                if 'clientHint' in body:
                    dev['clientHint'] = _validate_client_hint(body.get('clientHint'))
                if 'note' in body:
                    dev['note'] = _clean_device_note(body.get('note', ''))
                if isinstance(body.get('enabled'), bool):
                    dev['enabled'] = body['enabled']
                changed = dev['id']

            elif action == 'toggle':
                dev = self._find_named_device(profile, body.get('deviceId') or body.get('id'))
                if isinstance(body.get('enabled'), bool):
                    dev['enabled'] = body['enabled']
                else:
                    dev['enabled'] = not dev.get('enabled', True)
                changed = dev['id']

            elif action == 'rotate':
                if body.get('confirm') is not True:
                    raise SubError('请确认轮换该设备的专属链接')
                dev = self._find_named_device(profile, body.get('deviceId') or body.get('id'))
                dev['token'] = _generate_unique_token(used_tokens)
                dev['tokenRotatedAt'] = int(time.time())
                changed = dev['id']

            elif action == 'remove':
                if body.get('confirm') is not True:
                    raise SubError('请确认删除该命名设备')
                dev = self._find_named_device(profile, body.get('deviceId') or body.get('id'))
                devices.remove(dev)
                changed = dev['id']
                removed_pair = (profile['id'], dev['id'])

            new_vault['revision'] = new_vault.get('revision', 0) + 1
            _save_vault(self.state_dir, new_vault)
            self._vault = new_vault
            self._bundle = self._compile_bundle(self._vault, self._health)

        if removed_pair is not None:
            sid, did = removed_pair
            with self._telemetry_lock:
                bucket = self._telemetry.get('subscriptions', {}).get(sid)
                if bucket and isinstance(bucket.get('namedDevices'), dict) and did in bucket['namedDevices']:
                    bucket['namedDevices'].pop(did, None)
                    self._save_telemetry_now_locked()

        res = self.overview(vps_options=vps_options)
        res['changed'] = changed
        return res

    def mutate_clients(self, body, *, vps_options=None):
        """Manage downstream client blocklist, aliases, shared-link switch, and telemetry records."""
        if not isinstance(body, dict):
            raise SubError('请求内容无效')
        action = body.get('action')
        if action not in ('block', 'unblock', 'clear', 'alias', 'set_shared'):
            raise SubError('未知下游设备操作')

        if action == 'set_shared':
            if not isinstance(body.get('allowSharedLink'), bool):
                raise SubError('共享链接开关参数无效')
            with self._lock:
                new_vault = json.loads(json.dumps(self._vault))
                profile = self._find_profile(new_vault, body.get('subId') or None)
                profile['allowSharedLink'] = body['allowSharedLink']
                new_vault['revision'] = new_vault.get('revision', 0) + 1
                _save_vault(self.state_dir, new_vault)
                self._vault = new_vault
                self._bundle = self._compile_bundle(self._vault, self._health)
                sub_id = profile['id']
            res = self.overview(vps_options=vps_options)
            res['changed'] = sub_id
            return res

        with self._lock:
            profile = self._find_profile(self._vault, body.get('subId') or None)
            sub_id = profile['id']

        if action == 'clear':
            keep_blocked = bool(body.get('keepBlocked', False))
            self._reset_sub_telemetry(sub_id, keep_blocked=keep_blocked, keep_named=False)
            res = self.overview(vps_options=vps_options)
            res['changed'] = sub_id
            return res

        if action == 'alias':
            alias = _clean_alias(body.get('alias', ''))
            keys = []
            if isinstance(body.get('deviceKeys'), list):
                keys = [str(k or '').strip() for k in body['deviceKeys'] if str(k or '').strip()]
            elif body.get('deviceKey'):
                keys = [str(body.get('deviceKey') or '').strip()]
            keys = list(dict.fromkeys(k for k in keys if len(k) <= 32))
            if not keys:
                raise SubError('设备标识无效')
            with self._telemetry_lock:
                bucket = self._telemetry.get('subscriptions', {}).get(sub_id)
                devices = bucket.get('devices', {}) if bucket else {}
                found_any = False
                aliases = bucket.setdefault('aliases', {}) if bucket else {}
                for dk in keys:
                    if dk in devices:
                        found_any = True
                        if alias:
                            aliases[dk] = alias
                        else:
                            aliases.pop(dk, None)
                if not found_any:
                    raise SubError('下游设备记录不存在', status=404)
                self._save_telemetry_now_locked()
            res = self.overview(vps_options=vps_options)
            res['changed'] = keys[0]
            return res

        device_key = str(body.get('deviceKey') or '').strip()
        if not device_key or len(device_key) > 32:
            raise SubError('设备标识无效')

        now = int(time.time())
        with self._telemetry_lock:
            bucket = self._telemetry.get('subscriptions', {}).get(sub_id)
            devices = bucket.get('devices', {}) if bucket else {}
            dev = devices.get(device_key)
            if dev is None:
                raise SubError('下游设备记录不存在', status=404)
            if action == 'block':
                dev['blocked'] = True
                dev['blockedReason'] = 'manual'
                dev['lastBlockedAt'] = now
            else:
                dev['blocked'] = False
                dev['blockedReason'] = ''
            self._save_telemetry_now_locked()

        res = self.overview(vps_options=vps_options)
        res['changed'] = device_key
        return res

    def mutate_profile(self, body, *, vps_options=None):
        """Create, edit, toggle, reorder nodes within, or delete a subscription profile."""
        if not isinstance(body, dict):
            raise SubError('请求内容无效')
        action = body.get('action')
        if action not in ('add', 'edit', 'remove', 'toggle', 'reorder_nodes'):
            raise SubError('未知订阅操作')

        with self._lock:
            new_vault = json.loads(json.dumps(self._vault))
            subs = new_vault['subscriptions']
            valid_node_ids = {n['id'] for n in new_vault.get('nodes', [])}
            valid_up_ids = {u['id'] for u in new_vault.get('upstreams', [])}

            if action == 'add':
                if len(subs) >= MAX_SUBSCRIPTIONS:
                    raise SubError(f'订阅配置数量已达上限 ({MAX_SUBSCRIPTIONS})')
                name = sp._clean_line(body.get('name', ''), '订阅名称', max_len=40, required=True)
                if any(s['name'].casefold() == name.casefold() for s in subs):
                    raise SubError('订阅名称已存在', status=409)
                scope = str(body.get('scope', 'all')).strip().lower()
                if scope not in ('all', 'selected'):
                    raise SubError('节点范围设置无效')
                order_mode = str(body.get('orderMode', 'global')).strip().lower()
                if order_mode not in ('global', 'custom'):
                    raise SubError('排序模式无效')
                policy = str(body.get('policy', 'demote')).strip().lower()
                if policy not in sp.ALLOWED_GLOBAL_POLICIES:
                    raise SubError('联动策略无效')
                use_global_tpl = bool(body.get('useGlobalTemplate', True))
                tpl = str(body.get('template', '') or '')
                if not use_global_tpl:
                    try:
                        sp.validate_yaml_template(tpl)
                    except sp.ParseError as exc:
                        raise SubError(str(exc)) from None
                node_ids = list(dict.fromkeys(x for x in (body.get('nodeIds') or []) if x in valid_node_ids))
                up_ids = list(dict.fromkeys(x for x in (body.get('upstreamIds') or []) if x in valid_up_ids))
                custom_order = list(dict.fromkeys(x for x in (body.get('customOrder') or []) if x in valid_node_ids))
                max_devices = _validate_max_devices(body.get('maxDevices', 0))
                limit_action = _validate_limit_action(body.get('limitAction', 'warn'))
                used_tokens = _all_used_tokens(new_vault)
                entry = _new_profile(
                    name=name,
                    token=_generate_unique_token(used_tokens),
                    policy=policy,
                    scope=scope,
                    node_ids=node_ids,
                    upstream_ids=up_ids,
                    auto_include_new=bool(body.get('autoIncludeNew', True)),
                    order_mode=order_mode,
                    custom_order=custom_order,
                    use_global_template=use_global_tpl,
                    template=tpl if not use_global_tpl else '',
                    max_devices=max_devices,
                    limit_action=limit_action,
                    allow_shared_link=bool(body.get('allowSharedLink', True)),
                )
                entry['enabled'] = bool(body.get('enabled', True))
                subs.append(entry)
                changed = entry['id']

            elif action == 'edit':
                entry = self._find_profile(new_vault, body.get('id'))
                if 'name' in body:
                    name = sp._clean_line(body['name'], '订阅名称', max_len=40, required=True)
                    if any(s is not entry and s['name'].casefold() == name.casefold() for s in subs):
                        raise SubError('订阅名称已存在', status=409)
                    entry['name'] = name
                if isinstance(body.get('enabled'), bool):
                    entry['enabled'] = body['enabled']
                if 'scope' in body:
                    scope = str(body['scope']).strip().lower()
                    if scope not in ('all', 'selected'):
                        raise SubError('节点范围设置无效')
                    entry['scope'] = scope
                if 'nodeIds' in body:
                    if not isinstance(body['nodeIds'], list):
                        raise SubError('自建节点勾选列表无效')
                    entry['nodeIds'] = list(dict.fromkeys(x for x in body['nodeIds'] if x in valid_node_ids))
                if 'upstreamIds' in body:
                    if not isinstance(body['upstreamIds'], list):
                        raise SubError('上游订阅勾选列表无效')
                    entry['upstreamIds'] = list(dict.fromkeys(x for x in body['upstreamIds'] if x in valid_up_ids))
                if isinstance(body.get('autoIncludeNew'), bool):
                    entry['autoIncludeNew'] = body['autoIncludeNew']
                if 'orderMode' in body:
                    om = str(body['orderMode']).strip().lower()
                    if om not in ('global', 'custom'):
                        raise SubError('排序模式无效')
                    entry['orderMode'] = om
                if 'customOrder' in body:
                    if not isinstance(body['customOrder'], list):
                        raise SubError('自定义排序列表无效')
                    entry['customOrder'] = list(dict.fromkeys(x for x in body['customOrder'] if x in valid_node_ids))
                if 'policy' in body:
                    pol = str(body['policy']).strip().lower()
                    if pol not in sp.ALLOWED_GLOBAL_POLICIES:
                        raise SubError('联动策略无效')
                    entry['policy'] = pol
                if 'useGlobalTemplate' in body:
                    entry['useGlobalTemplate'] = bool(body['useGlobalTemplate'])
                if body.get('resetTemplate') is True:
                    entry['useGlobalTemplate'] = True
                    entry['template'] = ''
                elif 'template' in body and not entry['useGlobalTemplate']:
                    tpl = str(body['template'] or '')
                    try:
                        sp.validate_yaml_template(tpl)
                    except sp.ParseError as exc:
                        raise SubError(str(exc)) from None
                    entry['template'] = tpl
                elif not entry['useGlobalTemplate'] and not entry.get('template'):
                    entry['template'] = new_vault.get('template', sp.DEFAULT_CLASH_TEMPLATE)
                if 'maxDevices' in body:
                    entry['maxDevices'] = _validate_max_devices(body['maxDevices'])
                if 'limitAction' in body:
                    entry['limitAction'] = _validate_limit_action(body['limitAction'])
                if isinstance(body.get('allowSharedLink'), bool):
                    entry['allowSharedLink'] = body['allowSharedLink']
                changed = entry['id']

            elif action == 'toggle':
                entry = self._find_profile(new_vault, body.get('id'))
                if isinstance(body.get('enabled'), bool):
                    entry['enabled'] = body['enabled']
                else:
                    entry['enabled'] = not entry.get('enabled', True)
                changed = entry['id']

            elif action == 'reorder_nodes':
                entry = self._find_profile(new_vault, body.get('id'))
                order = body.get('order')
                if not isinstance(order, list):
                    raise SubError('排序列表无效')
                entry['customOrder'] = list(dict.fromkeys(x for x in order if x in valid_node_ids))
                entry['orderMode'] = 'custom'
                changed = entry['id']

            elif action == 'remove':
                if body.get('confirm') is not True:
                    raise SubError('请确认删除该订阅配置')
                if len(subs) <= 1:
                    raise SubError('至少保留一个订阅配置', status=409)
                entry = self._find_profile(new_vault, body.get('id'))
                subs.remove(entry)
                changed = entry['id']

            new_vault['revision'] = new_vault.get('revision', 0) + 1
            _save_vault(self.state_dir, new_vault)
            self._vault = new_vault
            self._bundle = self._compile_bundle(self._vault, self._health)

        if action == 'remove':
            self._reset_sub_telemetry(changed, keep_blocked=False)

        result = self.overview(vps_options=vps_options)
        result['changed'] = changed
        return result

    def mutate_node(self, body, *, vps_options=None):
        if not isinstance(body, dict):
            raise SubError('请求内容无效')
        action = body.get('action')
        if action not in ('add', 'edit', 'remove', 'toggle', 'reorder', 'import_uri'):
            raise SubError('未知节点操作')

        with self._lock:
            new_vault = json.loads(json.dumps(self._vault))
            nodes = new_vault['nodes']
            subs = new_vault['subscriptions']

            if action == 'import_uri':
                if len(nodes) >= MAX_CUSTOM_NODES:
                    raise SubError(f'自建节点数量已达上限 ({MAX_CUSTOM_NODES})')
                try:
                    parsed = sp.parse_uri(body.get('uri', ''))
                except sp.ParseError as exc:
                    raise SubError(str(exc)) from None
                if body.get('vpsId'):
                    parsed['vpsId'] = str(body['vpsId']).strip()[:40]
                if body.get('policy') in sp.ALLOWED_POLICIES:
                    parsed['policy'] = body['policy']
                parsed['id'] = 'n' + secrets.token_hex(8)
                nodes.append(parsed)
                for sub in subs:
                    if sub.get('scope') == 'selected' and sub.get('autoIncludeNew', True):
                        sub.setdefault('nodeIds', []).append(parsed['id'])
                    if sub.get('orderMode') == 'custom' and sub.get('autoIncludeNew', True):
                        sub.setdefault('customOrder', []).append(parsed['id'])
                changed = parsed['id']

            elif action == 'add':
                if len(nodes) >= MAX_CUSTOM_NODES:
                    raise SubError(f'自建节点数量已达上限 ({MAX_CUSTOM_NODES})')
                try:
                    parsed = sp.validate_node(body.get('node', body), require_secret=True)
                except sp.ParseError as exc:
                    raise SubError(str(exc)) from None
                parsed['id'] = 'n' + secrets.token_hex(8)
                nodes.append(parsed)
                for sub in subs:
                    if sub.get('scope') == 'selected' and sub.get('autoIncludeNew', True):
                        sub.setdefault('nodeIds', []).append(parsed['id'])
                    if sub.get('orderMode') == 'custom' and sub.get('autoIncludeNew', True):
                        sub.setdefault('customOrder', []).append(parsed['id'])
                changed = parsed['id']

            elif action == 'edit':
                nid = body.get('id')
                idx = next((i for i, n in enumerate(nodes) if n['id'] == nid), None)
                if idx is None:
                    raise SubError('节点不存在或已删除', status=404)
                existing = nodes[idx]
                try:
                    parsed = sp.validate_node(body.get('node', body), existing=existing, require_secret=True)
                except sp.ParseError as exc:
                    raise SubError(str(exc)) from None
                parsed['id'] = existing['id']
                nodes[idx] = parsed
                changed = existing['id']

            elif action == 'remove':
                nid = body.get('id')
                if body.get('confirm') is not True:
                    raise SubError('请确认删除该节点')
                idx = next((i for i, n in enumerate(nodes) if n['id'] == nid), None)
                if idx is None:
                    raise SubError('节点不存在或已删除', status=404)
                nodes.pop(idx)
                for sub in subs:
                    if nid in sub.get('nodeIds', []):
                        sub['nodeIds'] = [x for x in sub['nodeIds'] if x != nid]
                    if nid in sub.get('customOrder', []):
                        sub['customOrder'] = [x for x in sub['customOrder'] if x != nid]
                changed = nid

            elif action == 'toggle':
                nid = body.get('id')
                target = next((n for n in nodes if n['id'] == nid), None)
                if target is None:
                    raise SubError('节点不存在或已删除', status=404)
                if isinstance(body.get('enabled'), bool):
                    target['enabled'] = body['enabled']
                else:
                    target['enabled'] = not target.get('enabled', True)
                changed = nid

            elif action == 'reorder':
                order = body.get('order')
                if not isinstance(order, list) or len(order) != len(nodes):
                    raise SubError('排序列表与当前节点数不匹配', status=409)
                by_id = {n['id']: n for n in nodes}
                if set(order) != set(by_id):
                    raise SubError('排序列表包含无效或重复节点', status=409)
                new_vault['nodes'] = [by_id[nid] for nid in order]
                changed = 'order'

            new_vault['revision'] = new_vault.get('revision', 0) + 1
            _save_vault(self.state_dir, new_vault)
            self._vault = new_vault
            self._bundle = self._compile_bundle(self._vault, self._health)

        result = self.overview(vps_options=vps_options)
        result['changed'] = changed
        return result

    def mutate_upstream(self, body, *, vps_options=None):
        if not isinstance(body, dict):
            raise SubError('请求内容无效')
        action = body.get('action')
        if action not in ('add', 'edit', 'remove', 'toggle', 'sync'):
            raise SubError('未知上游订阅操作')

        if action == 'sync':
            sync_report = self.sync_upstreams(target_id=body.get('id') or None)
            result = self.overview(vps_options=vps_options)
            result['sync'] = sync_report
            return result

        with self._lock:
            new_vault = json.loads(json.dumps(self._vault))
            ups = new_vault['upstreams']
            subs = new_vault['subscriptions']

            if action == 'add':
                if len(ups) >= MAX_UPSTREAMS:
                    raise SubError(f'上游订阅数量已达上限 ({MAX_UPSTREAMS})')
                name = sp._clean_line(body.get('name', ''), '上游名称', max_len=40, required=True)
                url = validate_upstream_url(body.get('url', ''))
                interval = _validate_interval(body.get('intervalMinutes', 60))
                enabled = bool(body.get('enabled', True))
                entry = {
                    'id': 'u' + secrets.token_hex(8),
                    'name': name,
                    'url': url,
                    'enabled': enabled,
                    'intervalMinutes': interval,
                    'lastSuccessAt': None,
                    'lastAttemptAt': None,
                    'lastError': '',
                    'cachedNodes': [],
                }
                ups.append(entry)
                changed = entry['id']

            elif action == 'edit':
                uid = body.get('id')
                entry = next((u for u in ups if u['id'] == uid), None)
                if entry is None:
                    raise SubError('上游订阅不存在', status=404)
                if 'name' in body:
                    entry['name'] = sp._clean_line(body['name'], '上游名称', max_len=40, required=True)
                if body.get('url') and str(body['url']).strip():
                    entry['url'] = validate_upstream_url(body['url'])
                if 'intervalMinutes' in body:
                    entry['intervalMinutes'] = _validate_interval(body['intervalMinutes'])
                if isinstance(body.get('enabled'), bool):
                    entry['enabled'] = body['enabled']
                changed = uid

            elif action == 'remove':
                uid = body.get('id')
                if body.get('confirm') is not True:
                    raise SubError('请确认删除该上游订阅')
                idx = next((i for i, u in enumerate(ups) if u['id'] == uid), None)
                if idx is None:
                    raise SubError('上游订阅不存在', status=404)
                ups.pop(idx)
                for sub in subs:
                    if uid in sub.get('upstreamIds', []):
                        sub['upstreamIds'] = [x for x in sub['upstreamIds'] if x != uid]
                changed = uid

            elif action == 'toggle':
                uid = body.get('id')
                entry = next((u for u in ups if u['id'] == uid), None)
                if entry is None:
                    raise SubError('上游订阅不存在', status=404)
                if isinstance(body.get('enabled'), bool):
                    entry['enabled'] = body['enabled']
                else:
                    entry['enabled'] = not entry.get('enabled', True)
                changed = uid

            new_vault['revision'] = new_vault.get('revision', 0) + 1
            _save_vault(self.state_dir, new_vault)
            self._vault = new_vault
            self._bundle = self._compile_bundle(self._vault, self._health)

        result = self.overview(vps_options=vps_options)
        result['changed'] = changed
        return result

    def sync_due(self):
        now = int(time.time())
        due_ids = []
        with self._lock:
            for up in self._vault.get('upstreams', []):
                if not up.get('enabled', True):
                    continue
                interval = int(up.get('intervalMinutes', 0))
                if interval <= 0:
                    continue
                last = up.get('lastAttemptAt') or 0
                if now - last >= interval * 60:
                    due_ids.append(up['id'])
        for uid in due_ids:
            self.sync_upstreams(target_id=uid)

    def sync_upstreams(self, *, target_id=None):
        """Fetch and parse upstream subscription(s) off-lock with anti-avalanche cache fallback."""
        with self._lock:
            targets = []
            for up in self._vault.get('upstreams', []):
                if target_id is not None:
                    if up['id'] == target_id:
                        targets.append((up['id'], up['name'], up['url']))
                        break
                elif up.get('enabled', True):
                    targets.append((up['id'], up['name'], up['url']))
        if target_id is not None and not targets:
            raise SubError('上游订阅不存在', status=404)

        reports = []
        for uid, uname, url in targets:
            now = int(time.time())
            parsed_nodes = None
            skipped = 0
            err_msg = ''
            try:
                raw = self._fetcher(url)
                parsed_nodes, skipped = sp.parse_subscription_payload(raw)
                if not parsed_nodes:
                    err_msg = '上游未解析到有效节点，已保留缓存'
            except TimeoutError:
                err_msg = '拉取超时，已保留上次缓存'
            except PermissionError:
                err_msg = '上游地址被安全策略拦截'
            except SubError as exc:
                err_msg = str(exc)
            except sp.ParseError:
                err_msg = '上游内容解码失败，已保留上次缓存'
            except OSError as exc:
                msg = str(exc)
                if msg.startswith('上游返回 HTTP '):
                    err_msg = msg + '，已保留上次缓存'
                else:
                    err_msg = '网络请求失败，已保留上次缓存'
            except Exception:
                err_msg = '同步异常，已保留上次缓存'

            with self._lock:
                new_vault = json.loads(json.dumps(self._vault))
                entry = next((u for u in new_vault['upstreams'] if u['id'] == uid), None)
                if entry is None:
                    continue
                entry['lastAttemptAt'] = now
                if not err_msg and parsed_nodes:
                    entry['cachedNodes'] = parsed_nodes
                    entry['lastSuccessAt'] = now
                    entry['lastError'] = ''
                    ok = True
                    count = len(parsed_nodes)
                else:
                    entry['lastError'] = err_msg or '同步失败，已保留上次缓存'
                    ok = False
                    count = len(entry.get('cachedNodes', []))
                new_vault['revision'] = new_vault.get('revision', 0) + 1
                _save_vault(self.state_dir, new_vault)
                self._vault = new_vault
                self._bundle = self._compile_bundle(self._vault, self._health)

            reports.append({
                'id': uid,
                'name': uname,
                'ok': ok,
                'nodeCount': count,
                'skipped': skipped,
                'error': '' if ok else entry['lastError'],
            })
        return reports

    def update_settings(self, body, *, vps_options=None):
        """Update global default template/policy or a targeted subscription's policy/template."""
        if not isinstance(body, dict):
            raise SubError('设置内容无效')
        sub_id = body.get('subId') or None
        with self._lock:
            new_vault = json.loads(json.dumps(self._vault))
            if 'policy' in body:
                pol = str(body['policy']).strip().lower()
                if pol not in sp.ALLOWED_GLOBAL_POLICIES:
                    raise SubError('联动策略无效')
                if sub_id:
                    target = self._find_profile(new_vault, sub_id)
                    target['policy'] = pol
                else:
                    new_vault['policy'] = pol
                    if new_vault.get('subscriptions'):
                        new_vault['subscriptions'][0]['policy'] = pol
            if body.get('resetTemplate') is True:
                if sub_id:
                    target = self._find_profile(new_vault, sub_id)
                    target['useGlobalTemplate'] = True
                    target['template'] = ''
                else:
                    new_vault['template'] = sp.DEFAULT_CLASH_TEMPLATE
            elif 'template' in body:
                tpl = body['template']
                try:
                    sp.validate_yaml_template(tpl)
                except sp.ParseError as exc:
                    raise SubError(str(exc)) from None
                if sub_id:
                    target = self._find_profile(new_vault, sub_id)
                    target['useGlobalTemplate'] = False
                    target['template'] = tpl
                else:
                    new_vault['template'] = tpl
            new_vault['revision'] = new_vault.get('revision', 0) + 1
            _save_vault(self.state_dir, new_vault)
            self._vault = new_vault
            self._bundle = self._compile_bundle(self._vault, self._health)
        return self.overview(vps_options=vps_options)


def _validate_interval(value):
    if isinstance(value, bool):
        raise SubError('同步间隔无效')
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value.strip())
    if type(value) is not int or not (value == 0 or 5 <= value <= 1440):
        raise SubError('同步间隔应为 0（仅手动）或 5 至 1440 分钟')
    return value


def _validate_max_devices(value):
    if isinstance(value, bool):
        raise SubError('设备数上限无效')
    if value is None or value == '':
        return 0
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return 0
        if not text.isdigit():
            raise SubError('设备数上限应为 0 至 1000 之间的整数')
        value = int(text)
    if type(value) is not int or not 0 <= value <= MAX_DEVICES_CAP:
        raise SubError('设备数上限应为 0（不限制）至 1000 之间的整数')
    return value


def _validate_limit_action(value):
    val = str(value if value is not None else 'warn').strip().lower()
    if val not in ALLOWED_LIMIT_ACTIONS:
        raise SubError('超限策略无效，仅支持 warn 或 block')
    return val
