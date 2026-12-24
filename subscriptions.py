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
from hashlib import sha256
import http.client
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import threading
import time
from urllib.parse import urljoin, urlsplit

import sources
import sub_parser as sp

VAULT_FILE = 'subs_vault.json'
MAX_UPSTREAM_BYTES = 1024 * 1024  # 1 MiB
MAX_CUSTOM_NODES = 200
MAX_UPSTREAMS = 24
MAX_SUBSCRIPTIONS = 16
MAX_REDIRECTS = 3
TOKEN_FAIL_WINDOW = 60
TOKEN_FAIL_PER_IP = 12
TOKEN_FAIL_GLOBAL = 60
DEFAULT_SUB_NAME = '我的VPS'


class SubError(ValueError):
    """User-facing validation or state conflict error."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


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
                 order_mode='global', custom_order=None, use_global_template=True, template=''):
    return {
        'id': 's' + secrets.token_hex(8),
        'name': name,
        'enabled': True,
        'token': token or secrets.token_urlsafe(32),
        'tokenRotatedAt': int(rotated_at or time.time()),
        'scope': scope if scope in ('all', 'selected') else 'all',
        'nodeIds': list(node_ids or []),
        'upstreamIds': list(upstream_ids or []),
        'autoIncludeNew': bool(auto_include_new),
        'orderMode': order_mode if order_mode in ('global', 'custom') else 'global',
        'customOrder': list(custom_order or []),
        'policy': policy if policy in sp.ALLOWED_GLOBAL_POLICIES else 'demote',
        'useGlobalTemplate': bool(use_global_template),
        'template': str(template or ''),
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


def _normalize_profile(raw, *, valid_node_ids, valid_up_ids):
    if not isinstance(raw, dict):
        raise ValueError('订阅配置项无效')
    token = raw.get('token', '')
    if not isinstance(token, str) or len(token) < 24:
        raise ValueError('订阅 Token 格式无效')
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
    node_ids = [x for x in (raw.get('nodeIds') or []) if x in valid_node_ids]
    up_ids = [x for x in (raw.get('upstreamIds') or []) if x in valid_up_ids]
    custom_order = [x for x in (raw.get('customOrder') or []) if x in valid_node_ids]
    # Deduplicate preserving order
    node_ids = list(dict.fromkeys(node_ids))
    up_ids = list(dict.fromkeys(up_ids))
    custom_order = list(dict.fromkeys(custom_order))
    return {
        'id': str(sid),
        'name': name,
        'enabled': bool(raw.get('enabled', True)),
        'token': token,
        'tokenRotatedAt': int(raw.get('tokenRotatedAt') or time.time()),
        'scope': scope,
        'nodeIds': node_ids,
        'upstreamIds': up_ids,
        'autoIncludeNew': bool(raw.get('autoIncludeNew', True)),
        'orderMode': order_mode,
        'customOrder': custom_order,
        'policy': policy,
        'useGlobalTemplate': bool(raw.get('useGlobalTemplate', True)),
        'template': str(raw.get('template') or ''),
    }


class SubscriptionManager:
    """Thread-safe multi-subscription vault and atomic 4-format in-memory snapshot store."""

    def __init__(self, state_dir=None, *, fetcher=None):
        self.state_dir = Path(state_dir) if state_dir is not None else sources.STATE
        self._fetcher = fetcher or fetch_upstream
        self._lock = threading.Lock()
        self._rate_lock = threading.Lock()
        self._ip_fails = {}
        self._global_fails = deque()
        self._health = {}
        self._stop = threading.Event()
        self._sync_thread = None

        self._vault = self._load_or_init()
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
            data['subscriptions'] = [
                _normalize_profile(s, valid_node_ids=valid_node_ids, valid_up_ids=valid_up_ids)
                for s in data['subscriptions'][:MAX_SUBSCRIPTIONS]
            ]
            data['version'] = 2

        if migrated:
            _save_vault(self.state_dir, data)
        return data

    def start(self):
        if self._sync_thread is not None and self._sync_thread.is_alive():
            return
        self._sync_thread = threading.Thread(target=self._sync_loop, daemon=True, name='sub-sync')
        self._sync_thread.start()

    def close(self):
        self._stop.set()
        if self._sync_thread is not None and self._sync_thread.is_alive():
            self._sync_thread.join(timeout=3)

    def _sync_loop(self):
        while not self._stop.is_set():
            try:
                self.sync_due()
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

    def export(self, provided_token, *, client_param='', user_agent='', client_ip='127.0.0.1'):
        """Lock-free, zero-disk-I/O subscription export with constant-time multi-token lookup.

        Returns (status_code, body_bytes, mime_type, filename).
        """
        if not self._rate_check_and_record(client_ip, failed=False):
            return 429, b'Too Many Requests\n', 'text/plain', ''

        if not isinstance(provided_token, str) or not 16 <= len(provided_token) <= 128:
            self._rate_check_and_record(client_ip, failed=True)
            return 403, b'Forbidden\n', 'text/plain', ''

        bundle = self._bundle
        digest = sha256(provided_token.encode('utf-8', 'ignore')).digest()
        matched = None
        # Constant-time scan across all subscription tokens (no early exit).
        for snap in bundle.items:
            if secrets.compare_digest(digest, snap.token_digest):
                matched = snap

        if matched is None or not matched.enabled:
            self._rate_check_and_record(client_ip, failed=True)
            return 403, b'Forbidden\n', 'text/plain', ''

        fmt = detect_client_format(client_param, user_agent)
        if fmt == 'clash':
            return 200, matched.clash_bytes, 'text/yaml', 'vps-monitor.yaml'
        if fmt == 'surge':
            return 200, matched.surge_bytes, 'text/plain', 'vps-monitor.conf'
        if fmt == 'singbox':
            return 200, matched.singbox_bytes, 'application/json', 'vps-monitor.json'
        return 200, matched.shadowrocket_bytes, 'text/plain', 'vps-monitor.txt'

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

    def _sanitize_profile(self, profile, snap):
        return {
            'id': profile['id'],
            'name': profile['name'],
            'enabled': bool(profile.get('enabled', True)),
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
            'preview': list(snap.preview) if snap else [],
            'stats': dict(snap.stats) if snap else {},
        }

    def overview(self, vps_options=None):
        """Return sanitized multi-subscription state for the authenticated Settings UI."""
        with self._lock:
            vault = self._vault
            health = dict(self._health)
            bundle = self._bundle
            snap_by_id = {s.sub_id: s for s in bundle.items}
            nodes = [self._sanitize_node(n, health) for n in vault.get('nodes', [])]
            upstreams = [self._sanitize_upstream(u) for u in vault.get('upstreams', [])]
            subs_list = [
                self._sanitize_profile(p, snap_by_id.get(p['id']))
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

    def export_url(self, origin, client='shadowrocket', *, sub_id=None):
        """Return a signed subscription URL for one-click copy (admin POST only)."""
        fmt = normalize_client_format(client) or 'shadowrocket'
        clean_origin = str(origin or '').rstrip('/')
        with self._lock:
            profile = self._find_profile(self._vault, sub_id)
            token = profile['token']
            pid = profile['id']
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
            profile = self._find_profile(new_vault, sub_id)
            profile['token'] = secrets.token_urlsafe(32)
            profile['tokenRotatedAt'] = int(time.time())
            new_vault['revision'] = new_vault.get('revision', 0) + 1
            _save_vault(self.state_dir, new_vault)
            self._vault = new_vault
            self._bundle = self._compile_bundle(self._vault, self._health)
            rotated_id = profile['id']
        res = self.overview(vps_options=vps_options)
        res['changed'] = rotated_id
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
                entry = _new_profile(
                    name=name,
                    policy=policy,
                    scope=scope,
                    node_ids=node_ids,
                    upstream_ids=up_ids,
                    auto_include_new=bool(body.get('autoIncludeNew', True)),
                    order_mode=order_mode,
                    custom_order=custom_order,
                    use_global_template=use_global_tpl,
                    template=tpl if not use_global_tpl else '',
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
