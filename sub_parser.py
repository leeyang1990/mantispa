"""Zero-dependency proxy protocol parser, URI serializer, and Mihomo YAML renderer.

Supports VLESS (TLS/Vision & Reality), Hysteria2, and Shadowsocks.
Strictly separates connection `server` from TLS `sni` — never defaults or
overwrites an explicit `sni` with `server`.
"""
import base64
import ipaddress
import json
import re
from urllib.parse import parse_qs, quote, unquote, urlsplit

MAX_TEMPLATE_BYTES = 65536
MAX_NODES_PER_UPSTREAM = 512

ALLOWED_PROTOCOLS = ('vless', 'hysteria2', 'ss')
ALLOWED_VLESS_NETWORKS = ('tcp', 'ws', 'grpc')
ALLOWED_VLESS_SECURITIES = ('tls', 'reality', 'none')
ALLOWED_SS_CIPHERS = frozenset({
    'aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm',
    'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305',
    '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm',
    '2022-blake3-chacha20-poly1305',
    'aes-128-ctr', 'aes-192-ctr', 'aes-256-ctr',
    'aes-128-cfb', 'aes-192-cfb', 'aes-256-cfb',
    'rc4-md5', 'chacha20-ietf', 'none',
})
ALLOWED_POLICIES = ('inherit', 'keep', 'demote', 'exclude')
ALLOWED_GLOBAL_POLICIES = ('keep', 'demote', 'exclude')

_CTRL_RE = re.compile(r'[\x00-\x1f\x7f]')
_HOST_RE = re.compile(
    r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*'
    r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$'
)
_SAFE_TOKEN_RE = re.compile(r'^[a-zA-Z0-9._:/+=@-]{1,128}$')
_FLOW_RE = re.compile(r'^[a-zA-Z0-9_-]{1,40}$')
_FP_RE = re.compile(r'^[a-zA-Z0-9_-]{1,32}$')
_PBK_RE = re.compile(r'^[A-Za-z0-9_+/-=]{16,128}$')
_SID_RE = re.compile(r'^[0-9a-fA-F]{1,32}$')
_BW_RE = re.compile(r'^[0-9]{1,6}(?:\s*(?:bps|Kbps|Mbps|Gbps))?$')
_ALPN_ITEM_RE = re.compile(r'^[a-zA-Z0-9._/-]{1,24}$')
_YAML_KEY_RE = re.compile(r'^([ \t]*)([A-Za-z0-9_.\-/ "\']+?):(?:\s|$)')
_DANGEROUS_TAG_RE = re.compile(r'!!(?:python|js|ruby|perl|php|java|binary|map|omap|pairs|set)\b|!<')


DEFAULT_CLASH_TEMPLATE = """\
mixed-port: 7890
allow-lan: true
bind-address: "*"
mode: rule
log-level: info
ipv6: true
unified-delay: true
tcp-concurrent: true
find-process-mode: strict

dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "*.lan"
    - "*.local"
    - "localhost.ptlogin2.qq.com"
    - "+.stun.*.*"
    - "+.stun.*.*.*"
    - "time.*.com"
    - "ntp.*.com"
    - "*.ntp.org.cn"
    - "+.msftconnecttest.com"
    - "+.msftncsi.com"
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  nameserver:
    - https://dns.alidns.com/dns-query
    - https://doh.pub/dns-query
  fallback:
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query

proxies:
  {{PROXIES}}

proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
      - "Auto-Failover"
      - "♻️ 自动选择"
      - "{{PROXY_NAMES}}"
      - "DIRECT"

  - name: "Auto-Failover"
    type: fallback
    url: "https://www.gstatic.com/generate_204"
    interval: 180
    tolerance: 50
    proxies:
      - "{{PROXY_NAMES}}"

  - name: "♻️ 自动选择"
    type: url-test
    url: "https://www.gstatic.com/generate_204"
    interval: 300
    tolerance: 80
    proxies:
      - "{{PROXY_NAMES}}"

  - name: "🏠 私有直连"
    type: select
    proxies:
      - "DIRECT"
      - "🚀 节点选择"

  - name: "🐟 漏网之鱼"
    type: select
    proxies:
      - "🚀 节点选择"
      - "Auto-Failover"
      - "DIRECT"

rules:
  - DOMAIN-SUFFIX,local,🏠 私有直连
  - DOMAIN-SUFFIX,lan,🏠 私有直连
  - DOMAIN-SUFFIX,internal,🏠 私有直连
  - IP-CIDR,127.0.0.0/8,🏠 私有直连,no-resolve
  - IP-CIDR,10.0.0.0/8,🏠 私有直连,no-resolve
  - IP-CIDR,172.16.0.0/12,🏠 私有直连,no-resolve
  - IP-CIDR,192.168.0.0/16,🏠 私有直连,no-resolve
  - IP-CIDR,100.64.0.0/10,🏠 私有直连,no-resolve
  - IP-CIDR,169.254.0.0/16,🏠 私有直连,no-resolve
  - IP-CIDR6,::1/128,🏠 私有直连,no-resolve
  - IP-CIDR6,fc00::/7,🏠 私有直连,no-resolve
  - IP-CIDR6,fe80::/10,🏠 私有直连,no-resolve
  - GEOIP,LAN,🏠 私有直连,no-resolve
  - GEOIP,CN,DIRECT,no-resolve
  - MATCH,🐟 漏网之鱼
"""


class ParseError(ValueError):
    """Raised when a proxy node, URI, or YAML template fails validation."""


def _clean_line(value, label, *, max_len=256, required=False):
    if value is None:
        value = ''
    if not isinstance(value, str):
        raise ParseError(f'{label} 必须是文本')
    text = value.strip()
    if _CTRL_RE.search(text):
        raise ParseError(f'{label} 包含非法控制字符')
    if len(text) > max_len:
        raise ParseError(f'{label} 长度超出限制（最多 {max_len} 字符）')
    if required and not text:
        raise ParseError(f'请填写 {label}')
    return text


def validate_host(value, label='服务器地址', *, required=True):
    text = _clean_line(value, label, max_len=253, required=required)
    if not text:
        return ''
    if text.startswith('[') and text.endswith(']'):
        text = text[1:-1]
    if any(ch.isspace() for ch in text):
        raise ParseError(f'{label} 格式无效')
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if not _HOST_RE.fullmatch(text):
        raise ParseError(f'{label} 格式无效')
    return text


def validate_port(value, label='端口'):
    if isinstance(value, bool):
        raise ParseError(f'{label} 无效')
    if isinstance(value, str):
        if not re.fullmatch(r'[0-9]{1,5}', value.strip()):
            raise ParseError(f'{label} 必须是 1 至 65535 的整数')
        value = int(value.strip())
    if type(value) is not int or not 1 <= value <= 65535:
        raise ParseError(f'{label} 必须是 1 至 65535 的整数')
    return value


def _as_bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ('1', 'true', 'yes', 'on'):
            return True
        if low in ('0', 'false', 'no', 'off', ''):
            return False
    raise ParseError('布尔字段值无效')


def _clean_alpn(value):
    if not value:
        return ''
    if isinstance(value, list):
        items = [str(x).strip() for x in value if str(x).strip()]
    elif isinstance(value, str):
        items = [x.strip() for x in value.split(',') if x.strip()]
    else:
        raise ParseError('ALPN 格式无效')
    if len(items) > 8:
        raise ParseError('ALPN 项过多')
    for item in items:
        if not _ALPN_ITEM_RE.fullmatch(item):
            raise ParseError('ALPN 包含无效字符')
    return ','.join(items)


def validate_node(raw, *, existing=None, require_secret=True):
    """Validate and normalize a node dict.

    Preserves existing secret fields when editing if left empty.
    Never overwrites or auto-fills `sni` from `server`.
    """
    if not isinstance(raw, dict):
        raise ParseError('节点数据无效')
    prev = existing or {}
    proto = str(raw.get('protocol') or prev.get('protocol') or '').strip().lower()
    if proto == 'hy2':
        proto = 'hysteria2'
    if proto not in ALLOWED_PROTOCOLS:
        raise ParseError('仅支持 VLESS、Hysteria2 和 Shadowsocks 协议')

    name = _clean_line(raw.get('name', prev.get('name', '')), '节点名称', max_len=80, required=True)
    server = validate_host(raw.get('server', prev.get('server', '')), '连接地址 (Server)', required=True)
    port = validate_port(raw.get('port', prev.get('port')), '端口')
    udp = _as_bool(raw.get('udp', prev.get('udp', True)), True)
    enabled = _as_bool(raw.get('enabled', prev.get('enabled', True)), True)
    vps_id = _clean_line(raw.get('vpsId', prev.get('vpsId', '')), '关联 VPS', max_len=40, required=False)
    policy = str(raw.get('policy', prev.get('policy', 'inherit')) or 'inherit').strip().lower()
    if policy not in ALLOWED_POLICIES:
        raise ParseError('联动策略无效')

    node = {
        'name': name,
        'protocol': proto,
        'server': server,
        'port': port,
        'udp': udp,
        'enabled': enabled,
        'vpsId': vps_id,
        'policy': policy,
    }

    if proto == 'vless':
        uuid_in = _clean_line(raw.get('uuid', ''), 'UUID', max_len=128, required=False)
        uuid_val = uuid_in or (prev.get('uuid', '') if prev.get('protocol') == 'vless' else '')
        if require_secret and not uuid_val:
            raise ParseError('请填写 VLESS UUID')
        if uuid_val and (any(ch.isspace() for ch in uuid_val) or any(ch in uuid_val for ch in '@/?#')):
            raise ParseError('UUID 包含无效字符')

        network = str(raw.get('network', prev.get('network', 'tcp')) or 'tcp').strip().lower()
        if network not in ALLOWED_VLESS_NETWORKS:
            raise ParseError('VLESS 传输协议仅支持 tcp / ws / grpc')

        security = str(raw.get('security', prev.get('security', 'tls')) or 'tls').strip().lower()
        if security not in ALLOWED_VLESS_SECURITIES:
            raise ParseError('VLESS 安全模式仅支持 tls / reality / none')

        # Strictly independent SNI: never substitute `server` here!
        sni_raw = raw['sni'] if 'sni' in raw else prev.get('sni', '')
        sni = validate_host(sni_raw, 'TLS SNI', required=False)

        flow = _clean_line(raw.get('flow', prev.get('flow', '')), 'Flow', max_len=40, required=False)
        if flow and not _FLOW_RE.fullmatch(flow):
            raise ParseError('Flow 字段无效')

        fp = _clean_line(raw.get('fp', prev.get('fp', '')), '客户端指纹 (fp)', max_len=32, required=False)
        if fp and not _FP_RE.fullmatch(fp):
            raise ParseError('客户端指纹 (fp) 无效')

        pbk = _clean_line(raw.get('pbk', prev.get('pbk', '')), 'Reality 公钥 (pbk)', max_len=128, required=False)
        sid = _clean_line(raw.get('sid', prev.get('sid', '')), 'Reality ShortId (sid)', max_len=32, required=False)
        if security == 'reality':
            if not pbk or not _PBK_RE.fullmatch(pbk):
                raise ParseError('Reality 模式必须填写有效的公钥 (pbk)')
            if sid and not _SID_RE.fullmatch(sid):
                raise ParseError('Reality ShortId (sid) 必须为十六进制字符')
        else:
            if pbk and not _PBK_RE.fullmatch(pbk):
                raise ParseError('Reality 公钥 (pbk) 格式无效')
            if sid and not _SID_RE.fullmatch(sid):
                raise ParseError('Reality ShortId (sid) 格式无效')

        encryption = _clean_line(raw.get('encryption', prev.get('encryption', 'none')) or 'none', 'Encryption', max_len=32)
        if not _SAFE_TOKEN_RE.fullmatch(encryption):
            raise ParseError('Encryption 字段无效')

        skip_verify = _as_bool(raw.get('skipCertVerify', prev.get('skipCertVerify', False)), False)
        path = _clean_line(raw.get('path', prev.get('path', '')), 'WebSocket 路径', max_len=200)
        ws_host = validate_host(raw.get('host', prev.get('host', '')), 'WebSocket Host', required=False)
        service_name = _clean_line(raw.get('serviceName', prev.get('serviceName', '')), 'gRPC ServiceName', max_len=128)
        alpn = _clean_alpn(raw.get('alpn', prev.get('alpn', '')))

        node.update({
            'uuid': uuid_val,
            'network': network,
            'security': security,
            'sni': sni,
            'flow': flow,
            'fp': fp,
            'pbk': pbk,
            'sid': sid,
            'encryption': encryption,
            'skipCertVerify': skip_verify,
            'path': path,
            'host': ws_host,
            'serviceName': service_name,
            'alpn': alpn,
        })

    elif proto == 'hysteria2':
        pw_in = _clean_line(raw.get('password', ''), 'Hysteria2 密码', max_len=256, required=False)
        pw_val = pw_in or (prev.get('password', '') if prev.get('protocol') == 'hysteria2' else '')
        if require_secret and not pw_val:
            raise ParseError('请填写 Hysteria2 密码')

        # Strictly independent SNI: never overwrite with `server`!
        sni_raw = raw['sni'] if 'sni' in raw else prev.get('sni', '')
        sni = validate_host(sni_raw, 'TLS SNI', required=False)

        obfs = _clean_line(raw.get('obfs', prev.get('obfs', '')), '混淆模式 (obfs)', max_len=32)
        if obfs and obfs not in ('salamander',):
            raise ParseError('Hysteria2 obfs 目前仅支持 salamander 或留空')

        obfs_pw_in = _clean_line(raw.get('obfsPassword', ''), '混淆密码', max_len=256)
        obfs_pw = obfs_pw_in or (prev.get('obfsPassword', '') if obfs and prev.get('protocol') == 'hysteria2' else '')
        if not obfs:
            obfs_pw = ''
        elif require_secret and not obfs_pw:
            raise ParseError('启用 salamander 混淆时必须填写混淆密码')

        up = _clean_line(raw.get('up', prev.get('up', '')), '上行带宽', max_len=32)
        down = _clean_line(raw.get('down', prev.get('down', '')), '下行带宽', max_len=32)
        if up and not _BW_RE.fullmatch(up):
            raise ParseError('上行带宽格式无效（如 100 或 100 Mbps）')
        if down and not _BW_RE.fullmatch(down):
            raise ParseError('下行带宽格式无效（如 500 或 500 Mbps）')

        skip_verify = _as_bool(raw.get('skipCertVerify', prev.get('skipCertVerify', False)), False)
        alpn = _clean_alpn(raw.get('alpn', prev.get('alpn', '')))

        node.update({
            'password': pw_val,
            'sni': sni,
            'obfs': obfs,
            'obfsPassword': obfs_pw,
            'up': up,
            'down': down,
            'skipCertVerify': skip_verify,
            'alpn': alpn,
        })

    elif proto == 'ss':
        cipher = _clean_line(raw.get('cipher', prev.get('cipher', '')), '加密方式', max_len=64, required=True).lower()
        if cipher not in ALLOWED_SS_CIPHERS:
            raise ParseError(f'不支持的 Shadowsocks 加密方式: {cipher}')
        pw_in = _clean_line(raw.get('password', ''), 'Shadowsocks 密码', max_len=256, required=False)
        pw_val = pw_in or (prev.get('password', '') if prev.get('protocol') == 'ss' else '')
        if require_secret and not pw_val:
            raise ParseError('请填写 Shadowsocks 密码')
        node.update({
            'cipher': cipher,
            'password': pw_val,
            'sni': '',
        })

    return node


def decode_base64_flex(text):
    cleaned = re.sub(r'\s+', '', text.strip())
    if not cleaned:
        raise ParseError('Base64 内容为空')
    pad = (-len(cleaned)) % 4
    cleaned += '=' * pad
    try:
        if '-' in cleaned or '_' in cleaned:
            return base64.urlsafe_b64decode(cleaned.encode('ascii'))
        return base64.b64decode(cleaned.encode('ascii'), validate=True)
    except Exception:
        try:
            return base64.urlsafe_b64decode(cleaned.encode('ascii'))
        except Exception as exc:
            raise ParseError('Base64 解码失败') from exc


def _split_host_port(netloc):
    if not netloc:
        raise ParseError('缺少服务器地址与端口')
    if netloc.startswith('['):
        end = netloc.find(']')
        if end == -1 or end + 1 >= len(netloc) or netloc[end + 1] != ':':
            raise ParseError('IPv6 地址与端口格式无效')
        return netloc[1:end], netloc[end + 2:]
    if netloc.count(':') != 1:
        raise ParseError('服务器地址与端口格式无效')
    return netloc.rsplit(':', 1)


def _first(qs, *keys, default=''):
    for key in keys:
        vals = qs.get(key)
        if vals and vals[0] != '':
            return vals[0]
    return default


def parse_uri(uri):
    """Parse a single vless://, hy2://, hysteria2://, or ss:// URI into a validated node dict."""
    if not isinstance(uri, str):
        raise ParseError('节点链接必须是文本')
    raw = uri.strip()
    if not raw or len(raw) > 4096:
        raise ParseError('节点链接长度无效')

    low = raw.lower()
    if low.startswith('vless://'):
        return _parse_vless_uri(raw)
    if low.startswith('hy2://') or low.startswith('hysteria2://'):
        return _parse_hy2_uri(raw)
    if low.startswith('ss://'):
        return _parse_ss_uri(raw)
    raise ParseError('不支持的节点协议（仅支持 vless://、hy2://、hysteria2://、ss://）')


def _parse_vless_uri(raw):
    parts = urlsplit(raw)
    if not parts.netloc or '@' not in parts.netloc:
        raise ParseError('VLESS 链接缺少 UUID 或服务器地址')
    userinfo, hostport = parts.netloc.rsplit('@', 1)
    uuid_val = unquote(userinfo)
    host, port_str = _split_host_port(hostport)
    qs = parse_qs(parts.query, keep_blank_values=False)
    name = unquote(parts.fragment).strip() if parts.fragment else f'VLESS-{host}'

    security = _first(qs, 'security', default='none').lower()
    if security == 'xtls':
        security = 'tls'
    network = _first(qs, 'type', 'network', default='tcp').lower()
    sni = _first(qs, 'sni', 'peer', default='')
    flow = _first(qs, 'flow', default='')
    fp = _first(qs, 'fp', 'client-fingerprint', default='')
    pbk = _first(qs, 'pbk', 'public-key', default='')
    sid = _first(qs, 'sid', 'short-id', default='')
    encryption = _first(qs, 'encryption', default='none')
    alpn = _first(qs, 'alpn', default='')
    path = _first(qs, 'path', default='')
    ws_host = _first(qs, 'host', default='')
    service_name = _first(qs, 'serviceName', 'service-name', default='')
    skip_verify = _first(qs, 'allowInsecure', 'insecure', 'skip-cert-verify', default='0') in ('1', 'true', 'True')

    return validate_node({
        'name': name,
        'protocol': 'vless',
        'server': host,
        'port': port_str,
        'uuid': uuid_val,
        'network': network,
        'security': security,
        'sni': sni,
        'flow': flow,
        'fp': fp,
        'pbk': pbk,
        'sid': sid,
        'encryption': encryption,
        'alpn': alpn,
        'path': path,
        'host': ws_host,
        'serviceName': service_name,
        'skipCertVerify': skip_verify,
        'udp': True,
    })


def _parse_hy2_uri(raw):
    # Normalize scheme so urlsplit parses netloc cleanly.
    normalized = 'https://' + raw.split('://', 1)[1]
    parts = urlsplit(normalized)
    if not parts.netloc or '@' not in parts.netloc:
        raise ParseError('Hysteria2 链接缺少密码或服务器地址')
    userinfo, hostport = parts.netloc.rsplit('@', 1)
    password = unquote(userinfo)
    host, port_str = _split_host_port(hostport)
    qs = parse_qs(parts.query, keep_blank_values=False)
    name = unquote(parts.fragment).strip() if parts.fragment else f'HY2-{host}'

    sni = _first(qs, 'sni', 'peer', default='')
    obfs = _first(qs, 'obfs', default='')
    if obfs.lower() == 'none':
        obfs = ''
    obfs_pw = _first(qs, 'obfs-password', 'obfsPassword', default='')
    up = _first(qs, 'up', 'upmbps', default='')
    down = _first(qs, 'down', 'downmbps', default='')
    alpn = _first(qs, 'alpn', default='')
    skip_verify = _first(qs, 'insecure', 'allowInsecure', 'skip-cert-verify', default='0') in ('1', 'true', 'True')

    return validate_node({
        'name': name,
        'protocol': 'hysteria2',
        'server': host,
        'port': port_str,
        'password': password,
        'sni': sni,
        'obfs': obfs,
        'obfsPassword': obfs_pw,
        'up': up,
        'down': down,
        'alpn': alpn,
        'skipCertVerify': skip_verify,
        'udp': True,
    })


def _parse_ss_uri(raw):
    body = raw[5:]
    name = ''
    if '#' in body:
        body, frag = body.split('#', 1)
        name = unquote(frag).strip()
    if '?' in body:
        body, _ = body.split('?', 1)
    body = body.strip()
    if not body:
        raise ParseError('Shadowsocks 链接为空')

    if '@' in body:
        userinfo, hostport = body.rsplit('@', 1)
        userinfo = unquote(userinfo)
        if ':' in userinfo:
            cipher, password = userinfo.split(':', 1)
        else:
            decoded = decode_base64_flex(userinfo).decode('utf-8')
            if ':' not in decoded:
                raise ParseError('Shadowsocks 认证信息无效')
            cipher, password = decoded.split(':', 1)
    else:
        decoded = decode_base64_flex(body).decode('utf-8')
        if '@' not in decoded:
            raise ParseError('Shadowsocks Base64 链接格式无效')
        userinfo, hostport = decoded.rsplit('@', 1)
        if ':' not in userinfo:
            raise ParseError('Shadowsocks 认证信息无效')
        cipher, password = userinfo.split(':', 1)

    host, port_str = _split_host_port(hostport.strip())
    if not name:
        name = f'SS-{host}'
    return validate_node({
        'name': name,
        'protocol': 'ss',
        'server': host,
        'port': port_str,
        'cipher': cipher.strip(),
        'password': password,
        'udp': True,
    })


def parse_subscription_payload(raw_bytes):
    """Parse an upstream subscription payload (Base64 or plain URI lines).

    Returns (nodes, skipped_count).
    """
    if isinstance(raw_bytes, bytes):
        text = raw_bytes.decode('utf-8', errors='strict')
    elif isinstance(raw_bytes, str):
        text = raw_bytes
    else:
        raise ParseError('订阅内容无效')
    text = text.lstrip('\ufeff').strip()
    if not text:
        raise ParseError('订阅内容为空')

    schemes = ('vless://', 'hy2://', 'hysteria2://', 'ss://')
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not any(line.lower().startswith(schemes) for line in lines):
        decoded = decode_base64_flex(text).decode('utf-8', errors='strict')
        lines = [line.strip() for line in decoded.splitlines() if line.strip()]

    nodes = []
    skipped = 0
    for line in lines:
        if len(nodes) >= MAX_NODES_PER_UPSTREAM:
            break
        low = line.lower()
        if not low.startswith(schemes):
            skipped += 1
            continue
        try:
            nodes.append(parse_uri(line))
        except ParseError:
            skipped += 1
    return nodes, skipped


def _format_host(server):
    if ':' in server and not server.startswith('['):
        return f'[{server}]'
    return server


def _build_query(pairs):
    parts = []
    for k, v in pairs:
        if v is None or v == '':
            continue
        parts.append(f'{quote(str(k), safe="")}={quote(str(v), safe="")}')
    return '&'.join(parts)


def to_uri(node):
    """Serialize a normalized node dict to a standard Shadowrocket / V2Ray URI."""
    proto = node['protocol']
    host = _format_host(node['server'])
    port = node['port']
    frag = quote(node['name'], safe='')

    if proto == 'vless':
        params = [
            ('encryption', node.get('encryption') or 'none'),
            ('type', node.get('network') or 'tcp'),
            ('security', node.get('security') or 'tls'),
        ]
        if node.get('sni'):
            params.append(('sni', node['sni']))
        if node.get('flow'):
            params.append(('flow', node['flow']))
        if node.get('fp'):
            params.append(('fp', node['fp']))
        if node.get('security') == 'reality':
            params.append(('pbk', node.get('pbk', '')))
            if node.get('sid'):
                params.append(('sid', node['sid']))
        if node.get('network') == 'ws':
            if node.get('path'):
                params.append(('path', node['path']))
            if node.get('host'):
                params.append(('host', node['host']))
        elif node.get('network') == 'grpc' and node.get('serviceName'):
            params.append(('serviceName', node['serviceName']))
        if node.get('alpn'):
            params.append(('alpn', node['alpn']))
        if node.get('skipCertVerify'):
            params.append(('allowInsecure', '1'))
        query = _build_query(params)
        user = quote(node['uuid'], safe='')
        return f'vless://{user}@{host}:{port}?{query}#{frag}'

    if proto == 'hysteria2':
        params = []
        if node.get('sni'):
            params.append(('sni', node['sni']))
        if node.get('obfs'):
            params.append(('obfs', node['obfs']))
            if node.get('obfsPassword'):
                params.append(('obfs-password', node['obfsPassword']))
        if node.get('up'):
            params.append(('up', node['up']))
        if node.get('down'):
            params.append(('down', node['down']))
        if node.get('alpn'):
            params.append(('alpn', node['alpn']))
        if node.get('skipCertVerify'):
            params.append(('insecure', '1'))
        query = _build_query(params)
        user = quote(node['password'], safe='')
        qpart = f'?{query}' if query else ''
        return f'hy2://{user}@{host}:{port}{qpart}#{frag}'

    if proto == 'ss':
        creds = f"{node['cipher']}:{node['password']}".encode('utf-8')
        b64 = base64.b64encode(creds).decode('ascii')
        return f'ss://{b64}@{host}:{port}#{frag}'

    raise ParseError(f'未知协议: {proto}')


def deduplicate_nodes(nodes):
    """Return shallow copies of nodes with guaranteed unique display names."""
    seen = {}
    out = []
    for node in nodes:
        base = node['name']
        count = seen.get(base, 0) + 1
        seen[base] = count
        if count == 1:
            out.append(dict(node))
        else:
            candidate = f'{base} #{count}'
            while candidate in seen:
                count += 1
                candidate = f'{base} #{count}'
            seen[candidate] = 1
            copy_node = dict(node)
            copy_node['name'] = candidate
            out.append(copy_node)
    return out


def render_shadowrocket_base64(nodes):
    """Render nodes to Shadowrocket/V2Ray Base64 URI list bytes."""
    unique = deduplicate_nodes(nodes)
    if not unique:
        return b''
    text = '\n'.join(to_uri(n) for n in unique) + '\n'
    return base64.b64encode(text.encode('utf-8'))


def yaml_str(value):
    """Encode a string safely as a YAML 1.2 double-quoted scalar (injection-proof)."""
    return json.dumps(str(value), ensure_ascii=False)


def _yaml_bool(value):
    return 'true' if value else 'false'


def to_mihomo_proxy_yaml(node, indent='  '):
    """Render a single normalized node into a Mihomo / OpenClash YAML proxy item."""
    pad = indent + '  '
    proto = node['protocol']
    lines = [f'{indent}- name: {yaml_str(node["name"])}']

    if proto == 'vless':
        tls_on = node.get('security') in ('tls', 'reality')
        lines.append(f'{pad}type: vless')
        lines.append(f'{pad}server: {yaml_str(node["server"])}')
        lines.append(f'{pad}port: {int(node["port"])}')
        lines.append(f'{pad}uuid: {yaml_str(node["uuid"])}')
        lines.append(f'{pad}udp: {_yaml_bool(node.get("udp", True))}')
        lines.append(f'{pad}tls: {_yaml_bool(tls_on)}')
        lines.append(f'{pad}network: {yaml_str(node.get("network") or "tcp")}')
        if node.get('flow'):
            lines.append(f'{pad}flow: {yaml_str(node["flow"])}')
        if node.get('sni'):
            lines.append(f'{pad}servername: {yaml_str(node["sni"])}')
        if node.get('fp'):
            lines.append(f'{pad}client-fingerprint: {yaml_str(node["fp"])}')
        if tls_on:
            lines.append(f'{pad}skip-cert-verify: {_yaml_bool(node.get("skipCertVerify", False))}')
        if node.get('alpn'):
            alpn_list = ', '.join(yaml_str(x) for x in node['alpn'].split(',') if x)
            lines.append(f'{pad}alpn: [{alpn_list}]')
        if node.get('security') == 'reality':
            lines.append(f'{pad}reality-opts:')
            lines.append(f'{pad}  public-key: {yaml_str(node.get("pbk", ""))}')
            if node.get('sid'):
                lines.append(f'{pad}  short-id: {yaml_str(node["sid"])}')
        if node.get('network') == 'ws':
            lines.append(f'{pad}ws-opts:')
            lines.append(f'{pad}  path: {yaml_str(node.get("path") or "/")}')
            if node.get('host'):
                lines.append(f'{pad}  headers:')
                lines.append(f'{pad}    Host: {yaml_str(node["host"])}')
        elif node.get('network') == 'grpc' and node.get('serviceName'):
            lines.append(f'{pad}grpc-opts:')
            lines.append(f'{pad}  grpc-service-name: {yaml_str(node["serviceName"])}')

    elif proto == 'hysteria2':
        lines.append(f'{pad}type: hysteria2')
        lines.append(f'{pad}server: {yaml_str(node["server"])}')
        lines.append(f'{pad}port: {int(node["port"])}')
        lines.append(f'{pad}password: {yaml_str(node["password"])}')
        if node.get('sni'):
            lines.append(f'{pad}sni: {yaml_str(node["sni"])}')
        lines.append(f'{pad}skip-cert-verify: {_yaml_bool(node.get("skipCertVerify", False))}')
        if node.get('obfs'):
            lines.append(f'{pad}obfs: {yaml_str(node["obfs"])}')
            if node.get('obfsPassword'):
                lines.append(f'{pad}obfs-password: {yaml_str(node["obfsPassword"])}')
        if node.get('up'):
            lines.append(f'{pad}up: {yaml_str(node["up"])}')
        if node.get('down'):
            lines.append(f'{pad}down: {yaml_str(node["down"])}')
        if node.get('alpn'):
            alpn_list = ', '.join(yaml_str(x) for x in node['alpn'].split(',') if x)
            lines.append(f'{pad}alpn: [{alpn_list}]')
        lines.append(f'{pad}udp: {_yaml_bool(node.get("udp", True))}')

    elif proto == 'ss':
        lines.append(f'{pad}type: ss')
        lines.append(f'{pad}server: {yaml_str(node["server"])}')
        lines.append(f'{pad}port: {int(node["port"])}')
        lines.append(f'{pad}cipher: {yaml_str(node["cipher"])}')
        lines.append(f'{pad}password: {yaml_str(node["password"])}')
        lines.append(f'{pad}udp: {_yaml_bool(node.get("udp", True))}')

    else:
        raise ParseError(f'未知协议: {proto}')

    return '\n'.join(lines)


def _check_balanced_line(line, lineno):
    in_single = False
    in_double = False
    escaped = False
    brackets = []
    pairs = {']': '[', '}': '{'}

    for ch in line:
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == '\\':
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '#':
            break
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch in '[{':
            brackets.append(ch)
        elif ch in ']}':
            if not brackets or brackets[-1] != pairs[ch]:
                raise ParseError(f'YAML 第 {lineno} 行括号不匹配')
            brackets.pop()

    if in_single or in_double:
        raise ParseError(f'YAML 第 {lineno} 行引号未闭合')
    if brackets:
        raise ParseError(f'YAML 第 {lineno} 行方括号或花括号未闭合')


def validate_yaml_template(template_text):
    """Validate a Clash/Mihomo YAML template without third-party dependencies.

    Returns a list of non-fatal warnings; raises ParseError on invalid syntax.
    """
    if not isinstance(template_text, str):
        raise ParseError('模板必须是文本')
    raw_bytes = template_text.encode('utf-8')
    if not template_text.strip():
        raise ParseError('YAML 模板不能为空')
    if len(raw_bytes) > MAX_TEMPLATE_BYTES:
        raise ParseError(f'YAML 模板大小不能超过 {MAX_TEMPLATE_BYTES // 1024} KiB')
    if re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', template_text):
        raise ParseError('YAML 模板包含非法控制字符')

    top_keys = set()
    lines = template_text.splitlines()
    for idx, line in enumerate(lines, start=1):
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if re.match(r'^[ ]*\t', line):
            raise ParseError(f'YAML 第 {idx} 行禁止使用 Tab 缩进，请改用空格')
        stripped = line.lstrip(' ')
        if stripped.startswith('%'):
            raise ParseError(f'YAML 第 {idx} 行不支持指令语法')
        if _DANGEROUS_TAG_RE.search(stripped):
            raise ParseError(f'YAML 第 {idx} 行包含不安全的自定义标签')

        # Allow placeholder lines directly.
        if stripped in ('{{PROXIES}}', '- "{{PROXY_NAMES}}"', '- {{PROXY_NAMES}}',
                        '- "{{CUSTOM_NAMES}}"', '- {{CUSTOM_NAMES}}',
                        '- "{{UPSTREAM_NAMES}}"', '- {{UPSTREAM_NAMES}}'):
            continue

        _check_balanced_line(line, idx)
        indent = len(line) - len(stripped)
        if indent == 0:
            if stripped in ('---', '...'):
                continue
            m = _YAML_KEY_RE.match(line)
            if not m:
                raise ParseError(f'YAML 第 {idx} 行顶层必须是合法的 key: value 结构')
            top_keys.add(m.group(2).strip().strip('"\''))
        else:
            if not stripped.startswith('- ') and stripped != '-' and ':' not in stripped:
                raise ParseError(f'YAML 第 {idx} 行格式无效（缺少冒号或列表前缀）')

    if not top_keys:
        raise ParseError('YAML 模板缺少有效的顶层配置项')

    warnings = []
    if '{{PROXIES}}' not in template_text and 'proxies' not in top_keys:
        warnings.append('模板未包含 proxies 或 {{PROXIES}} 占位符，导出时将自动追加 proxies 段落')
    if '{{PROXY_NAMES}}' not in template_text:
        warnings.append('模板未包含 {{PROXY_NAMES}} 占位符，策略组不会自动注入节点名称')
    return warnings


def render_clash_yaml(nodes, template_text=None):
    """Render nodes into a complete Mihomo / OpenClash YAML configuration."""
    template = template_text if (template_text and template_text.strip()) else DEFAULT_CLASH_TEMPLATE
    unique = deduplicate_nodes(nodes)
    all_names = [n['name'] for n in unique]
    c_names = [n['name'] for n in unique if n.get('_origin') == 'custom']
    u_names = [n['name'] for n in unique if n.get('_origin') == 'upstream']

    out_lines = []
    injected_proxies = False
    lines = template.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.lstrip(' ')
        indent = line[:len(line) - len(stripped)]

        if stripped in ('{{PROXIES}}', '# {{PROXIES}}', '- "{{PROXIES}}"'):
            injected_proxies = True
            if unique:
                for node in unique:
                    out_lines.append(to_mihomo_proxy_yaml(node, indent=indent or '  '))
            elif out_lines and out_lines[-1].strip() == 'proxies:':
                out_lines[-1] = 'proxies: []'
            else:
                out_lines.append(f'{indent}[]')
            i += 1
            continue

        matched_list = None
        for placeholder, names_src in (
            ('{{PROXY_NAMES}}', all_names),
            ('{{CUSTOM_NAMES}}', c_names),
            ('{{UPSTREAM_NAMES}}', u_names),
        ):
            if stripped in (f'- "{placeholder}"', f"- '{placeholder}'", f'- {placeholder}'):
                matched_list = names_src
                break

        if matched_list is not None:
            if matched_list:
                for name in matched_list:
                    out_lines.append(f'{indent}- {yaml_str(name)}')
            else:
                out_lines.append(f'{indent}- "DIRECT"')
            i += 1
            continue

        # Handle `proxies: []` if no explicit {{PROXIES}} placeholder exists in the template.
        if stripped == 'proxies: []' and '{{PROXIES}}' not in template:
            injected_proxies = True
            if unique:
                out_lines.append('proxies:')
                for node in unique:
                    out_lines.append(to_mihomo_proxy_yaml(node, indent='  '))
            else:
                out_lines.append('proxies: []')
            i += 1
            continue

        out_lines.append(line)
        i += 1

    if not injected_proxies:
        block = ['proxies:']
        if unique:
            for node in unique:
                block.append(to_mihomo_proxy_yaml(node, indent='  '))
        else:
            block = ['proxies: []']
        out_lines = block + [''] + out_lines

    return ('\n'.join(out_lines) + '\n').encode('utf-8')


_SURGE_BAD_NAME_RE = re.compile(r'[\x00-\x1f\x7f,=\[\]#;]+')
_SURGE_NEEDS_QUOTE_RE = re.compile(r'[,=\s#;"\\]')
_MBPS_RE = re.compile(r'^\s*([0-9]{1,6})\s*(bps|kbps|mbps|gbps)?\s*$', re.IGNORECASE)
_SINGBOX_RESERVED_TAGS = frozenset({'🚀 节点选择', 'Auto-Failover', '♻️ 自动选择', 'direct'})


def _parse_mbps(value):
    """Parse bandwidth hint like '100', '500 Mbps', '1 Gbps' into positive integer Mbps."""
    if not value:
        return None
    m = _MBPS_RE.fullmatch(str(value))
    if not m:
        return None
    num = int(m.group(1))
    unit = (m.group(2) or 'mbps').lower()
    if unit == 'gbps':
        mbps = num * 1000
    elif unit == 'kbps':
        mbps = max(1, num // 1000)
    elif unit == 'bps':
        mbps = max(1, num // 1_000_000)
    else:
        mbps = num
    return mbps if mbps > 0 else None


def surge_compat(node):
    """Return (is_supported, compatibility_note) for Surge .conf export."""
    proto = node.get('protocol')
    if proto == 'hysteria2':
        if node.get('obfs'):
            return False, 'Surge 不支持 Hysteria2 混淆 (salamander)'
        return True, ''
    if proto == 'ss':
        return True, ''
    if proto == 'vless':
        if (node.get('network') or 'tcp') == 'grpc':
            return False, 'Surge 不支持 VLESS gRPC 传输'
        return True, 'Surge 6+ 原生'
    return False, f'Surge 不支持协议 {proto}'


def _surge_clean_name(name):
    cleaned = _SURGE_BAD_NAME_RE.sub('-', str(name)).strip(' -')
    cleaned = re.sub(r'\s+', ' ', cleaned)
    return cleaned or 'Node'


def _surge_val(value):
    text = _CTRL_RE.sub('', str(value))
    if not text:
        return '""'
    if _SURGE_NEEDS_QUOTE_RE.search(text):
        escaped = text.replace('\\', '\\\\').replace('"', '\\"')
        return f'"{escaped}"'
    return text


def to_surge_proxy_line(node, clean_name):
    """Render a single Surge-compatible node into an INI [Proxy] line."""
    proto = node['protocol']
    server = _surge_val(node['server'])
    port = int(node['port'])

    if proto == 'hysteria2':
        parts = [
            f'{clean_name} = hysteria2',
            server,
            str(port),
            f'password={_surge_val(node["password"])}',
        ]
        if node.get('sni'):
            parts.append(f'sni={_surge_val(node["sni"])}')
        parts.append(f'skip-cert-verify={_yaml_bool(node.get("skipCertVerify", False))}')
        down_mbps = _parse_mbps(node.get('down'))
        if down_mbps:
            parts.append(f'download-bandwidth={down_mbps}')
        if node.get('alpn'):
            parts.append(f'alpn={_surge_val(node["alpn"])}')
        return ', '.join(parts)

    if proto == 'ss':
        parts = [
            f'{clean_name} = ss',
            server,
            str(port),
            f'encrypt-method={_surge_val(node["cipher"])}',
            f'password={_surge_val(node["password"])}',
            f'udp-relay={_yaml_bool(node.get("udp", True))}',
        ]
        return ', '.join(parts)

    if proto == 'vless':
        tls_on = node.get('security') in ('tls', 'reality')
        parts = [
            f'{clean_name} = vless',
            server,
            str(port),
            f'uuid={_surge_val(node["uuid"])}',
            f'tls={_yaml_bool(tls_on)}',
        ]
        if node.get('sni'):
            parts.append(f'sni={_surge_val(node["sni"])}')
        if node.get('flow'):
            parts.append(f'flow={_surge_val(node["flow"])}')
        if node.get('security') == 'reality':
            parts.append(f'publicKey={_surge_val(node.get("pbk", ""))}')
            if node.get('sid'):
                parts.append(f'shortId={_surge_val(node["sid"])}')
        if node.get('fp'):
            parts.append(f'client-fingerprint={_surge_val(node["fp"])}')
        if node.get('network') == 'ws':
            parts.append('ws=true')
            parts.append(f'ws-path={_surge_val(node.get("path") or "/")}')
            if node.get('host'):
                parts.append(f'ws-headers=Host:{_surge_val(node["host"])}')
        if tls_on:
            parts.append(f'skip-cert-verify={_yaml_bool(node.get("skipCertVerify", False))}')
        if node.get('alpn'):
            parts.append(f'alpn={_surge_val(node["alpn"])}')
        return ', '.join(parts)

    raise ParseError(f'Surge 不支持协议: {proto}')


def render_surge_conf(nodes):
    """Render nodes into a clean, injection-proof Surge .conf configuration.

    Returns (conf_bytes, meta_dict). Filters incompatible nodes safely without
    producing invalid Surge syntax.
    """
    unique = deduplicate_nodes(nodes)
    proxy_lines = []
    exported_names = []
    skipped = []
    used_names = {'DIRECT', 'REJECT', '🚀 节点选择', 'Auto-Failover', '♻️ 自动选择', '🏠 私有直连', '🐟 漏网之鱼'}

    for node in unique:
        ok, note = surge_compat(node)
        if not ok:
            skipped.append({'name': node['name'], 'reason': note})
            continue
        base_name = _surge_clean_name(node['name'])
        clean_name = base_name
        suffix = 2
        while clean_name in used_names:
            clean_name = f'{base_name} #{suffix}'
            suffix += 1
        used_names.add(clean_name)
        proxy_lines.append(to_surge_proxy_line(node, clean_name))
        exported_names.append(clean_name)

    group_members = ', '.join(exported_names) if exported_names else 'DIRECT'
    select_members = f'Auto-Failover, ♻️ 自动选择, {group_members}, DIRECT' if exported_names else 'DIRECT'

    lines = [
        '[General]',
        'loglevel = notify',
        'ipv6 = true',
        'skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, localhost, *.local, *.lan',
        'dns-server = 223.5.5.5, 119.29.29.29, system',
        'internet-test-url = http://www.gstatic.com/generate_204',
        'proxy-test-url = http://www.gstatic.com/generate_204',
        'test-timeout = 5',
        '',
        '[Proxy]',
    ]
    if proxy_lines:
        lines.extend(proxy_lines)
    else:
        lines.append('# (no Surge-compatible proxies active)')
    if skipped:
        for item in skipped:
            safe_comment = _CTRL_RE.sub('', f"{item['name']}: {item['reason']}")
            lines.append(f'# skipped: {safe_comment}')

    lines.extend([
        '',
        '[Proxy Group]',
        f'🚀 节点选择 = select, {select_members}',
        f'Auto-Failover = fallback, {group_members}, url=http://www.gstatic.com/generate_204, interval=180, tolerance=50',
        f'♻️ 自动选择 = url-test, {group_members}, url=http://www.gstatic.com/generate_204, interval=300, tolerance=80',
        '🏠 私有直连 = select, DIRECT, 🚀 节点选择',
        '🐟 漏网之鱼 = select, 🚀 节点选择, Auto-Failover, DIRECT',
        '',
        '[Rule]',
        'DOMAIN-SUFFIX,local,🏠 私有直连',
        'DOMAIN-SUFFIX,lan,🏠 私有直连',
        'DOMAIN-SUFFIX,internal,🏠 私有直连',
        'IP-CIDR,127.0.0.0/8,🏠 私有直连,no-resolve',
        'IP-CIDR,10.0.0.0/8,🏠 私有直连,no-resolve',
        'IP-CIDR,172.16.0.0/12,🏠 私有直连,no-resolve',
        'IP-CIDR,192.168.0.0/16,🏠 私有直连,no-resolve',
        'IP-CIDR,100.64.0.0/10,🏠 私有直连,no-resolve',
        'IP-CIDR,169.254.0.0/16,🏠 私有直连,no-resolve',
        'IP-CIDR6,::1/128,🏠 私有直连,no-resolve',
        'IP-CIDR6,fc00::/7,🏠 私有直连,no-resolve',
        'IP-CIDR6,fe80::/10,🏠 私有直连,no-resolve',
        'GEOIP,LAN,🏠 私有直连,no-resolve',
        'GEOIP,CN,DIRECT',
        'FINAL,🐟 漏网之鱼',
    ])

    meta = {
        'exportedCount': len(exported_names),
        'skippedCount': len(skipped),
        'skipped': skipped,
    }
    return ('\n'.join(lines) + '\n').encode('utf-8'), meta


def to_singbox_outbound(node, tag):
    """Map a normalized node dict to a modern Sing-box 1.11+ outbound object.

    Strictly separates `server` and TLS `server_name` (`sni`).
    """
    proto = node['protocol']
    if proto == 'vless':
        out = {
            'type': 'vless',
            'tag': tag,
            'server': node['server'],
            'server_port': int(node['port']),
            'uuid': node['uuid'],
        }
        if node.get('flow'):
            out['flow'] = node['flow']
        sec = node.get('security') or 'tls'
        if sec in ('tls', 'reality'):
            tls_obj = {
                'enabled': True,
                'insecure': bool(node.get('skipCertVerify', False)),
            }
            if node.get('sni'):
                tls_obj['server_name'] = node['sni']
            if node.get('alpn'):
                alpn = [x for x in node['alpn'].split(',') if x]
                if alpn:
                    tls_obj['alpn'] = alpn
            fp = node.get('fp') or ('chrome' if sec == 'reality' else '')
            if fp:
                tls_obj['utls'] = {'enabled': True, 'fingerprint': fp}
            if sec == 'reality':
                reality_obj = {
                    'enabled': True,
                    'public_key': node.get('pbk', ''),
                }
                if node.get('sid'):
                    reality_obj['short_id'] = node['sid']
                tls_obj['reality'] = reality_obj
            out['tls'] = tls_obj
        net = node.get('network') or 'tcp'
        if net == 'ws':
            transport = {'type': 'ws', 'path': node.get('path') or '/'}
            if node.get('host'):
                transport['headers'] = {'Host': node['host']}
            out['transport'] = transport
        elif net == 'grpc':
            out['transport'] = {'type': 'grpc', 'service_name': node.get('serviceName') or ''}
        return out

    if proto == 'hysteria2':
        tls_obj = {
            'enabled': True,
            'insecure': bool(node.get('skipCertVerify', False)),
        }
        if node.get('sni'):
            tls_obj['server_name'] = node['sni']
        if node.get('alpn'):
            alpn = [x for x in node['alpn'].split(',') if x]
            if alpn:
                tls_obj['alpn'] = alpn
        out = {
            'type': 'hysteria2',
            'tag': tag,
            'server': node['server'],
            'server_port': int(node['port']),
            'password': node['password'],
            'tls': tls_obj,
        }
        up_mbps = _parse_mbps(node.get('up'))
        down_mbps = _parse_mbps(node.get('down'))
        if up_mbps:
            out['up_mbps'] = up_mbps
        if down_mbps:
            out['down_mbps'] = down_mbps
        if node.get('obfs'):
            out['obfs'] = {
                'type': node['obfs'],
                'password': node.get('obfsPassword', ''),
            }
        return out

    if proto == 'ss':
        return {
            'type': 'shadowsocks',
            'tag': tag,
            'server': node['server'],
            'server_port': int(node['port']),
            'method': node['cipher'],
            'password': node['password'],
        }

    raise ParseError(f'Sing-box 不支持协议: {proto}')


def render_singbox_json(nodes):
    """Render nodes into a modern Sing-box 1.11+ JSON configuration (zero deprecated fields)."""
    unique = deduplicate_nodes(nodes)
    used_tags = set(_SINGBOX_RESERVED_TAGS)
    node_outbounds = []
    node_tags = []

    for node in unique:
        base_tag = node['name']
        tag = base_tag
        suffix = 2
        while tag in used_tags:
            tag = f'{base_tag} #{suffix}'
            suffix += 1
        used_tags.add(tag)
        node_outbounds.append(to_singbox_outbound(node, tag))
        node_tags.append(tag)

    outbounds = []
    if node_tags:
        outbounds.append({
            'type': 'selector',
            'tag': '🚀 节点选择',
            'outbounds': ['♻️ 自动选择', *node_tags, 'direct'],
            'default': node_tags[0],
        })
        outbounds.append({
            'type': 'urltest',
            'tag': '♻️ 自动选择',
            'outbounds': list(node_tags),
            'url': 'https://www.gstatic.com/generate_204',
            'interval': '3m',
            'tolerance': 50,
        })
        outbounds.extend(node_outbounds)
    else:
        outbounds.append({
            'type': 'selector',
            'tag': '🚀 节点选择',
            'outbounds': ['direct'],
            'default': 'direct',
        })
    outbounds.append({'type': 'direct', 'tag': 'direct'})

    config = {
        'log': {
            'level': 'info',
            'timestamp': True,
        },
        'dns': {
            'servers': [
                {
                    'tag': 'remote-dns',
                    'address': 'https://1.1.1.1/dns-query',
                    'detour': '🚀 节点选择',
                },
                {
                    'tag': 'local-dns',
                    'address': '223.5.5.5',
                    'detour': 'direct',
                },
            ],
            'rules': [
                {'outbound': 'any', 'server': 'local-dns'},
                {'domain_suffix': ['.local', '.lan', '.internal', '.cn'], 'server': 'local-dns'},
            ],
            'final': 'remote-dns',
            'independent_cache': True,
        },
        'outbounds': outbounds,
        'route': {
            'rules': [
                {'action': 'sniff'},
                {'protocol': 'dns', 'action': 'hijack-dns'},
                {'ip_is_private': True, 'outbound': 'direct'},
                {'domain_suffix': ['.local', '.lan', '.internal', '.cn'], 'outbound': 'direct'},
                {
                    'ip_cidr': [
                        '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12',
                        '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16',
                        '::1/128', 'fc00::/7', 'fe80::/10',
                    ],
                    'outbound': 'direct',
                },
            ],
            'final': '🚀 节点选择',
            'auto_detect_interface': True,
        },
    }
    return (json.dumps(config, ensure_ascii=False, indent=2) + '\n').encode('utf-8')
