"""Server-only inputs. All endpoints come from private, owner-only files."""
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import socket
import ssl
import stat
import subprocess
import sys
import time

HOSTS = ('bandwagon', 'huanacloud', 'dmit')
NODES = ('s1', 's2', 's3', 's4', 's5', 's801')
CONFIG = Path(os.environ.get('MONITOR_CONFIG', Path.home()/'.config/vps-monitor'))
STATE = Path(os.environ.get('MONITOR_STATE', Path.home()/'.local/share/vps-monitor'))
COUNTER = re.compile(r'https://([a-z0-9.-]+)(/members/getbwcounter\.php\?service=[0-9]+&id=[a-zA-Z0-9-]+)')
EXAMPLES = tuple(map(ipaddress.ip_network, ('192.0.2.0/24','198.51.100.0/24','203.0.113.0/24')))


def check(path, folder=False):
    st = path.lstat()
    kind = stat.S_ISDIR if folder else stat.S_ISREG
    if not kind(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError('请检查私有文件的所有者和权限')


def read(name):
    check(CONFIG, True)
    path = CONFIG/name
    check(path)
    if path.stat().st_size > 16384:
        raise ValueError
    return json.loads(path.read_bytes())


def endpoint(obj):
    ip = ipaddress.IPv4Address(obj['ip'])
    port = obj['port']
    if not ip.is_global and not any(ip in block for block in EXAMPLES):
        raise ValueError
    if ip.is_multicast or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError
    return str(ip), port


def settings():
    data = read('sources.json')
    match = COUNTER.fullmatch(data['counter'])
    if not match or match[1] != data['counter_host'] or set(data['tcp']) != set(HOSTS+NODES):
        raise ValueError
    if not re.fullmatch(r'[a-z][a-z0-9_-]{0,30}', data['ssh_user']):
        raise ValueError
    plan = {k: nat(data[k]) for k in ('dmit_day','jms_day','dmit_gib','huanacloud_mbps')}
    if not (1 <= plan['dmit_day'] <= 31 and 1 <= plan['jms_day'] <= 31 and
            1 <= plan['dmit_gib'] < 2**22 and plan['huanacloud_mbps'] > 0):
        raise ValueError
    for host in HOSTS:
        if host == 'dmit':
            continue
        gib_key = f'{host}_gib'
        day_key = f'{host}_day'
        if data.get(gib_key) is not None:
            gib = nat(data[gib_key])
            if not 0 <= gib <= 4000000:
                raise ValueError
            plan[gib_key] = gib
        if data.get(day_key) is not None:
            day = nat(data[day_key])
            if not 1 <= day <= 31:
                raise ValueError
            plan[day_key] = day
    if data.get('quotas') is not None:
        raw_quotas = data['quotas']
        if not isinstance(raw_quotas, dict):
            raise ValueError
        quotas = {}
        for host, entry in raw_quotas.items():
            if host not in HOSTS or not isinstance(entry, dict):
                raise ValueError
            if set(entry) - {'limit_gib', 'limit', 'day'}:
                raise ValueError
            if 'limit_gib' in entry and 'limit' in entry:
                raise ValueError
            norm = {}
            lim_key = 'limit_gib' if 'limit_gib' in entry else ('limit' if 'limit' in entry else None)
            if lim_key is not None and entry[lim_key] is not None:
                gib = nat(entry[lim_key])
                if not 0 <= gib <= 4000000:
                    raise ValueError
                norm['limit_gib'] = gib
            if 'day' in entry and entry['day'] is not None:
                day = nat(entry['day'])
                if not 1 <= day <= 31:
                    raise ValueError
                norm['day'] = day
            quotas[host] = norm
        plan['quotas'] = quotas
    tcp = {name: endpoint(data['tcp'][name]) for name in HOSTS+NODES}
    ssh = read('targets.json')
    if set(ssh) != set(HOSTS):
        raise ValueError
    check(CONFIG/'known_hosts')
    for host in HOSTS:
        check(CONFIG/(host+'_ed25519'))
        if ssh[host]['enabled'] is not True or endpoint(ssh[host])[0] != tcp[host][0]:
            raise ValueError
    return tcp, {h: (*endpoint(ssh[h]), data['ssh_user']) for h in HOSTS}, match.groups(), plan


def route_type(addr):
    if sys.platform != 'darwin':
        return 'container' if os.getenv('MONITOR_CONTAINER') == '1' else 'host'
    try:
        result = subprocess.run(['/sbin/route','-n','get',addr[0]], capture_output=True,
                                text=True, timeout=2, check=True)
        interface = re.search(r'interface:\s*(\S+)', result.stdout)[1]
        return 'tunnel' if interface.startswith(('utun','tun','ppp')) else 'host'
    except Exception:
        return 'unknown'


def tcp_check(addr):
    start = time.monotonic()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(5)
            sock.connect(addr)
            ms = (time.monotonic()-start)*1000
        if ms >= 5000:
            raise TimeoutError
        return round(ms, 2)
    except TimeoutError:
        return 'timeout'
    except OSError:
        return 'failed'


def nat(value):
    if type(value) is str and re.fullmatch(r'[0-9]{1,16}', value):
        value = int(value)
    if type(value) is not int or value < 0 or value >= 2**53:
        raise ValueError
    return value


def parse_counter(data, expected_day):
    limit = nat(data['monthly_bw_limit_b'])
    used = nat(data['bw_counter_b'])
    reset = nat(data['bw_reset_day_of_month'])
    if not limit or reset != expected_day:
        raise ValueError
    return {'limit': limit, 'used': used, 'reset': reset}


def public_counter_socket(host, context):
    # Resolve once and connect to that numeric address. Keep TLS verification
    # and SNI on the submitted hostname. Never follow a redirect.
    for addr in socket.getaddrinfo(host,443,socket.AF_INET,socket.SOCK_STREAM):
        ip=ipaddress.IPv4Address(addr[4][0])
        if ip.is_global and not ip.is_multicast and not ip.is_reserved:
            raw=socket.create_connection((str(ip),443),timeout=15)
            try:
                return context.wrap_socket(raw,server_hostname=host)
            except Exception:
                raw.close()
                raise
    raise ValueError


def counter(target, expected_day, *, public_only=False):
    # Direct HTTPS, no proxy settings, redirects or upstream text in diagnostics.
    host, path = target
    context=ssl.create_default_context()
    con = http.client.HTTPSConnection(host, timeout=15,context=context)
    try:
        if public_only:
            con.sock=public_counter_socket(host,context)
        con.request('GET', path, headers={'Accept': 'application/json'})
        res = con.getresponse()
        if res.status != 200:
            raise OSError
        body = res.read(8193)
        if len(body) > 8192:
            raise ValueError
        return parse_counter(json.loads(body), expected_day)
    finally:
        con.close()


def validate(s, now):
    keys = {'boot','uptime','nic','bits','rx','tx','ticks','idle','mem','disk','at'}
    extra={'load','cpu_cores','mem_total','disk_total'}
    if not isinstance(s, dict) or not keys <= s.keys() or s.keys() - keys - extra:
        raise ValueError
    for k in extra & s.keys():
        if k == 'load':
            if type(s[k]) not in (int,float) or not 0 <= s[k] < 100000:
                raise ValueError
        elif type(s[k]) is not int or not 1 <= s[k] < 2**53:
            raise ValueError
    if not re.fullmatch(r'[a-fA-F0-9-]{36}', s['boot']) or not re.fullmatch(
            r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}', s['nic']) or s['nic']=='lo':
        raise ValueError
    for k in keys - {'mem','disk','nic','boot'}:
        if type(s[k]) is not int or not 0 <= s[k] < 2**64:
            raise ValueError
    for k in ('mem','disk'):
        if type(s[k]) not in (int,float) or not 0 <= s[k] <= 100:
            raise ValueError
    if (s['bits'] not in (32,64) or max(s['rx'],s['tx']) >= 2**s['bits'] or
            s['idle'] > s['ticks'] or not now-100 <= s['at'] <= now+5):
        raise ValueError


# Reuse the existing restricted snapshot protocol and bounded SSH reader.
def command(host, addr):
    ip, port, user = addr
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,40}',host):
        raise ValueError
    identity = CONFIG/(host+'_ed25519')
    known = CONFIG/'known_hosts'
    check(identity)
    check(known)
    return ['/usr/bin/ssh','-T','-F','/dev/null','-oBatchMode=yes',
            '-oIdentitiesOnly=yes','-oIdentityAgent=none','-i',str(identity),
            '-oPreferredAuthentications=publickey','-oPasswordAuthentication=no',
            '-oKbdInteractiveAuthentication=no','-oNumberOfPasswordPrompts=0',
            '-oForwardAgent=no','-oForwardX11=no','-oClearAllForwardings=yes',
            '-oPermitLocalCommand=no','-oControlMaster=no','-oControlPath=none',
            '-oConnectTimeout=5','-oConnectionAttempts=1','-oStrictHostKeyChecking=yes',
            '-oGlobalKnownHostsFile=/dev/null','-oUpdateHostKeys=no',
            '-oUserKnownHostsFile="'+str(known)+'"',
            '-p',str(port),'-l',user,str(ip),'snapshot']


def capture(argv,timeout=9):
    """Bound stdout and wall time even if the remote side stops responding."""
    deadline = time.monotonic()+timeout
    raw = bytearray()
    error = bytearray()
    with subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}) as p:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(p.stdout, selectors.EVENT_READ, raw)
                selector.register(p.stderr, selectors.EVENT_READ, error)
                while selector.get_map():
                    ready = selector.select(max(0,deadline-time.monotonic()))
                    if not ready:
                        raise TimeoutError
                    for key, _ in ready:
                        chunk = os.read(key.fd, 2049-len(key.data))
                        if not chunk:
                            selector.unregister(key.fileobj)
                        key.data.extend(chunk)
                        if len(key.data)>2048:
                            raise ValueError
            try:
                rc = p.wait(timeout=max(0, deadline-time.monotonic()))
            except subprocess.TimeoutExpired:
                raise TimeoutError from None
            if rc:
                message=error.lower()
                if any(mark in message for mark in (b'permission denied', b'authentication failed',
                                                     b'host key verification failed', b'load key ')):
                    raise PermissionError
                if b'timed out' in message or b'timeout' in message:
                    raise TimeoutError
                raise OSError
            return raw
        finally:
            if p.poll() is None:
                p.kill()


def snapshot(host, addr):
    data = json.loads(capture(command(host, addr)))
    validate(data, int(time.time()))
    return data
