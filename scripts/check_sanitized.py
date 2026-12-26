"""Repository sanitization and secret-leak guard for CI and local verification.

Rejects private keys, personal absolute paths, non-RFC public IPv4 addresses,
non-example proxy share URIs, and forbidden local state/credential files.
"""
import ipaddress
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_FILENAMES = {
    'password', 'known_hosts', 'subs_vault.json', 'sub_telemetry.json', 'auth_vault.json',
    'status.json', 'sources.json', 'targets.json', 'bill.json', 'hardware.json',
}
FORBIDDEN_SUFFIXES = ('.key', '.pem', '.tar', '.tar.gz', '.tgz', '.zip', '.sqlite', '.sqlite3')
FORBIDDEN_DIRS = {'private', 'state', 'evidence'}

PRIVATE_KEY_RE = re.compile('-----BEG' + 'IN [A-Z0-9 ]*PRIV' + 'ATE KEY-----')
LOCAL_PATH_RE = re.compile(r'(?:/Users/[A-Za-z0-9._-]+/|C:\\Users\\[A-Za-z0-9._-]+\\)')
IPV4_RE = re.compile(r'(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])')
PROXY_URI_RE = re.compile(
    r'\b(?:vless|hy2|hysteria2|ss)://[^@\s"\'<>]+@(?:\[([^\]]+)\]|([A-Za-z0-9.-]+))(?::\d+)?',
    re.IGNORECASE,
)

# Public DNS resolvers and documentation/benchmark ranges intentionally allowed in templates/tests.
ALLOWED_PUBLIC_IPS = {
    ipaddress.IPv4Address('1.1.1.1'),
    ipaddress.IPv4Address('8.8.8.8'),
    ipaddress.IPv4Address('223.5.5.5'),
    ipaddress.IPv4Address('119.29.29.29'),
}
ALLOWED_NETS = (
    ipaddress.IPv4Network('0.0.0.0/8'),
    ipaddress.IPv4Network('10.0.0.0/8'),
    ipaddress.IPv4Network('100.64.0.0/10'),
    ipaddress.IPv4Network('127.0.0.0/8'),
    ipaddress.IPv4Network('169.254.0.0/16'),
    ipaddress.IPv4Network('172.16.0.0/12'),
    ipaddress.IPv4Network('192.0.2.0/24'),     # RFC 5737 TEST-NET-1
    ipaddress.IPv4Network('192.168.0.0/16'),
    ipaddress.IPv4Network('198.18.0.0/15'),    # RFC 2544 / fake-ip
    ipaddress.IPv4Network('198.51.100.0/24'),  # RFC 5737 TEST-NET-2
    ipaddress.IPv4Network('203.0.113.0/24'),   # RFC 5737 TEST-NET-3
    ipaddress.IPv4Network('224.0.0.0/4'),      # RFC 5771 multicast
    ipaddress.IPv4Network('240.0.0.0/4'),      # RFC 1112 reserved
)
ALLOWED_URI_HOST_SUFFIXES = ('.example.com', '.example.org', '.example.net', '.example.invalid')


def _ip_allowed(addr_text):
    try:
        ip = ipaddress.IPv4Address(addr_text)
    except ValueError:
        return True
    if ip in ALLOWED_PUBLIC_IPS:
        return True
    return any(ip in net for net in ALLOWED_NETS)


def _uri_host_allowed(host):
    low = host.lower().strip('[]')
    if low in ('localhost', '127.0.0.1', '::1'):
        return True
    if any(low.endswith(sfx) for sfx in ALLOWED_URI_HOST_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(low)
        if isinstance(ip, ipaddress.IPv4Address):
            return _ip_allowed(low)
        return ip in ipaddress.IPv6Network('2001:db8::/32') or ip.is_loopback
    except ValueError:
        return False


def iter_files():
    if (ROOT / '.git').exists():
        res = subprocess.run(
            ['git', '-C', str(ROOT), 'ls-files', '-z'],
            capture_output=True, check=False,
        )
        if res.returncode == 0 and res.stdout:
            for item in res.stdout.decode('utf-8', 'ignore').split('\0'):
                if item:
                    p = ROOT / item
                    if p.is_file():
                        yield p
            return
    for p in sorted(ROOT.rglob('*')):
        if '.git' in p.parts or '__pycache__' in p.parts or p.is_dir():
            continue
        yield p


def main():
    findings = []
    for path in iter_files():
        rel = path.relative_to(ROOT)
        parts = set(rel.parts[:-1])
        if parts & FORBIDDEN_DIRS:
            findings.append(f'{rel}: forbidden directory tracked')
            continue
        if path.name in FORBIDDEN_FILENAMES or path.name.endswith(FORBIDDEN_SUFFIXES):
            findings.append(f'{rel}: forbidden sensitive/artifact file')
            continue
        try:
            text = path.read_text(encoding='utf-8')
        except (UnicodeDecodeError, OSError):
            continue

        # Skip self-regex definitions in this script
        is_self = path.resolve() == Path(__file__).resolve()
        for lineno, line in enumerate(text.splitlines(), 1):
            if is_self:
                continue
            if PRIVATE_KEY_RE.search(line):
                findings.append(f'{rel}:{lineno}: private key material detected')
            if LOCAL_PATH_RE.search(line):
                findings.append(f'{rel}:{lineno}: personal local path detected')
            for m in IPV4_RE.finditer(line):
                ip_str = m.group(1)
                if not _ip_allowed(ip_str):
                    findings.append(f'{rel}:{lineno}: non-example public IPv4 {ip_str}')
            for m in PROXY_URI_RE.finditer(line):
                host = m.group(1) or m.group(2) or ''
                if host and not _uri_host_allowed(host):
                    findings.append(f'{rel}:{lineno}: non-example proxy URI host {host}')

    if findings:
        print('Sanitization audit FAILED:', file=sys.stderr)
        for item in findings:
            print('  -', item, file=sys.stderr)
        return 1
    print('Sanitization audit OK (0 findings)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
