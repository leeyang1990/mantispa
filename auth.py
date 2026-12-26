"""Zero-dependency WebAuthn Passkey (ES256/RS256) + RFC 6238 TOTP + isolated auth vault.

Security & compatibility guarantees:
- Persists credentials in STATE/auth_vault.json (0600, owner-only, fsync + atomic replace),
  strictly isolated from status.json, subs_vault.json, and sub_telemetry.json.
- Backwards-compatible: when state/auth_vault.json does not exist, single-password login
  works identically without creating any file.
- Supports emergency recovery via MONITOR_AUTH_RESET=1 (re-enables password login and
  disables TOTP without deleting registered passkeys) or removing state/auth_vault.json.
- Pure Python standard-library cryptography (NIST P-256 ECDSA + RSA PKCS#1 v1.5 SHA-256 +
  RFC 8949 CBOR + RFC 6238 TOTP): zero third-party packages, zero subprocesses, fully
  compatible with read_only: true containers.
"""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import struct
import threading
import time

import sources

VAULT_FILE = 'auth_vault.json'
CHALLENGE_TTL = 120.0
TOTP_SETUP_TTL = 600.0
PENDING_TOTP_TTL = 120.0
PENDING_TOTP_MAX_ATTEMPTS = 3
MAX_PENDING_CHALLENGES = 64
MAX_PASSKEYS = 20
RECOVERY_CODE_COUNT = 8
RECOVERY_PBKDF2_ITERS = 60000
RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'

ALG_ES256 = -7
ALG_RS256 = -257
ALG_LABELS = {ALG_ES256: 'ES256', ALG_RS256: 'RS256'}
ALLOWED_TRANSPORTS = frozenset({'usb', 'nfc', 'ble', 'hybrid', 'internal', 'smart-card'})

# NIST P-256 (secp256r1) curve constants
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

# ASN.1 DER DigestInfo prefix for SHA-256 (PKCS#1 v1.5 / RFC 8017 §9.2)
DIGEST_INFO_SHA256 = bytes.fromhex('3031300d060960864801650304020105000420')
_B64U_RE = re.compile(r'^[A-Za-z0-9_-]*$')


class AuthError(ValueError):
    """User-facing authentication or configuration error with HTTP status."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def b64u_decode(text: str, *, max_len: int = 16384) -> bytes:
    if not isinstance(text, str) or len(text) > max_len or not _B64U_RE.fullmatch(text):
        raise AuthError('无效的 Base64URL 数据')
    pad = (-len(text)) % 4
    try:
        return base64.urlsafe_b64decode(text + ('=' * pad))
    except Exception as exc:
        raise AuthError('无效的 Base64URL 数据') from exc


# ---------------------------------------------------------------------------
# Minimal RFC 8949 CBOR decoder (definite-length, depth & size bounded)
# ---------------------------------------------------------------------------

def _cbor_read_arg(data: bytes, pos: int, ai: int):
    if ai < 24:
        return ai, pos
    if ai == 24:
        if pos + 1 > len(data):
            raise AuthError('CBOR 数据截断')
        return data[pos], pos + 1
    if ai == 25:
        if pos + 2 > len(data):
            raise AuthError('CBOR 数据截断')
        return struct.unpack('>H', data[pos:pos + 2])[0], pos + 2
    if ai == 26:
        if pos + 4 > len(data):
            raise AuthError('CBOR 数据截断')
        return struct.unpack('>I', data[pos:pos + 4])[0], pos + 4
    if ai == 27:
        if pos + 8 > len(data):
            raise AuthError('CBOR 数据截断')
        return struct.unpack('>Q', data[pos:pos + 8])[0], pos + 8
    raise AuthError('不支持的 CBOR 编码格式')


def decode_cbor_prefix(data: bytes, offset: int = 0, depth: int = 0):
    if depth > 16:
        raise AuthError('CBOR 嵌套过深')
    if offset >= len(data):
        raise AuthError('CBOR 数据截断')
    head = data[offset]
    major = head >> 5
    ai = head & 0x1F
    pos = offset + 1

    if major == 0:
        val, pos = _cbor_read_arg(data, pos, ai)
        return val, pos
    if major == 1:
        val, pos = _cbor_read_arg(data, pos, ai)
        return -1 - val, pos
    if major == 2:
        length, pos = _cbor_read_arg(data, pos, ai)
        if length > 65536 or pos + length > len(data):
            raise AuthError('CBOR 字节串越界')
        return data[pos:pos + length], pos + length
    if major == 3:
        length, pos = _cbor_read_arg(data, pos, ai)
        if length > 65536 or pos + length > len(data):
            raise AuthError('CBOR 字符串越界')
        try:
            return data[pos:pos + length].decode('utf-8'), pos + length
        except UnicodeDecodeError as exc:
            raise AuthError('CBOR UTF-8 解码失败') from exc
    if major == 4:
        count, pos = _cbor_read_arg(data, pos, ai)
        if count > 256:
            raise AuthError('CBOR 数组过大')
        items = []
        for _ in range(count):
            item, pos = decode_cbor_prefix(data, pos, depth + 1)
            items.append(item)
        return items, pos
    if major == 5:
        count, pos = _cbor_read_arg(data, pos, ai)
        if count > 256:
            raise AuthError('CBOR 映射过大')
        mapping = {}
        for _ in range(count):
            k, pos = decode_cbor_prefix(data, pos, depth + 1)
            if not isinstance(k, (int, str, bytes)):
                raise AuthError('CBOR 映射键类型无效')
            if k in mapping:
                raise AuthError('CBOR 映射存在重复键')
            v, pos = decode_cbor_prefix(data, pos, depth + 1)
            mapping[k] = v
        return mapping, pos
    if major == 6:
        _, pos = _cbor_read_arg(data, pos, ai)
        return decode_cbor_prefix(data, pos, depth + 1)
    if major == 7:
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai in (22, 23):
            return None, pos
        if ai == 24:
            if pos + 1 > len(data):
                raise AuthError('CBOR 数据截断')
            return data[pos], pos + 1
        if ai == 25:
            if pos + 2 > len(data):
                raise AuthError('CBOR 数据截断')
            return struct.unpack('>e', data[pos:pos + 2])[0], pos + 2
        if ai == 26:
            if pos + 4 > len(data):
                raise AuthError('CBOR 数据截断')
            return struct.unpack('>f', data[pos:pos + 4])[0], pos + 4
        if ai == 27:
            if pos + 8 > len(data):
                raise AuthError('CBOR 数据截断')
            return struct.unpack('>d', data[pos:pos + 8])[0], pos + 8
        raise AuthError('不支持的 CBOR 简单值')
    raise AuthError('无效的 CBOR 类型')


def decode_cbor(data: bytes):
    obj, end = decode_cbor_prefix(data, 0, 0)
    if end != len(data):
        raise AuthError('CBOR 存在多余尾字节')
    return obj


# ---------------------------------------------------------------------------
# ASN.1 DER helpers (SPKI PEM export + strict ECDSA DER signature parsing)
# ---------------------------------------------------------------------------

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(val: int) -> bytes:
    if val < 0:
        raise ValueError('negative integer')
    raw = b'\x00' if val == 0 else val.to_bytes((val.bit_length() + 7) // 8, 'big')
    if raw[0] & 0x80:
        raw = b'\x00' + raw
    return _der_tlv(0x02, raw)


def _spki_to_pem(der: bytes) -> str:
    b64 = base64.b64encode(der).decode('ascii')
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return '-----BEGIN PUBLIC KEY-----\n' + '\n'.join(lines) + '\n-----END PUBLIC KEY-----'


def encode_p256_spki_pem(x: bytes, y: bytes) -> str:
    alg_id = _der_tlv(
        0x30,
        bytes.fromhex('06072a8648ce3d0201') + bytes.fromhex('06082a8648ce3d030107'),
    )
    bit_str = _der_tlv(0x03, b'\x00\x04' + x + y)
    return _spki_to_pem(_der_tlv(0x30, alg_id + bit_str))


def encode_rsa_spki_pem(n_int: int, e_int: int) -> str:
    alg_id = _der_tlv(0x30, bytes.fromhex('06092a864886f70d0101010500'))
    rsa_pub = _der_tlv(0x30, _der_int(n_int) + _der_int(e_int))
    bit_str = _der_tlv(0x03, b'\x00' + rsa_pub)
    return _spki_to_pem(_der_tlv(0x30, alg_id + bit_str))


def _read_der_len(data: bytes, pos: int):
    if pos >= len(data):
        raise ValueError('truncated DER length')
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    nbytes = first & 0x7F
    if nbytes == 0 or nbytes > 4 or pos + nbytes > len(data):
        raise ValueError('invalid DER length')
    if data[pos] == 0:
        raise ValueError('non-minimal DER length')
    length = int.from_bytes(data[pos:pos + nbytes], 'big')
    if length < 0x80:
        raise ValueError('non-minimal DER length')
    return length, pos + nbytes


def _read_der_int(data: bytes, pos: int):
    if pos >= len(data) or data[pos] != 0x02:
        raise ValueError('expected DER INTEGER')
    length, pos = _read_der_len(data, pos + 1)
    if length == 0 or pos + length > len(data):
        raise ValueError('invalid DER INTEGER length')
    raw = data[pos:pos + length]
    if raw[0] & 0x80:
        raise ValueError('negative DER INTEGER')
    if length > 1 and raw[0] == 0x00 and not (raw[1] & 0x80):
        raise ValueError('non-canonical DER INTEGER padding')
    return int.from_bytes(raw, 'big'), pos + length


def decode_der_ecdsa_sig(sig: bytes):
    if len(sig) < 8 or len(sig) > 80 or sig[0] != 0x30:
        raise ValueError('invalid DER SEQUENCE')
    seq_len, pos = _read_der_len(sig, 1)
    if pos + seq_len != len(sig):
        raise ValueError('DER length mismatch')
    r, pos = _read_der_int(sig, pos)
    s, pos = _read_der_int(sig, pos)
    if pos != len(sig):
        raise ValueError('trailing DER bytes')
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        raise ValueError('ECDSA signature out of range')
    return r, s


# ---------------------------------------------------------------------------
# Pure-Python NIST P-256 ECDSA & RSA PKCS#1 v1.5 SHA-256 verification
# ---------------------------------------------------------------------------

def p256_on_curve(x: int, y: int) -> bool:
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    return (y * y - (x * x * x + P256_A * x + P256_B)) % P256_P == 0


def _p256_double(x1: int, y1: int, z1: int):
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    p = P256_P
    delta = (z1 * z1) % p
    gamma = (y1 * y1) % p
    beta = (x1 * gamma) % p
    alpha = (3 * (x1 - delta) * (x1 + delta)) % p
    x3 = (alpha * alpha - 8 * beta) % p
    z3 = ((y1 + z1) * (y1 + z1) - gamma - delta) % p
    y3 = (alpha * (4 * beta - x3) - 8 * gamma * gamma) % p
    return (x3, y3, z3)


def _p256_add(pt1, pt2):
    x1, y1, z1 = pt1
    x2, y2, z2 = pt2
    if z1 == 0:
        return pt2
    if z2 == 0:
        return pt1
    p = P256_P
    z1z1 = (z1 * z1) % p
    z2z2 = (z2 * z2) % p
    u1 = (x1 * z2z2) % p
    u2 = (x2 * z1z1) % p
    s1 = (y1 * z2 * z2z2) % p
    s2 = (y2 * z1 * z1z1) % p
    if u1 == u2:
        if s1 == s2:
            return _p256_double(x1, y1, z1)
        return (0, 1, 0)
    h = (u2 - u1) % p
    i = (4 * h * h) % p
    j = (h * i) % p
    r = (2 * (s2 - s1)) % p
    v = (u1 * i) % p
    x3 = (r * r - j - 2 * v) % p
    y3 = (r * (v - x3) - 2 * s1 * j) % p
    z3 = (((z1 + z2) * (z1 + z2) - z1z1 - z2z2) * h) % p
    return (x3, y3, z3)


def _p256_mul(k: int, x: int, y: int):
    acc = (0, 1, 0)
    addend = (x, y, 1)
    while k > 0:
        if k & 1:
            acc = _p256_add(acc, addend)
        addend = _p256_double(*addend)
        k >>= 1
    return acc


def verify_es256(qx: int, qy: int, message: bytes, der_sig: bytes) -> bool:
    if not p256_on_curve(qx, qy):
        return False
    try:
        r, s = decode_der_ecdsa_sig(der_sig)
    except ValueError:
        return False
    z = int.from_bytes(hashlib.sha256(message).digest(), 'big')
    w = pow(s, -1, P256_N)
    u1 = (z * w) % P256_N
    u2 = (r * w) % P256_N
    pt = _p256_add(_p256_mul(u1, P256_GX, P256_GY), _p256_mul(u2, qx, qy))
    x3, _, z3 = pt
    if z3 == 0:
        return False
    z_inv = pow(z3, -1, P256_P)
    x_aff = (x3 * z_inv * z_inv) % P256_P
    return (x_aff % P256_N) == r


def verify_rs256(n_int: int, e_int: int, message: bytes, signature: bytes) -> bool:
    if n_int.bit_length() < 2048 or e_int < 3 or (e_int & 1) == 0:
        return False
    k = (n_int.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    sig_int = int.from_bytes(signature, 'big')
    if not (0 < sig_int < n_int):
        return False
    em = pow(sig_int, e_int, n_int).to_bytes(k, 'big')
    t = DIGEST_INFO_SHA256 + hashlib.sha256(message).digest()
    ps_len = k - len(t) - 3
    if ps_len < 8:
        return False
    expected = b'\x00\x01' + (b'\xff' * ps_len) + b'\x00' + t
    return secrets.compare_digest(em, expected)


# ---------------------------------------------------------------------------
# WebAuthn authenticatorData & COSE_Key parsing
# ---------------------------------------------------------------------------

def parse_cose_key(cose: dict):
    if not isinstance(cose, dict):
        raise AuthError('无效的 COSE 公钥格式')
    kty = cose.get(1)
    alg = cose.get(3)
    if kty == 2 and alg == ALG_ES256:
        crv = cose.get(-1)
        x = cose.get(-2)
        y = cose.get(-3)
        if crv != 1 or not isinstance(x, bytes) or not isinstance(y, bytes) or len(x) != 32 or len(y) != 32:
            raise AuthError('无效的 ES256 (P-256) 公钥参数')
        qx = int.from_bytes(x, 'big')
        qy = int.from_bytes(y, 'big')
        if not p256_on_curve(qx, qy):
            raise AuthError('ES256 公钥不在 P-256 曲线上')
        return {
            'alg': ALG_ES256,
            'publicKey': {'kty': 2, 'crv': 1, 'x': b64u_encode(x), 'y': b64u_encode(y)},
            'publicKeyPem': encode_p256_spki_pem(x, y),
        }
    if kty == 3 and alg == ALG_RS256:
        n_bytes = cose.get(-1)
        e_bytes = cose.get(-2)
        if (not isinstance(n_bytes, bytes) or not isinstance(e_bytes, bytes)
                or not (256 <= len(n_bytes) <= 1024) or not (1 <= len(e_bytes) <= 8)):
            raise AuthError('无效的 RS256 公钥参数')
        n_int = int.from_bytes(n_bytes, 'big')
        e_int = int.from_bytes(e_bytes, 'big')
        if n_int.bit_length() < 2048 or e_int < 3 or (e_int & 1) == 0:
            raise AuthError('RS256 公钥强度不符合要求（至少 2048 位）')
        return {
            'alg': ALG_RS256,
            'publicKey': {'kty': 3, 'n': b64u_encode(n_bytes), 'e': b64u_encode(e_bytes)},
            'publicKeyPem': encode_rsa_spki_pem(n_int, e_int),
        }
    raise AuthError('不支持的通行密钥算法（仅支持 ES256 与 RS256）')


def parse_auth_data(auth_data: bytes, *, expect_attested: bool = False):
    if not isinstance(auth_data, bytes) or len(auth_data) < 37:
        raise AuthError('authenticatorData 长度无效')
    rp_id_hash = auth_data[:32]
    flags = auth_data[32]
    sign_count = struct.unpack('>I', auth_data[33:37])[0]
    up = bool(flags & 0x01)
    uv = bool(flags & 0x04)
    at = bool(flags & 0x40)
    ed = bool(flags & 0x80)
    parsed = {
        'rpIdHash': rp_id_hash,
        'flags': flags,
        'up': up,
        'uv': uv,
        'at': at,
        'ed': ed,
        'signCount': sign_count,
    }
    pos = 37
    if expect_attested:
        if not at:
            raise AuthError('注册响应缺少 attestedCredentialData')
        if len(auth_data) < 55:
            raise AuthError('attestedCredentialData 长度不足')
        cred_id_len = struct.unpack('>H', auth_data[53:55])[0]
        if not (1 <= cred_id_len <= 1023) or len(auth_data) < 55 + cred_id_len:
            raise AuthError('凭据 ID 长度无效')
        cred_id = auth_data[55:55 + cred_id_len]
        cose_start = 55 + cred_id_len
        cose_obj, pos = decode_cbor_prefix(auth_data, cose_start, 0)
        parsed['credentialId'] = cred_id
        parsed['coseKeyBytes'] = auth_data[cose_start:pos]
        parsed['coseKey'] = cose_obj
    if ed:
        _, pos = decode_cbor_prefix(auth_data, pos, 0)
    if pos != len(auth_data):
        raise AuthError('authenticatorData 存在未解析数据')
    return parsed


def verify_stored_key_signature(entry: dict, message: bytes, signature: bytes) -> bool:
    alg = entry.get('alg')
    pk = entry.get('publicKey') or {}
    try:
        if alg == ALG_ES256:
            qx = int.from_bytes(b64u_decode(pk['x']), 'big')
            qy = int.from_bytes(b64u_decode(pk['y']), 'big')
            return verify_es256(qx, qy, message, signature)
        if alg == ALG_RS256:
            n_int = int.from_bytes(b64u_decode(pk['n']), 'big')
            e_int = int.from_bytes(b64u_decode(pk['e']), 'big')
            return verify_rs256(n_int, e_int, message, signature)
    except Exception:
        return False
    return False


# ---------------------------------------------------------------------------
# RFC 6238 TOTP & one-time recovery codes (pure stdlib)
# ---------------------------------------------------------------------------

def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode('ascii').rstrip('=')


def totp_uri(secret: str, account: str = 'admin', issuer: str = 'Mantispa') -> str:
    return (
        f'otpauth://totp/{issuer}:{account}'
        f'?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30'
    )


def totp_code(secret: str, step: int, digits: int = 6) -> str:
    clean = re.sub(r'[\s-]+', '', secret).upper()
    pad = (-len(clean)) % 8
    key = base64.b32decode(clean + ('=' * pad), casefold=True)
    msg = struct.pack('>Q', int(step))
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return f'{code:0{digits}d}'


def verify_totp_code(secret: str, code: str, *, now=None, last_step=None, window: int = 1):
    if not isinstance(code, str):
        return None
    cleaned = re.sub(r'[\s-]+', '', code)
    if len(cleaned) != 6 or not cleaned.isdigit():
        return None
    ts = time.time() if now is None else float(now)
    base_step = int(ts // 30)
    for offset in range(-window, window + 1):
        step = base_step + offset
        if step < 0:
            continue
        if secrets.compare_digest(totp_code(secret, step), cleaned):
            if last_step is not None and step <= last_step:
                return None
            return step
    return None


def _normalize_recovery_code(code: str) -> str:
    if not isinstance(code, str):
        return ''
    return re.sub(r'[\s-]+', '', code).upper()


def _generate_recovery_codes(count: int = RECOVERY_CODE_COUNT):
    codes = []
    hashes = []
    for _ in range(count):
        raw = ''.join(secrets.choice(RECOVERY_ALPHABET) for _ in range(10))
        pretty = f'{raw[:5]}-{raw[5:]}'
        salt = secrets.token_bytes(16)
        dk = hashlib.pbkdf2_hmac('sha256', raw.encode('ascii'), salt, RECOVERY_PBKDF2_ITERS)
        codes.append(pretty)
        hashes.append({'salt': salt.hex(), 'hash': dk.hex()})
    return codes, hashes


def _match_recovery_code(hashes: list, code: str) -> int:
    norm = _normalize_recovery_code(code)
    if len(norm) != 10 or any(ch not in RECOVERY_ALPHABET for ch in norm):
        return -1
    raw = norm.encode('ascii')
    matched = -1
    for idx, item in enumerate(hashes):
        try:
            salt = bytes.fromhex(item['salt'])
            expected = bytes.fromhex(item['hash'])
        except (KeyError, ValueError, TypeError):
            continue
        dk = hashlib.pbkdf2_hmac('sha256', raw, salt, RECOVERY_PBKDF2_ITERS)
        if secrets.compare_digest(dk, expected) and matched == -1:
            matched = idx
    return matched


# ---------------------------------------------------------------------------
# AuthManager: vault persistence, Passkey & TOTP workflows
# ---------------------------------------------------------------------------

def _default_vault():
    return {
        'version': 1,
        'userHandle': b64u_encode(secrets.token_bytes(32)),
        'passkeys': [],
        'totp': {
            'enabled': False,
            'secret': '',
            'enabledAt': None,
            'lastStep': None,
            'recoveryHashes': [],
        },
        'policy': {
            'passwordDisabled': False,
        },
    }


def _clean_name(value, default_label: str) -> str:
    if not isinstance(value, str):
        return default_label
    text = re.sub(r'[\x00-\x1f\x7f]+', '', value).strip()
    if not text:
        return default_label
    return text[:48]


class AuthManager:
    def __init__(self, state_dir=None):
        self.state_dir = Path(state_dir) if state_dir is not None else sources.STATE
        self.vault_path = self.state_dir / VAULT_FILE
        self.lock = threading.Lock()
        self._reg_challenges = {}      # challenge -> {'expires': mono, 'origin': str, 'rpId': str}
        self._login_challenges = {}    # challenge -> {'expires': mono, 'origin': str, 'rpId': str}
        self._totp_setup = None        # {'secret': str, 'expires': mono}
        self._pending_totp = {}        # token -> {'expires': mono, 'attempts': int}
        self.vault = self._load()

    def _load(self):
        reset = os.environ.get('MONITOR_AUTH_RESET') == '1'
        if not self.vault_path.exists():
            return _default_vault()
        try:
            sources.check(self.vault_path)
            raw = json.loads(self.vault_path.read_bytes())
            if not isinstance(raw, dict):
                raise ValueError('invalid auth vault')
            vault = _default_vault()
            if isinstance(raw.get('userHandle'), str) and raw['userHandle']:
                vault['userHandle'] = raw['userHandle']
            if isinstance(raw.get('passkeys'), list):
                vault['passkeys'] = raw['passkeys'][:MAX_PASSKEYS]
            totp = raw.get('totp')
            if isinstance(totp, dict):
                vault['totp'] = {
                    'enabled': bool(totp.get('enabled')) and bool(totp.get('secret')),
                    'secret': str(totp.get('secret') or ''),
                    'enabledAt': totp.get('enabledAt'),
                    'lastStep': totp.get('lastStep'),
                    'recoveryHashes': list(totp.get('recoveryHashes') or []),
                }
            policy = raw.get('policy')
            if isinstance(policy, dict):
                vault['policy'] = {
                    'passwordDisabled': bool(policy.get('passwordDisabled')) and bool(vault['passkeys']),
                }
        except Exception:
            if not reset:
                raise
            vault = _default_vault()

        if reset:
            vault['policy']['passwordDisabled'] = False
            vault['totp'] = {
                'enabled': False,
                'secret': '',
                'enabledAt': None,
                'lastStep': None,
                'recoveryHashes': [],
            }
            self.vault = vault
            self._save_locked()
            return vault
        return vault

    def _save_locked(self):
        self.state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        sources.check(self.state_dir, True)
        tmp = self.state_dir / 'auth_vault.tmp'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as fh:
                json.dump(self.vault, fh, allow_nan=False, separators=(',', ':'))
                fh.flush()
                os.fsync(fh.fileno())
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        tmp.replace(self.vault_path)

    def _prune_map(self, store: dict, now: float, limit: int = MAX_PENDING_CHALLENGES):
        expired = [k for k, v in store.items() if v['expires'] <= now]
        for k in expired:
            del store[k]
        while len(store) >= limit:
            del store[next(iter(store))]

    # ---- Public metadata (unauthenticated, boolean-only, zero leak) ----

    def public_meta(self) -> dict:
        with self.lock:
            has_pk = len(self.vault['passkeys']) > 0
            pw_disabled = bool(self.vault['policy'].get('passwordDisabled')) and has_pk
            totp_on = bool(self.vault['totp'].get('enabled'))
            return {
                'passkeyEnabled': has_pk,
                'passwordEnabled': not pw_disabled,
                'totpEnabled': totp_on,
            }

    def password_disabled(self) -> bool:
        with self.lock:
            return bool(self.vault['policy'].get('passwordDisabled')) and len(self.vault['passkeys']) > 0

    def totp_enabled(self) -> bool:
        with self.lock:
            return bool(self.vault['totp'].get('enabled'))

    # ---- Authenticated management overview (sanitized) ----

    def _overview_locked(self) -> dict:
        pks = []
        for item in self.vault['passkeys']:
            alg = item.get('alg')
            pks.append({
                'id': item['id'],
                'name': item.get('name', '通行密钥'),
                'alg': alg,
                'algLabel': ALG_LABELS.get(alg, str(alg)),
                'transports': list(item.get('transports') or []),
                'createdAt': item.get('createdAt'),
                'lastUsedAt': item.get('lastUsedAt'),
            })
        totp = self.vault['totp']
        has_pk = len(pks) > 0
        pw_disabled = bool(self.vault['policy'].get('passwordDisabled')) and has_pk
        return {
            'passkeys': pks,
            'totp': {
                'enabled': bool(totp.get('enabled')),
                'enabledAt': totp.get('enabledAt'),
                'recoveryRemaining': len(totp.get('recoveryHashes') or []) if totp.get('enabled') else 0,
            },
            'policy': {
                'passwordDisabled': pw_disabled,
                'canDisablePassword': has_pk,
            },
        }

    def overview(self) -> dict:
        with self.lock:
            return self._overview_locked()

    # ---- WebAuthn Passkey Registration (authenticated) ----

    def begin_passkey_registration(self, *, origin: str, rp_id: str) -> dict:
        if not origin or not rp_id:
            raise AuthError('无法确定当前站点域名')
        now = time.monotonic()
        challenge = b64u_encode(secrets.token_bytes(32))
        with self.lock:
            if len(self.vault['passkeys']) >= MAX_PASSKEYS:
                raise AuthError(f'最多可注册 {MAX_PASSKEYS} 把通行密钥', status=409)
            self._prune_map(self._reg_challenges, now)
            self._reg_challenges[challenge] = {
                'expires': now + CHALLENGE_TTL,
                'origin': origin,
                'rpId': rp_id,
            }
            exclude = []
            for item in self.vault['passkeys']:
                entry = {'type': 'public-key', 'id': item['credentialId']}
                if item.get('transports'):
                    entry['transports'] = list(item['transports'])
                exclude.append(entry)
            user_handle = self.vault['userHandle']
        return {
            'challenge': challenge,
            'rp': {'id': rp_id, 'name': 'Mantispa'},
            'user': {
                'id': user_handle,
                'name': 'admin',
                'displayName': 'Mantispa Admin',
            },
            'pubKeyCredParams': [
                {'type': 'public-key', 'alg': ALG_ES256},
                {'type': 'public-key', 'alg': ALG_RS256},
            ],
            'timeout': int(CHALLENGE_TTL * 1000),
            'attestation': 'none',
            'authenticatorSelection': {
                'residentKey': 'preferred',
                'requireResidentKey': False,
                'userVerification': 'preferred',
            },
            'excludeCredentials': exclude,
        }

    def finish_passkey_registration(self, body: dict, *, origin: str, rp_id: str) -> dict:
        if not isinstance(body, dict):
            raise AuthError('注册请求格式无效')
        cred = body.get('credential')
        if not isinstance(cred, dict) or cred.get('type') != 'public-key':
            raise AuthError('通行密钥凭据格式无效')
        resp = cred.get('response')
        if not isinstance(resp, dict):
            raise AuthError('通行密钥响应缺少 response')

        client_data_bytes = b64u_decode(resp.get('clientDataJSON', ''))
        attestation_bytes = b64u_decode(resp.get('attestationObject', ''))
        try:
            client_data = json.loads(client_data_bytes.decode('utf-8'))
        except Exception as exc:
            raise AuthError('clientDataJSON 解析失败') from exc
        if not isinstance(client_data, dict):
            raise AuthError('clientDataJSON 格式无效')
        if client_data.get('type') != 'webauthn.create':
            raise AuthError('clientDataJSON.type 必须为 webauthn.create')

        chal = client_data.get('challenge')
        if not isinstance(chal, str) or not chal:
            raise AuthError('缺少注册 challenge')

        now_mono = time.monotonic()
        with self.lock:
            self._prune_map(self._reg_challenges, now_mono)
            pending = self._pop_challenge_locked(self._reg_challenges, chal)
        if pending is None or pending['expires'] <= now_mono:
            raise AuthError('注册挑战已过期或已使用，请重试', status=400)

        if client_data.get('origin') != origin or pending['origin'] != origin:
            raise AuthError('Origin 校验失败')
        if client_data.get('crossOrigin') is True:
            raise AuthError('禁止跨源注册通行密钥')

        att_obj = decode_cbor(attestation_bytes)
        if not isinstance(att_obj, dict) or not isinstance(att_obj.get('authData'), bytes):
            raise AuthError('attestationObject 无效')
        auth_info = parse_auth_data(att_obj['authData'], expect_attested=True)

        expected_rp_hash = hashlib.sha256(rp_id.encode('ascii')).digest()
        if not secrets.compare_digest(auth_info['rpIdHash'], expected_rp_hash) or pending['rpId'] != rp_id:
            raise AuthError('rpIdHash 校验失败')
        if not auth_info['up']:
            raise AuthError('用户存在确认 (UP) 标志未置位')

        cred_id_b64u = b64u_encode(auth_info['credentialId'])
        supplied_id = cred.get('rawId') or cred.get('id')
        if isinstance(supplied_id, str) and supplied_id and not secrets.compare_digest(supplied_id, cred_id_b64u):
            raise AuthError('凭据 ID 与 authenticatorData 不一致')

        key_info = parse_cose_key(auth_info['coseKey'])
        raw_transports = resp.get('transports') if isinstance(resp.get('transports'), list) else []
        transports = [t for t in raw_transports if isinstance(t, str) and t in ALLOWED_TRANSPORTS][:6]

        with self.lock:
            if len(self.vault['passkeys']) >= MAX_PASSKEYS:
                raise AuthError(f'最多可注册 {MAX_PASSKEYS} 把通行密钥', status=409)
            for existing in self.vault['passkeys']:
                if secrets.compare_digest(existing['credentialId'], cred_id_b64u):
                    raise AuthError('该通行密钥已注册', status=409)
            pk_id = 'pk_' + secrets.token_hex(8)
            default_name = f'通行密钥 #{len(self.vault["passkeys"]) + 1}'
            record = {
                'id': pk_id,
                'credentialId': cred_id_b64u,
                'name': _clean_name(body.get('name'), default_name),
                'alg': key_info['alg'],
                'coseKey': b64u_encode(auth_info['coseKeyBytes']),
                'publicKey': key_info['publicKey'],
                'publicKeyPem': key_info['publicKeyPem'],
                'signCount': auth_info['signCount'],
                'transports': transports,
                'createdAt': int(time.time()),
                'lastUsedAt': None,
            }
            self.vault['passkeys'].append(record)
            try:
                self._save_locked()
            except Exception:
                self.vault['passkeys'].pop()
                raise
            res = self._overview_locked()
            res['added'] = pk_id
            return res

    # ---- WebAuthn Passkey Login (unauthenticated) ----

    def begin_passkey_login(self, *, origin: str, rp_id: str) -> dict:
        if not origin or not rp_id:
            raise AuthError('无法确定当前站点域名')
        now = time.monotonic()
        challenge = b64u_encode(secrets.token_bytes(32))
        with self.lock:
            if not self.vault['passkeys']:
                raise AuthError('尚未启用通行密钥登录', status=400)
            self._prune_map(self._login_challenges, now)
            self._login_challenges[challenge] = {
                'expires': now + CHALLENGE_TTL,
                'origin': origin,
                'rpId': rp_id,
            }
            allow = []
            for item in self.vault['passkeys']:
                entry = {'type': 'public-key', 'id': item['credentialId']}
                if item.get('transports'):
                    entry['transports'] = list(item['transports'])
                allow.append(entry)
        return {
            'challenge': challenge,
            'rpId': rp_id,
            'timeout': int(CHALLENGE_TTL * 1000),
            'userVerification': 'preferred',
            'allowCredentials': allow,
        }

    def finish_passkey_login(self, body: dict, *, origin: str, rp_id: str) -> dict:
        if not isinstance(body, dict):
            raise AuthError('认证请求格式无效', status=401)
        cred = body.get('credential') if isinstance(body.get('credential'), dict) else body
        if not isinstance(cred, dict) or cred.get('type') != 'public-key':
            raise AuthError('通行密钥凭据格式无效', status=401)
        resp = cred.get('response')
        if not isinstance(resp, dict):
            raise AuthError('通行密钥响应无效', status=401)

        cred_id = cred.get('rawId') or cred.get('id')
        if not isinstance(cred_id, str) or not cred_id:
            raise AuthError('缺少凭据 ID', status=401)
        # Validate base64url encoding of credential id
        b64u_decode(cred_id)

        client_data_bytes = b64u_decode(resp.get('clientDataJSON', ''))
        auth_data_bytes = b64u_decode(resp.get('authenticatorData', ''))
        sig_bytes = b64u_decode(resp.get('signature', ''))

        try:
            client_data = json.loads(client_data_bytes.decode('utf-8'))
        except Exception as exc:
            raise AuthError('clientDataJSON 无效', status=401) from exc
        if not isinstance(client_data, dict):
            raise AuthError('clientDataJSON 无效', status=401)
        if client_data.get('type') != 'webauthn.get':
            raise AuthError('clientDataJSON.type 必须为 webauthn.get', status=401)

        chal = client_data.get('challenge')
        if not isinstance(chal, str) or not chal:
            raise AuthError('缺少登录 challenge', status=401)

        now_mono = time.monotonic()
        with self.lock:
            self._prune_map(self._login_challenges, now_mono)
            pending = self._pop_challenge_locked(self._login_challenges, chal)
        if pending is None or pending['expires'] <= now_mono:
            raise AuthError('登录挑战已过期或已使用，请重试', status=401)

        if client_data.get('origin') != origin or pending['origin'] != origin:
            raise AuthError('Origin 校验失败', status=401)
        if client_data.get('crossOrigin') is True:
            raise AuthError('禁止跨源登录', status=401)

        auth_info = parse_auth_data(auth_data_bytes, expect_attested=False)
        expected_rp_hash = hashlib.sha256(rp_id.encode('ascii')).digest()
        if not secrets.compare_digest(auth_info['rpIdHash'], expected_rp_hash) or pending['rpId'] != rp_id:
            raise AuthError('rpIdHash 校验失败', status=401)
        if not auth_info['up']:
            raise AuthError('用户存在确认 (UP) 标志未置位', status=401)

        signed_data = auth_data_bytes + hashlib.sha256(client_data_bytes).digest()

        with self.lock:
            matched_idx = -1
            for idx, item in enumerate(self.vault['passkeys']):
                if secrets.compare_digest(item['credentialId'], cred_id):
                    matched_idx = idx
            if matched_idx < 0:
                raise AuthError('未找到匹配的通行密钥', status=401)

            entry = self.vault['passkeys'][matched_idx]
            if not verify_stored_key_signature(entry, signed_data, sig_bytes):
                raise AuthError('通行密钥签名验证失败', status=401)

            stored_count = int(entry.get('signCount') or 0)
            new_count = int(auth_info['signCount'])
            # Allow signCount == 0 when stored == 0 (Bitwarden Passkey & iCloud Keychain),
            # while strictly rejecting counter rollback / clone when counter was > 0.
            if stored_count > 0 and new_count <= stored_count:
                raise AuthError('通行密钥计数器异常，疑似克隆凭据', status=401)

            old_count = entry.get('signCount')
            old_used = entry.get('lastUsedAt')
            if new_count > stored_count:
                entry['signCount'] = new_count
            entry['lastUsedAt'] = int(time.time())
            try:
                self._save_locked()
            except OSError:
                entry['signCount'] = old_count
                entry['lastUsedAt'] = old_used
            return {'ok': True, 'passkeyId': entry['id']}

    def _pop_challenge_locked(self, store: dict, supplied: str):
        matched_key = None
        for key in list(store.keys()):
            if secrets.compare_digest(key, supplied):
                matched_key = key
        if matched_key is None:
            return None
        return store.pop(matched_key)

    # ---- Passkey removal & auth policy (authenticated) ----

    def remove_passkey(self, body: dict) -> dict:
        if not isinstance(body, dict) or body.get('confirm') is not True:
            raise AuthError('请确认删除通行密钥')
        pk_id = body.get('id')
        if not isinstance(pk_id, str) or not pk_id:
            raise AuthError('缺少通行密钥 ID')
        with self.lock:
            idx = next((i for i, item in enumerate(self.vault['passkeys']) if item['id'] == pk_id), -1)
            if idx < 0:
                raise AuthError('未找到该通行密钥', status=404)
            if self.vault['policy'].get('passwordDisabled') and len(self.vault['passkeys']) <= 1:
                raise AuthError('当前已开启仅通行密钥登录，请先恢复密码登录或注册备用密钥后再删除最后一把密钥', status=409)
            removed = self.vault['passkeys'].pop(idx)
            try:
                self._save_locked()
            except Exception:
                self.vault['passkeys'].insert(idx, removed)
                raise
            return self._overview_locked()

    def update_policy(self, body: dict) -> dict:
        if not isinstance(body, dict) or not isinstance(body.get('passwordDisabled'), bool):
            raise AuthError('无效的认证策略参数')
        disable_pw = body['passwordDisabled']
        with self.lock:
            if disable_pw and not self.vault['passkeys']:
                raise AuthError('请先至少注册一把通行密钥，再关闭密码登录', status=400)
            old_val = self.vault['policy'].get('passwordDisabled', False)
            self.vault['policy']['passwordDisabled'] = disable_pw
            try:
                self._save_locked()
            except Exception:
                self.vault['policy']['passwordDisabled'] = old_val
                raise
            return self._overview_locked()

    # ---- TOTP Setup / Confirm / Disable (authenticated) ----

    def begin_totp_setup(self) -> dict:
        secret = generate_totp_secret()
        now = time.monotonic()
        with self.lock:
            if self.vault['totp'].get('enabled'):
                raise AuthError('验证器 2FA 已启用，请先关闭后再重新配置', status=409)
            self._totp_setup = {'secret': secret, 'expires': now + TOTP_SETUP_TTL}
        return {
            'secret': secret,
            'otpauthUri': totp_uri(secret),
            'issuer': 'Mantispa',
            'account': 'admin',
            'digits': 6,
            'period': 30,
        }

    def confirm_totp_setup(self, body: dict, *, now=None) -> dict:
        if not isinstance(body, dict):
            raise AuthError('请求参数无效')
        code = body.get('code', '')
        now_mono = time.monotonic()
        with self.lock:
            if self.vault['totp'].get('enabled'):
                raise AuthError('验证器 2FA 已启用', status=409)
            pending = self._totp_setup
            if not pending or pending['expires'] <= now_mono:
                self._totp_setup = None
                raise AuthError('配置已过期，请重新生成二维码与密钥', status=400)
            step = verify_totp_code(pending['secret'], code, now=now)
            if step is None:
                raise AuthError('6 位动态码不正确，请检查设备时间后重试', status=400)
            recovery_codes, recovery_hashes = _generate_recovery_codes()
            old_totp = dict(self.vault['totp'])
            self.vault['totp'] = {
                'enabled': True,
                'secret': pending['secret'],
                'enabledAt': int(time.time() if now is None else now),
                'lastStep': step,
                'recoveryHashes': recovery_hashes,
            }
            try:
                self._save_locked()
            except Exception:
                self.vault['totp'] = old_totp
                raise
            self._totp_setup = None
            res = self._overview_locked()
            res['recoveryCodes'] = recovery_codes
            return res

    def disable_totp(self, body: dict, *, password_ok: bool = False, now=None) -> dict:
        if not isinstance(body, dict):
            raise AuthError('请求参数无效')
        code = body.get('code')
        with self.lock:
            totp = self.vault['totp']
            if not totp.get('enabled'):
                raise AuthError('验证器 2FA 尚未启用', status=400)
            verified = bool(password_ok)
            if not verified and isinstance(code, str) and code.strip():
                step = verify_totp_code(totp['secret'], code, now=now, last_step=totp.get('lastStep'))
                if step is not None:
                    verified = True
                elif _match_recovery_code(totp.get('recoveryHashes') or [], code) >= 0:
                    verified = True
            if not verified:
                raise AuthError('当前密码或动态码验证失败', status=401)
            old_totp = dict(totp)
            self.vault['totp'] = {
                'enabled': False,
                'secret': '',
                'enabledAt': None,
                'lastStep': None,
                'recoveryHashes': [],
            }
            try:
                self._save_locked()
            except Exception:
                self.vault['totp'] = old_totp
                raise
            self._pending_totp.clear()
            return self._overview_locked()

    # ---- Password + TOTP second-factor login flow ----

    def issue_pending_totp_challenge(self) -> str:
        now = time.monotonic()
        token = secrets.token_urlsafe(32)
        with self.lock:
            self._prune_map(self._pending_totp, now)
            self._pending_totp[token] = {
                'expires': now + PENDING_TOTP_TTL,
                'attempts': 0,
            }
        return token

    def verify_login_totp(self, body: dict, *, now=None) -> dict:
        if not isinstance(body, dict):
            raise AuthError('验证请求格式无效', status=401)
        chal = body.get('challenge')
        code = body.get('code')
        if not isinstance(chal, str) or not chal or not isinstance(code, str) or not code.strip():
            raise AuthError('请输入 6 位动态码或恢复码', status=400)
        now_mono = time.monotonic()
        with self.lock:
            self._prune_map(self._pending_totp, now_mono)
            matched_key = None
            for k in list(self._pending_totp.keys()):
                if secrets.compare_digest(k, chal):
                    matched_key = k
            if matched_key is None:
                raise AuthError('登录验证已过期，请重新输入密码', status=401)
            entry = self._pending_totp[matched_key]
            if entry['expires'] <= now_mono:
                self._pending_totp.pop(matched_key, None)
                raise AuthError('登录验证已过期，请重新输入密码', status=401)

            totp = self.vault['totp']
            if not totp.get('enabled') or not totp.get('secret'):
                self._pending_totp.pop(matched_key, None)
                raise AuthError('验证器 2FA 未启用', status=401)

            step = verify_totp_code(totp['secret'], code, now=now, last_step=totp.get('lastStep'))
            if step is not None:
                old_step = totp.get('lastStep')
                totp['lastStep'] = step
                try:
                    self._save_locked()
                except OSError:
                    totp['lastStep'] = old_step
                    raise AuthError('保存验证状态失败', status=503)
                self._pending_totp.pop(matched_key, None)
                return {
                    'ok': True,
                    'usedRecoveryCode': False,
                    'recoveryRemaining': len(totp.get('recoveryHashes') or []),
                }

            rec_idx = _match_recovery_code(totp.get('recoveryHashes') or [], code)
            if rec_idx >= 0:
                removed = totp['recoveryHashes'].pop(rec_idx)
                try:
                    self._save_locked()
                except OSError:
                    totp['recoveryHashes'].insert(rec_idx, removed)
                    raise AuthError('保存恢复码状态失败', status=503)
                self._pending_totp.pop(matched_key, None)
                return {
                    'ok': True,
                    'usedRecoveryCode': True,
                    'recoveryRemaining': len(totp['recoveryHashes']),
                }

            entry['attempts'] += 1
            if entry['attempts'] >= PENDING_TOTP_MAX_ATTEMPTS:
                self._pending_totp.pop(matched_key, None)
                raise AuthError('验证码错误次数过多，请重新输入密码', status=401)
            raise AuthError('动态码或恢复码错误', status=401)
