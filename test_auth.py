"""Comprehensive offline unit & HTTP integration tests for Passkey (ES256/RS256),
RFC 6238 TOTP, recovery codes, HSTS, per-IP brute-force rate limiting, and auth_vault.json.
"""
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import access
import auth
import enrollment
import monitor
import server
import sources

ROOT = Path(__file__).resolve().parent


# ---------------------------------------------------------------------------
# Minimal CBOR encoder for test fixtures (builds authentic WebAuthn payloads)
# ---------------------------------------------------------------------------

def _cbor_head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 256:
        return bytes([(major << 5) | 24, n])
    if n < 65536:
        return bytes([(major << 5) | 25]) + struct.pack('>H', n)
    return bytes([(major << 5) | 26]) + struct.pack('>I', n)


def cbor_encode(obj) -> bytes:
    if isinstance(obj, bool):
        return b'\xf5' if obj else b'\xf4'
    if isinstance(obj, int):
        if obj >= 0:
            return _cbor_head(0, obj)
        return _cbor_head(1, -1 - obj)
    if isinstance(obj, bytes):
        return _cbor_head(2, len(obj)) + obj
    if isinstance(obj, str):
        raw = obj.encode('utf-8')
        return _cbor_head(3, len(raw)) + raw
    if isinstance(obj, list):
        return _cbor_head(4, len(obj)) + b''.join(cbor_encode(x) for x in obj)
    if isinstance(obj, dict):
        return _cbor_head(5, len(obj)) + b''.join(cbor_encode(k) + cbor_encode(v) for k, v in obj.items())
    raise TypeError(type(obj))


# ---------------------------------------------------------------------------
# Real OpenSSL keypair + signature helpers (strictly isolated in temp dir)
# ---------------------------------------------------------------------------

def _openssl_es256_key(tmpdir: Path):
    priv = tmpdir / 'es256.key'
    subprocess.run(
        ['openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', str(priv)],
        check=True, capture_output=True,
    )
    txt = subprocess.check_output(['openssl', 'ec', '-in', str(priv), '-text', '-noout'], text=True, stderr=subprocess.DEVNULL)
    pub_hex = []
    in_pub = False
    for line in txt.splitlines():
        if line.strip().startswith('pub:'):
            in_pub = True
            continue
        if in_pub:
            if line.startswith(' ') and ':' in line:
                pub_hex.extend(x for x in line.strip().split(':') if x)
            else:
                break
    pub_bytes = bytes(int(h, 16) for h in pub_hex)
    assert len(pub_bytes) == 65 and pub_bytes[0] == 0x04
    x, y = pub_bytes[1:33], pub_bytes[33:65]
    cose = {1: 2, 3: auth.ALG_ES256, -1: 1, -2: x, -3: y}
    return priv, cose


def _openssl_rs256_key(tmpdir: Path):
    priv = tmpdir / 'rs256.key'
    subprocess.run(
        ['openssl', 'genrsa', '-out', str(priv), '2048'],
        check=True, capture_output=True,
    )
    txt = subprocess.check_output(['openssl', 'rsa', '-in', str(priv), '-text', '-noout'], text=True, stderr=subprocess.DEVNULL)
    mod_hex = []
    in_mod = False
    exp_int = 65537
    for line in txt.splitlines():
        s = line.strip()
        if s.startswith('modulus:'):
            in_mod = True
            continue
        if in_mod:
            if line.startswith(' ') and ':' in line:
                mod_hex.extend(x for x in s.split(':') if x)
            else:
                in_mod = False
        if s.startswith('publicExponent:'):
            exp_int = int(s.split()[1])
    n_bytes = bytes(int(h, 16) for h in mod_hex)
    while len(n_bytes) > 256 and n_bytes[0] == 0:
        n_bytes = n_bytes[1:]
    e_bytes = exp_int.to_bytes((exp_int.bit_length() + 7) // 8, 'big')
    cose = {1: 3, 3: auth.ALG_RS256, -1: n_bytes, -2: e_bytes}
    return priv, cose


def _openssl_sign_sha256(priv_path: Path, data: bytes) -> bytes:
    proc = subprocess.run(
        ['openssl', 'dgst', '-sha256', '-sign', str(priv_path)],
        input=data, check=True, capture_output=True,
    )
    return proc.stdout


def build_registration_credential(*, challenge: str, origin: str, rp_id: str,
                                  cred_id: bytes, cose_key: dict,
                                  sign_count: int = 0, flags: int = 0x45,
                                  cd_type: str = 'webauthn.create'):
    client_data = json.dumps({
        'type': cd_type,
        'challenge': challenge,
        'origin': origin,
        'crossOrigin': False,
    }).encode('utf-8')
    rp_hash = hashlib.sha256(rp_id.encode('ascii')).digest()
    aaguid = b'\x00' * 16
    cose_bytes = cbor_encode(cose_key)
    auth_data = rp_hash + bytes([flags]) + struct.pack('>I', sign_count) + aaguid + struct.pack('>H', len(cred_id)) + cred_id + cose_bytes
    att_obj = cbor_encode({'fmt': 'none', 'attStmt': {}, 'authData': auth_data})
    cid_b64 = auth.b64u_encode(cred_id)
    return {
        'id': cid_b64,
        'rawId': cid_b64,
        'type': 'public-key',
        'response': {
            'clientDataJSON': auth.b64u_encode(client_data),
            'attestationObject': auth.b64u_encode(att_obj),
            'transports': ['internal', 'hybrid'],
        },
    }


def build_assertion_credential(*, challenge: str, origin: str, rp_id: str,
                               cred_id: bytes, priv_path: Path,
                               sign_count: int = 0, flags: int = 0x05,
                               cd_type: str = 'webauthn.get',
                               tamper_sig: bool = False):
    client_data = json.dumps({
        'type': cd_type,
        'challenge': challenge,
        'origin': origin,
        'crossOrigin': False,
    }).encode('utf-8')
    rp_hash = hashlib.sha256(rp_id.encode('ascii')).digest()
    auth_data = rp_hash + bytes([flags]) + struct.pack('>I', sign_count)
    signed_data = auth_data + hashlib.sha256(client_data).digest()
    sig = _openssl_sign_sha256(priv_path, signed_data)
    if tamper_sig:
        sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
    cid_b64 = auth.b64u_encode(cred_id)
    return {
        'id': cid_b64,
        'rawId': cid_b64,
        'type': 'public-key',
        'response': {
            'clientDataJSON': auth.b64u_encode(client_data),
            'authenticatorData': auth.b64u_encode(auth_data),
            'signature': auth.b64u_encode(sig),
            'userHandle': None,
        },
    }


class CryptoAndTotpUnitTests(unittest.TestCase):
    def test_rfc6238_sha1_test_vectors(self):
        # RFC 6238 Appendix B SHA-1 test seed: ASCII "12345678901234567890"
        secret_b32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
        vectors = [
            (59, '94287082', '287082'),
            (1111111109, '07081804', '081804'),
            (1111111111, '14050471', '050471'),
            (1234567890, '89005924', '005924'),
            (2000000000, '69279037', '279037'),
            (20000000000, '65353130', '353130'),
        ]
        for ts, exp8, exp6 in vectors:
            step = ts // 30
            self.assertEqual(auth.totp_code(secret_b32, step, digits=8), exp8)
            self.assertEqual(auth.totp_code(secret_b32, step, digits=6), exp6)

    def test_totp_window_and_replay_rejection(self):
        secret_b32 = auth.generate_totp_secret()
        self.assertEqual(len(secret_b32), 32)
        base_ts = 1735200000
        step = base_ts // 30
        c_prev = auth.totp_code(secret_b32, step - 1)
        c_now = auth.totp_code(secret_b32, step)
        c_next = auth.totp_code(secret_b32, step + 1)
        c_old = auth.totp_code(secret_b32, step - 2)
        c_far = auth.totp_code(secret_b32, step + 2)

        self.assertEqual(auth.verify_totp_code(secret_b32, c_prev, now=base_ts), step - 1)
        self.assertEqual(auth.verify_totp_code(secret_b32, c_now, now=base_ts), step)
        self.assertEqual(auth.verify_totp_code(secret_b32, c_next, now=base_ts), step + 1)
        self.assertIsNone(auth.verify_totp_code(secret_b32, c_old, now=base_ts))
        self.assertIsNone(auth.verify_totp_code(secret_b32, c_far, now=base_ts))
        # Replay protection: reusing step or earlier step rejected
        self.assertIsNone(auth.verify_totp_code(secret_b32, c_now, now=base_ts, last_step=step))
        self.assertIsNone(auth.verify_totp_code(secret_b32, c_prev, now=base_ts, last_step=step))
        self.assertEqual(auth.verify_totp_code(secret_b32, c_next, now=base_ts, last_step=step), step + 1)

    @unittest.skipUnless(shutil.which('openssl'), 'openssl CLI required for cross-verification test')
    def test_openssl_es256_and_rs256_verification_and_spki_pem(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            msg = b'mantispa-webauthn-test-payload-v1.5.0'

            # ES256 P-256
            ec_priv, ec_cose = _openssl_es256_key(root)
            ec_info = auth.parse_cose_key(ec_cose)
            ec_sig = _openssl_sign_sha256(ec_priv, msg)
            self.assertTrue(auth.verify_stored_key_signature(ec_info, msg, ec_sig))
            self.assertFalse(auth.verify_stored_key_signature(ec_info, msg + b'x', ec_sig))
            # Validate exported SPKI PEM with OpenSSL
            pem_path = root / 'ec.pub'
            pem_path.write_text(ec_info['publicKeyPem'], encoding='utf-8')
            subprocess.run(['openssl', 'pkey', '-pubin', '-in', str(pem_path), '-noout'], check=True, capture_output=True)

            # RS256 2048-bit
            rsa_priv, rsa_cose = _openssl_rs256_key(root)
            rsa_info = auth.parse_cose_key(rsa_cose)
            rsa_sig = _openssl_sign_sha256(rsa_priv, msg)
            self.assertTrue(auth.verify_stored_key_signature(rsa_info, msg, rsa_sig))
            self.assertFalse(auth.verify_stored_key_signature(rsa_info, msg + b'x', rsa_sig))
            rsa_pem = root / 'rsa.pub'
            rsa_pem.write_text(rsa_info['publicKeyPem'], encoding='utf-8')
            subprocess.run(['openssl', 'pkey', '-pubin', '-in', str(rsa_pem), '-noout'], check=True, capture_output=True)


class AuthHttpIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.private = self.root / 'private'
        self.state = self.root / 'state'
        self.private.mkdir(mode=0o700)
        self.state.mkdir(mode=0o700)
        self.password = secrets.token_urlsafe(24).encode('ascii')
        (self.private / 'password').write_bytes(self.password)
        (self.private / 'password').chmod(0o600)

        for target, val in [
            ('sources.CONFIG', self.private),
            ('access.CONFIG', self.private),
            ('sources.STATE', self.state),
            ('monitor.STATE', self.state),
        ]:
            p = patch(target, val)
            p.start()
            self.addCleanup(p.stop)

    def _start_server(self, handler_cls=server.Handler):
        httpd = server.Server(('127.0.0.1', 0), handler_cls)
        self.addCleanup(httpd.server_close)
        httpd.gate = access.Access()
        httpd.monitor = monitor.Monitor('test')
        self.addCleanup(httpd.monitor.close)
        httpd.auth = auth.AuthManager(state_dir=self.state)
        worker = threading.Thread(target=httpd.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        self.addCleanup(httpd.shutdown)
        return httpd

    def _req(self, port, method, path, *, body=None, headers=None, content_type=None, origin=None):
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        hdrs = {'Host': f'127.0.0.1:{port}'}
        if origin is not None:
            hdrs['Origin'] = origin
        elif method == 'POST':
            hdrs['Origin'] = f'http://127.0.0.1:{port}'
        if content_type:
            hdrs['Content-Type'] = content_type
        if headers:
            hdrs.update(headers)
        if isinstance(body, dict):
            raw = json.dumps(body).encode('utf-8')
            hdrs.setdefault('Content-Type', 'application/json')
        elif isinstance(body, str):
            raw = body.encode('utf-8')
        else:
            raw = body
        conn.request(method, path, body=raw, headers=hdrs)
        res = conn.getresponse()
        data = res.read()
        conn.close()
        return res, data

    def _login_cookie(self, port):
        res, _ = self._req(port, 'POST', '/gate/login', body=self.password, content_type='text/plain')
        self.assertEqual(res.status, 200)
        cookie = res.getheader('Set-Cookie').split(';')[0]
        return {'Cookie': cookie}

    @unittest.skipUnless(shutil.which('openssl'), 'openssl CLI required')
    def test_passkey_es256_rs256_lifecycle_security_signcount_policy_and_restart(self):
        httpd = self._start_server()
        port = httpd.server_port
        origin = f'http://127.0.0.1:{port}'
        rp_id = '127.0.0.1'

        # Initially no auth_vault.json exists (backwards compatible)
        vault_path = self.state / 'auth_vault.json'
        self.assertFalse(vault_path.exists())
        res, body = self._req(port, 'GET', '/gate/auth/meta')
        self.assertEqual(res.status, 200)
        self.assertIn('no-store', res.getheader('Cache-Control'))
        self.assertIsNone(res.getheader('Strict-Transport-Security'))
        self.assertEqual(json.loads(body), {'passkeyEnabled': False, 'passwordEnabled': True, 'totpEnabled': False})

        # Unauthenticated management endpoints must reject with 401
        res, _ = self._req(port, 'GET', '/gate/auth')
        self.assertEqual(res.status, 401)
        res, _ = self._req(port, 'POST', '/gate/auth/passkey/register/options', body={})
        self.assertEqual(res.status, 401)

        # Cross-origin POST rejected with 403
        res, _ = self._req(port, 'POST', '/gate/auth/passkey/login/options', body={}, origin='https://evil.example.com')
        self.assertEqual(res.status, 403)

        cookie_hdr = self._login_cookie(port)

        # Cannot disable password with 0 passkeys
        res, _ = self._req(port, 'POST', '/gate/auth/policy', body={'passwordDisabled': True}, headers=cookie_hdr)
        self.assertEqual(res.status, 400)

        # 1. Register ES256 passkey (Bitwarden style: signCount = 0)
        ec_priv, ec_cose = _openssl_es256_key(self.root)
        ec_cid = secrets.token_bytes(32)
        res, body = self._req(port, 'POST', '/gate/auth/passkey/register/options', body={}, headers=cookie_hdr)
        self.assertEqual(res.status, 200)
        reg_opts = json.loads(body)

        # Bad origin on register must be rejected AND challenge consumed
        bad_cred = build_registration_credential(
            challenge=reg_opts['challenge'], origin='https://evil.example.com', rp_id=rp_id,
            cred_id=ec_cid, cose_key=ec_cose, sign_count=0,
        )
        res, _ = self._req(port, 'POST', '/gate/auth/passkey/register/verify',
                           body={'name': 'Evil', 'credential': bad_cred}, headers=cookie_hdr)
        self.assertEqual(res.status, 400)

        # Fresh options -> valid ES256 registration
        res, body = self._req(port, 'POST', '/gate/auth/passkey/register/options', body={}, headers=cookie_hdr)
        reg_opts = json.loads(body)
        good_ec = build_registration_credential(
            challenge=reg_opts['challenge'], origin=origin, rp_id=rp_id,
            cred_id=ec_cid, cose_key=ec_cose, sign_count=0,
        )
        res, body = self._req(port, 'POST', '/gate/auth/passkey/register/verify',
                           body={'name': 'Bitwarden Mac', 'credential': good_ec}, headers=cookie_hdr)
        self.assertEqual(res.status, 200)
        reg_data = json.loads(body)
        ec_pk_id = reg_data['added']
        self.assertEqual(len(reg_data['passkeys']), 1)
        self.assertEqual(reg_data['passkeys'][0]['algLabel'], 'ES256')

        # Verify state/auth_vault.json exists with strict 0600 permissions
        self.assertTrue(vault_path.exists())
        self.assertEqual(stat.S_IMODE(vault_path.stat().st_mode), 0o600)

        # 2. Register RS256 passkey (hardware key style: signCount = 5)
        rsa_priv, rsa_cose = _openssl_rs256_key(self.root)
        rsa_cid = secrets.token_bytes(32)
        res, body = self._req(port, 'POST', '/gate/auth/passkey/register/options', body={}, headers=cookie_hdr)
        reg_opts2 = json.loads(body)
        good_rsa = build_registration_credential(
            challenge=reg_opts2['challenge'], origin=origin, rp_id=rp_id,
            cred_id=rsa_cid, cose_key=rsa_cose, sign_count=5,
        )
        res, body = self._req(port, 'POST', '/gate/auth/passkey/register/verify',
                           body={'name': 'YubiKey RSA', 'credential': good_rsa}, headers=cookie_hdr)
        self.assertEqual(res.status, 200)
        rsa_pk_id = json.loads(body)['added']

        # Public meta reveals ONLY booleans, never credential IDs or device names
        res, meta_raw = self._req(port, 'GET', '/gate/auth/meta')
        self.assertEqual(json.loads(meta_raw), {'passkeyEnabled': True, 'passwordEnabled': True, 'totpEnabled': False})
        self.assertNotIn(b'Bitwarden', meta_raw)
        self.assertNotIn(auth.b64u_encode(ec_cid).encode(), meta_raw)

        # 3. Passwordless Passkey login with ES256 & signCount=0 (Bitwarden/iCloud) twice!
        for _ in range(2):
            res, body = self._req(port, 'POST', '/gate/auth/passkey/login/options', body={})
            self.assertEqual(res.status, 200)
            login_opts = json.loads(body)
            assertion = build_assertion_credential(
                challenge=login_opts['challenge'], origin=origin, rp_id=rp_id,
                cred_id=ec_cid, priv_path=ec_priv, sign_count=0,
            )
            res, body = self._req(port, 'POST', '/gate/auth/passkey/login/verify', body=assertion)
            self.assertEqual(res.status, 200)
            new_cookie = res.getheader('Set-Cookie').split(';')[0]
            s_res, _ = self._req(port, 'GET', '/gate/status', headers={'Cookie': new_cookie})
            self.assertEqual(s_res.status, 200)

        # Replay of the exact same assertion must fail (challenge already consumed)
        res, _ = self._req(port, 'POST', '/gate/auth/passkey/login/verify', body=assertion)
        self.assertEqual(res.status, 401)

        # Security rejections on Passkey login: wrong origin, wrong rpId, wrong type, UP=0, bad sig
        bad_cases = [
            dict(origin='https://evil.example.com'),
            dict(rp_id='evil.example.com'),
            dict(cd_type='webauthn.create'),
            dict(flags=0x00),
            dict(tamper_sig=True),
        ]
        for kwargs in bad_cases:
            res, body = self._req(port, 'POST', '/gate/auth/passkey/login/options', body={})
            chal = json.loads(body)['challenge']
            params = dict(challenge=chal, origin=origin, rp_id=rp_id, cred_id=ec_cid, priv_path=ec_priv, sign_count=0)
            params.update(kwargs)
            bad_assertion = build_assertion_credential(**params)
            res, _ = self._req(port, 'POST', '/gate/auth/passkey/login/verify', body=bad_assertion)
            self.assertEqual(res.status, 401, f'Expected 401 for {kwargs}')

        # 4. RS256 login + signCount monotonic anti-clone protection
        # Clear any rate limit by authenticating validly first
        res, body = self._req(port, 'POST', '/gate/auth/passkey/login/options', body={})
        chal = json.loads(body)['challenge']
        rsa_ok = build_assertion_credential(
            challenge=chal, origin=origin, rp_id=rp_id, cred_id=rsa_cid, priv_path=rsa_priv, sign_count=6,
        )
        res, _ = self._req(port, 'POST', '/gate/auth/passkey/login/verify', body=rsa_ok)
        self.assertEqual(res.status, 200)

        # Rollback / duplicate signCount (6, 4, 0) must be rejected!
        for bad_count in (6, 4, 0):
            res, body = self._req(port, 'POST', '/gate/auth/passkey/login/options', body={})
            chal = json.loads(body)['challenge']
            rsa_clone = build_assertion_credential(
                challenge=chal, origin=origin, rp_id=rp_id, cred_id=rsa_cid, priv_path=rsa_priv, sign_count=bad_count,
            )
            res, _ = self._req(port, 'POST', '/gate/auth/passkey/login/verify', body=rsa_clone)
            self.assertEqual(res.status, 401, f'signCount={bad_count} should be rejected')

        # 5. Passkey-only mode rejects password login and prevents deleting last passkey
        res, _ = self._req(port, 'POST', '/gate/auth/policy', body={'passwordDisabled': True}, headers=cookie_hdr)
        self.assertEqual(res.status, 200)
        res, _ = self._req(port, 'POST', '/gate/login', body=self.password, content_type='text/plain')
        self.assertEqual(res.status, 403)
        # Remove RSA key (still 1 left -> OK)
        res, _ = self._req(port, 'POST', '/gate/auth/passkey/remove',
                           body={'id': rsa_pk_id, 'confirm': True}, headers=cookie_hdr)
        self.assertEqual(res.status, 200)
        # Removing last key while passwordDisabled=True -> 409 Conflict!
        res, _ = self._req(port, 'POST', '/gate/auth/passkey/remove',
                           body={'id': ec_pk_id, 'confirm': True}, headers=cookie_hdr)
        self.assertEqual(res.status, 409)

        # 6. Restart persistence: new AuthManager loads persisted passkeys & policy
        reloaded = auth.AuthManager(state_dir=self.state)
        self.assertEqual(reloaded.public_meta(), {'passkeyEnabled': True, 'passwordEnabled': False, 'totpEnabled': False})
        self.assertEqual(len(reloaded.overview()['passkeys']), 1)

        # 7. Emergency recovery via MONITOR_AUTH_RESET=1 re-enables password login without losing passkeys
        with patch.dict(os.environ, {'MONITOR_AUTH_RESET': '1'}):
            recovered = auth.AuthManager(state_dir=self.state)
        self.assertEqual(recovered.public_meta(), {'passkeyEnabled': True, 'passwordEnabled': True, 'totpEnabled': False})
        self.assertEqual(len(recovered.overview()['passkeys']), 1)

    def test_totp_setup_login_replay_recovery_code_and_disable(self):
        httpd = self._start_server()
        port = httpd.server_port
        cookie_hdr = self._login_cookie(port)

        # Begin TOTP setup
        res, body = self._req(port, 'POST', '/gate/auth/totp/setup', body={}, headers=cookie_hdr)
        self.assertEqual(res.status, 200)
        setup = json.loads(body)
        secret = setup['secret']
        self.assertIn(f'secret={secret}', setup['otpauthUri'])
        self.assertIn('issuer=Mantispa', setup['otpauthUri'])
        # Not yet enabled before confirmation!
        self.assertFalse(httpd.auth.totp_enabled())

        # Wrong code rejected
        res, _ = self._req(port, 'POST', '/gate/auth/totp/confirm', body={'code': '000000'}, headers=cookie_hdr)
        self.assertEqual(res.status, 400)

        # Confirm with valid code at controlled timestamp T0
        t0 = 1735200000
        code0 = auth.totp_code(secret, t0 // 30)
        with patch('auth.time.time', return_value=t0):
            res, body = self._req(port, 'POST', '/gate/auth/totp/confirm', body={'code': code0}, headers=cookie_hdr)
        self.assertEqual(res.status, 200)
        confirmed = json.loads(body)
        self.assertTrue(confirmed['totp']['enabled'])
        recovery_codes = confirmed['recoveryCodes']
        self.assertEqual(len(recovery_codes), 8)

        # Recovery codes must NOT appear in plaintext in auth_vault.json
        vault_text = (self.state / 'auth_vault.json').read_text(encoding='utf-8')
        for rc in recovery_codes:
            self.assertNotIn(rc, vault_text)
            self.assertNotIn(rc.replace('-', ''), vault_text)

        # Password login now requires TOTP (returns challenge, NO Set-Cookie!)
        res, body = self._req(port, 'POST', '/gate/login', body=self.password, content_type='text/plain')
        self.assertEqual(res.status, 200)
        self.assertIsNone(res.getheader('Set-Cookie'))
        step1 = json.loads(body)
        self.assertTrue(step1['requiresTotp'])
        chal1 = step1['challenge']

        # Replaying code0 from setup step must be rejected!
        with patch('auth.time.time', return_value=t0):
            res, _ = self._req(port, 'POST', '/gate/auth/totp/verify', body={'challenge': chal1, 'code': code0})
        self.assertEqual(res.status, 401)

        # Next 30s step succeeds and issues session Cookie
        t1 = t0 + 30
        code1 = auth.totp_code(secret, t1 // 30)
        with patch('auth.time.time', return_value=t1):
            res, body = self._req(port, 'POST', '/gate/auth/totp/verify', body={'challenge': chal1, 'code': code1})
        self.assertEqual(res.status, 200)
        self.assertFalse(json.loads(body)['usedRecoveryCode'])
        sess_cookie = res.getheader('Set-Cookie').split(';')[0]
        s_res, _ = self._req(port, 'GET', '/gate/status', headers={'Cookie': sess_cookie})
        self.assertEqual(s_res.status, 200)

        # Second login using one-time recovery code succeeds once and fails on reuse
        res, body = self._req(port, 'POST', '/gate/login', body=self.password, content_type='text/plain')
        chal2 = json.loads(body)['challenge']
        res, body = self._req(port, 'POST', '/gate/auth/totp/verify',
                           body={'challenge': chal2, 'code': recovery_codes[0]})
        self.assertEqual(res.status, 200)
        vdata = json.loads(body)
        self.assertTrue(vdata['usedRecoveryCode'])
        self.assertEqual(vdata['recoveryRemaining'], 7)

        res, body = self._req(port, 'POST', '/gate/login', body=self.password, content_type='text/plain')
        chal3 = json.loads(body)['challenge']
        res, _ = self._req(port, 'POST', '/gate/auth/totp/verify',
                           body={'challenge': chal3, 'code': recovery_codes[0]})
        self.assertEqual(res.status, 401)

        # Disable TOTP with wrong password fails, with valid password succeeds
        res, _ = self._req(port, 'POST', '/gate/auth/totp/disable',
                           body={'password': 'wrong-password-12345'}, headers={'Cookie': sess_cookie})
        self.assertEqual(res.status, 401)
        res, body = self._req(port, 'POST', '/gate/auth/totp/disable',
                           body={'password': self.password.decode('ascii')}, headers={'Cookie': sess_cookie})
        self.assertEqual(res.status, 200)
        self.assertFalse(json.loads(body)['totp']['enabled'])

    def test_hsts_on_nas_server_and_per_ip_rate_limiting(self):
        nas_path = ROOT / 'nas_server.py'
        if not nas_path.is_file():
            nas_path = ROOT / 'deployment' / 'unraid' / 'nas_server.py'
        self.assertTrue(nas_path.is_file())

        with patch.object(enrollment, 'public_url', return_value='https://mantispa.example.com'):
            spec = importlib.util.spec_from_file_location('test_auth_nas_mod', nas_path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)

        with patch.object(mod, '_resolve_target_ips', return_value={'127.0.0.1'}):
            mod.PROXY_RESOLVER.clear()
            httpd = self._start_server(mod.SiteHandler)
            port = httpd.server_port
            base_hdrs = {
                'Host': 'mantispa.example.com',
                'X-Forwarded-Proto': 'https',
            }

            # HSTS must be present on HTTPS responses (/, /gate/auth/meta, /sub/*)
            for path in ('/', '/gate/auth/meta', '/sub/nonexistent-token'):
                res, _ = self._req(port, 'GET', path, headers=base_hdrs)
                self.assertEqual(
                    res.getheader('Strict-Transport-Security'),
                    'max-age=31536000; includeSubDomains',
                    f'Missing HSTS header on {path}',
                )

            # Per-IP brute force rate limiting via CF-Connecting-IP
            attacker = {**base_hdrs, 'CF-Connecting-IP': '198.51.100.10', 'Origin': 'https://mantispa.example.com'}
            legit = {**base_hdrs, 'CF-Connecting-IP': '198.51.100.20', 'Origin': 'https://mantispa.example.com'}
            for _ in range(8):
                res, _ = self._req(port, 'POST', '/gate/login', body=b'wrong-pass',
                                   content_type='text/plain', headers=attacker)
                self.assertEqual(res.status, 401)
            # 9th attempt from attacker IP -> 429 (even with valid password!)
            res, _ = self._req(port, 'POST', '/gate/login', body=self.password,
                               content_type='text/plain', headers=attacker)
            self.assertEqual(res.status, 429)
            # Also blocked on TOTP/Passkey verify from attacker IP -> 429
            res, _ = self._req(port, 'POST', '/gate/auth/totp/verify',
                               body={'challenge': 'x', 'code': '123456'}, headers=attacker)
            self.assertEqual(res.status, 429)
            res, _ = self._req(port, 'POST', '/gate/auth/passkey/login/verify',
                               body={'id': 'x'}, headers=attacker)
            self.assertEqual(res.status, 429)

            # Static assets must NEVER be rejected with 403 or 429 even when rate-limited or after login bursts
            for static_path in ('/', '/app.js', '/site.css', '/manifest.webmanifest'):
                res, _ = self._req(port, 'GET', static_path, headers={**base_hdrs, 'CF-Connecting-IP': '198.51.100.10'})
                self.assertEqual(res.status, 200, f'Static asset {static_path} must not be blocked')

            # Repeated valid logins from legitimate IP never trigger rate limit or static 403
            for _ in range(10):
                res, _ = self._req(port, 'POST', '/gate/login', body=self.password,
                                   content_type='text/plain', headers=legit)
                self.assertEqual(res.status, 200)
                self.assertIn('Secure', res.getheader('Set-Cookie'))
                self.assertEqual(res.getheader('Strict-Transport-Security'), 'max-age=31536000; includeSubDomains')
            for static_path in ('/app.js', '/site.css', '/'):
                res, _ = self._req(port, 'GET', static_path, headers={**base_hdrs, 'CF-Connecting-IP': '198.51.100.20'})
                self.assertEqual(res.status, 200)

    def test_nas_proxy_resolver_cache_stale_fallback_multi_ip_and_concurrency(self):
        nas_path = ROOT / 'nas_server.py'
        if not nas_path.is_file():
            nas_path = ROOT / 'deployment' / 'unraid' / 'nas_server.py'
        self.assertTrue(nas_path.is_file())

        with patch.object(enrollment, 'public_url', return_value='https://mantispa.example.com'):
            spec = importlib.util.spec_from_file_location('test_auth_nas_cache_mod', nas_path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)

        def _make_gai(*ips):
            return [(mod.socket.AF_INET, mod.socket.SOCK_STREAM, 6, '', (ip, 0)) for ip in ips]

        # 1. Single-flight caching under concurrent load: 20 threads -> only 1 getaddrinfo call
        calls = {'count': 0}
        gate_ev = threading.Event()

        def slow_gai(host, *args, **kwargs):
            calls['count'] += 1
            gate_ev.wait(timeout=0.05)
            return _make_gai('192.0.2.10', '192.0.2.11')

        resolver = mod.ProxyResolver(
            'cloudflared-proxy',
            cache_ttl=30.0,
            stale_ttl=300.0,
            miss_refresh_interval=1.0,
            error_retry_interval=5.0,
        )
        results = []
        with patch.object(mod.socket, 'getaddrinfo', side_effect=slow_gai):
            threads = [
                threading.Thread(target=lambda: results.append(resolver.is_trusted_peer('192.0.2.10')))
                for _ in range(20)
            ]
            for t in threads:
                t.start()
            gate_ev.set()
            for t in threads:
                t.join()
        self.assertEqual(len(results), 20)
        self.assertTrue(all(results))
        self.assertEqual(calls['count'], 1, 'Concurrent burst must share a single DNS lookup')
        # Second IP from multi-IP A record is trusted immediately from cache (0 extra DNS calls)
        with patch.object(mod.socket, 'getaddrinfo', side_effect=AssertionError('must hit cache')):
            self.assertTrue(resolver.is_trusted_peer('192.0.2.11'))

        # 2. Unauthorized peer rejected and rate-limited against DNS flood
        fake_now = [1000.0]
        dns_state = {'ips': ['192.0.2.10'], 'fail': False, 'calls': 0}

        def controlled_gai(host, *args, **kwargs):
            dns_state['calls'] += 1
            if dns_state['fail']:
                raise mod.socket.gaierror(-3, 'Temporary failure in name resolution')
            return _make_gai(*dns_state['ips'])

        r2 = mod.ProxyResolver(
            'cloudflared-proxy',
            cache_ttl=30.0,
            stale_ttl=300.0,
            miss_refresh_interval=1.0,
            error_retry_interval=5.0,
        )
        with patch.object(mod.time, 'monotonic', side_effect=lambda: fake_now[0]), \
                patch.object(mod.socket, 'getaddrinfo', side_effect=controlled_gai):
            self.assertTrue(r2.is_trusted_peer('192.0.2.10'))
            self.assertEqual(dns_state['calls'], 1)

            # Unknown IP triggers at most 0 refresh within 1s cooldown after last_attempt
            self.assertFalse(r2.is_trusted_peer('198.51.100.99'))
            self.assertEqual(dns_state['calls'], 1)

            # Proxy container recreated with new IP after >1s -> immediate miss-refresh picks up new IP!
            fake_now[0] += 2.0
            dns_state['ips'] = ['192.0.2.25']
            self.assertTrue(r2.is_trusted_peer('192.0.2.25'))
            self.assertEqual(dns_state['calls'], 2)

            # Cache expires (t + 35s) while DNS transiently fails -> stale fallback preserves trust (no false 403!)
            fake_now[0] += 35.0
            dns_state['fail'] = True
            self.assertTrue(r2.is_trusted_peer('192.0.2.25'))
            self.assertEqual(dns_state['calls'], 3)

            # Within error_retry_interval (5s), repeated requests serve stale cache with 0 extra DNS calls!
            fake_now[0] += 2.0
            for _ in range(10):
                self.assertTrue(r2.is_trusted_peer('192.0.2.25'))
            self.assertEqual(dns_state['calls'], 3)

            # After error_retry_interval (5s), DNS recovers -> cache refreshes cleanly
            fake_now[0] += 4.0
            dns_state['fail'] = False
            self.assertTrue(r2.is_trusted_peer('192.0.2.25'))
            self.assertEqual(dns_state['calls'], 4)

            # Past stale_ttl (301s) with persistent DNS outage -> fails closed (False / 403)
            fake_now[0] += 305.0
            dns_state['fail'] = True
            self.assertFalse(r2.is_trusted_peer('192.0.2.25'))

        # 3. Literal IP & comma-separated MONITOR_PROXY skips DNS for literals
        r_lit = mod.ProxyResolver('192.0.2.50, 192.0.2.51')
        with patch.object(mod.socket, 'getaddrinfo', side_effect=AssertionError('literal IP must not call DNS')):
            self.assertTrue(r_lit.is_trusted_peer('192.0.2.50'))
            self.assertTrue(r_lit.is_trusted_peer('192.0.2.51'))
            self.assertFalse(r_lit.is_trusted_peer('192.0.2.52'))

        # 4. End-to-end HTTP test through SiteHandler: DNS transient failure after warmup never returns 403 on /app.js
        mod.PROXY = 'cloudflared-proxy'
        mod.PROXY_RESOLVER.clear()
        gai_state = {'fail': False, 'calls': 0}

        def http_resolve(target):
            gai_state['calls'] += 1
            if gai_state['fail']:
                raise mod.socket.gaierror(-3, 'Temporary failure in name resolution')
            return {'127.0.0.1'}

        with patch.object(mod, '_resolve_target_ips', side_effect=http_resolve):
            httpd = self._start_server(mod.SiteHandler)
            port = httpd.server_port
            hdrs = {'Host': 'mantispa.example.com', 'X-Forwarded-Proto': 'https'}
            # Warm cache with initial request
            res, _ = self._req(port, 'GET', '/app.js', headers=hdrs)
            self.assertEqual(res.status, 200)
            self.assertEqual(gai_state['calls'], 1)
            # Subsequent requests hit cache (0 additional DNS calls)
            for _ in range(5):
                res, _ = self._req(port, 'GET', '/app.js', headers=hdrs)
                self.assertEqual(res.status, 200)
            self.assertEqual(gai_state['calls'], 1)
            # Force cache expiry while DNS fails -> stale fallback still serves 200 on /app.js!
            mod.PROXY_RESOLVER._fetched_at -= (mod.PROXY_CACHE_TTL + 5.0)
            gai_state['fail'] = True
            res, _ = self._req(port, 'GET', '/app.js', headers=hdrs)
            self.assertEqual(res.status, 200)
            # Health check on 127.0.0.1 always returns 200 even if DNS is broken
            res, _ = self._req(port, 'GET', '/health')
            self.assertEqual(res.status, 200)

    def test_cloudflared_http2_chunked_headers_and_concurrent_integrity(self):
        import concurrent.futures
        import socket as sock_mod

        nas_path = ROOT / 'nas_server.py'
        if not nas_path.is_file():
            nas_path = ROOT / 'deployment' / 'unraid' / 'nas_server.py'
        self.assertTrue(nas_path.is_file())

        with patch.object(enrollment, 'public_url', return_value='https://mantispa.example.com'):
            spec = importlib.util.spec_from_file_location('test_auth_nas_cf_mod', nas_path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)

        def raw_exchange(port, payload: bytes):
            with sock_mod.create_connection(('127.0.0.1', port), timeout=5) as s:
                s.sendall(payload)
                chunks = []
                while True:
                    part = s.recv(65536)
                    if not part:
                        break
                    chunks.append(part)
            raw = b''.join(chunks)
            head, body = raw.split(b'\r\n\r\n', 1)
            lines = head.decode('latin-1').splitlines()
            status = int(lines[0].split()[1])
            hdrs = {}
            for line in lines[1:]:
                k, _, v = line.partition(':')
                hdrs[k.strip().lower()] = v.strip()
            return status, hdrs, body

        def encode_chunked(data: bytes) -> bytes:
            if not data:
                return b'0\r\n\r\n'
            mid = max(1, len(data) // 2)
            p1, p2 = data[:mid], data[mid:]
            out = f'{len(p1):x}\r\n'.encode() + p1 + b'\r\n'
            if p2:
                out += f'{len(p2):x}\r\n'.encode() + p2 + b'\r\n'
            return out + b'0\r\n\r\n'

        with patch.object(mod, '_resolve_target_ips', return_value={'127.0.0.1'}):
            mod.PROXY_RESOLVER.clear()
            httpd = self._start_server(mod.SiteHandler)
            port = httpd.server_port

            # 1. Chunked POST /gate/login succeeds and issues __Secure session cookie
            login_req = (
                b'POST /gate/login HTTP/1.1\r\n'
                b'Host: mantispa.example.com\r\n'
                b'Origin: https://mantispa.example.com\r\n'
                b'X-Forwarded-Proto: https\r\n'
                b'CF-Connecting-IP: 198.51.100.42\r\n'
                b'Content-Type: text/plain\r\n'
                b'Transfer-Encoding: chunked\r\n\r\n'
            ) + encode_chunked(self.password)
            st, hdrs, body = raw_exchange(port, login_req)
            self.assertEqual(st, 200)
            self.assertEqual(hdrs.get('connection'), 'close')
            self.assertIn('Secure', hdrs.get('set-cookie', ''))
            cookie = hdrs['set-cookie'].split(';')[0]

            # 2. Chunked POST /gate/services (JSON) succeeds
            svc_payload = json.dumps({'action': 'add', 'kind': 'vps', 'push': True, 'name': 'CF Node', 'revision': 0}).encode()
            svc_req = (
                b'POST /gate/services HTTP/1.1\r\n'
                b'Host: MANTISPA.EXAMPLE.COM:443\r\n'
                b'Origin: https://mantispa.example.com\r\n'
                b'X-Forwarded-Proto: https, https\r\n'
                b'Cookie: ' + cookie.encode() + b'\r\n'
                b'Content-Type: application/json\r\n'
                b'Transfer-Encoding: chunked\r\n\r\n'
            ) + encode_chunked(svc_payload)
            st, _, svc_body = raw_exchange(port, svc_req)
            self.assertEqual(st, 200)
            self.assertEqual(len(json.loads(svc_body)['cards']), 1)

            # 3. 48 concurrent mixed cloudflared HTTP/2->HTTP/1.1 requests (chunked GET, dup XFP, Cf-Visitor, Host:443)
            expected_mimes = {
                '/': 'text/html; charset=utf-8',
                '/site.css': 'text/css; charset=utf-8',
                '/app.js': 'text/javascript; charset=utf-8',
                '/sw.js': 'application/javascript; charset=utf-8',
                '/icon-192.png': 'image/png',
                '/gate/auth/meta': 'application/json; charset=utf-8',
                '/gate/status': 'application/json; charset=utf-8',
                '/gate/subs': 'application/json; charset=utf-8',
            }
            paths = list(expected_mimes.keys())

            def worker(idx):
                path = paths[idx % len(paths)]
                variant = idx % 4
                host_hdr = 'mantispa.example.com:443' if variant == 1 else 'mantispa.example.com'
                if variant == 0:
                    proto_hdr = 'X-Forwarded-Proto: https\r\nTransfer-Encoding: chunked\r\n'
                    tail = b'0\r\n\r\n'
                elif variant == 1:
                    proto_hdr = 'X-Forwarded-Proto: https\r\nX-Forwarded-Proto: https\r\n'
                    tail = b''
                elif variant == 2:
                    proto_hdr = 'Cf-Visitor: {"scheme":"https"}\r\nTransfer-Encoding: chunked\r\n'
                    tail = b'0\r\n\r\n'
                else:
                    proto_hdr = 'X-Forwarded-Proto: HTTPS\r\n'
                    tail = b''
                req = (
                    f'GET {path} HTTP/1.1\r\n'
                    f'Host: {host_hdr}\r\n'
                    f'{proto_hdr}'
                    f'Cookie: {cookie}\r\n'
                    f'Sec-Fetch-Site: same-origin\r\n'
                    f'Connection: keep-alive\r\n\r\n'
                ).encode() + tail
                st_w, hdrs_w, body_w = raw_exchange(port, req)
                return path, st_w, hdrs_w.get('content-type'), int(hdrs_w.get('content-length', '-1')), len(body_w), hdrs_w.get('connection')

            with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                results = list(pool.map(worker, range(48)))
            for path, st_w, ct_w, cl_w, blen, conn_w in results:
                self.assertEqual(st_w, 200, f'{path} failed with status {st_w}')
                self.assertEqual(ct_w, expected_mimes[path], f'{path} MIME mismatch: {ct_w}')
                self.assertEqual(cl_w, blen, f'{path} length mismatch: {cl_w} != {blen}')
                self.assertEqual(conn_w, 'close')

            # 4. Strict RFC 9112 anti-smuggling & security negative checks MUST stay 403/400
            bad_403_cases = [
                # TE + CL conflict (smuggling vector)
                b'GET / HTTP/1.1\r\nHost: mantispa.example.com\r\nX-Forwarded-Proto: https\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n',
                # Unsupported Transfer-Encoding
                b'GET / HTTP/1.1\r\nHost: mantispa.example.com\r\nX-Forwarded-Proto: https\r\nTransfer-Encoding: gzip\r\n\r\n',
                # Duplicate Transfer-Encoding
                b'GET / HTTP/1.1\r\nHost: mantispa.example.com\r\nX-Forwarded-Proto: https\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n',
                # Downgraded X-Forwarded-Proto
                b'GET / HTTP/1.1\r\nHost: mantispa.example.com\r\nX-Forwarded-Proto: https, http\r\n\r\n',
                # Missing HTTPS proof
                b'GET / HTTP/1.1\r\nHost: mantispa.example.com\r\n\r\n',
                # Non-https Cf-Visitor
                b'GET / HTTP/1.1\r\nHost: mantispa.example.com\r\nCf-Visitor: {"scheme":"http"}\r\n\r\n',
                # Wrong Host port
                b'GET / HTTP/1.1\r\nHost: mantispa.example.com:8443\r\nX-Forwarded-Proto: https\r\n\r\n',
            ]
            for bad_req in bad_403_cases:
                st_b, _, _ = raw_exchange(port, bad_req)
                self.assertEqual(st_b, 403, f'Expected 403 for {bad_req!r}')

            # Non-empty chunked GET body -> 400
            st_nb, _, _ = raw_exchange(
                port,
                b'GET /app.js HTTP/1.1\r\nHost: mantispa.example.com\r\nX-Forwarded-Proto: https\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n',
            )
            self.assertEqual(st_nb, 400)

            # Oversized chunked POST /gate/login (>128 bytes) -> 400
            st_big, _, _ = raw_exchange(
                port,
                b'POST /gate/login HTTP/1.1\r\nHost: mantispa.example.com\r\nOrigin: https://mantispa.example.com\r\nX-Forwarded-Proto: https\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n'
                + encode_chunked(b'A' * 200),
            )
            self.assertEqual(st_big, 400)

            # Chunked empty POST /gate/logout succeeds cleanly
            st_out, _, _ = raw_exchange(
                port,
                b'POST /gate/logout HTTP/1.1\r\nHost: mantispa.example.com\r\nOrigin: https://mantispa.example.com\r\nX-Forwarded-Proto: https\r\nCookie: '
                + cookie.encode() + b'\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n',
            )
            self.assertEqual(st_out, 200)


if __name__ == '__main__':
    unittest.main()
