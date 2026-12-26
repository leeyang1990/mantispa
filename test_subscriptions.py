"""Comprehensive unit, integration, security, and performance tests for subscriptions.

Uses ONLY synthetic placeholder credentials and local loopback mock servers.
"""
import base64
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import stat
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import yaml

import access
import monitor
import server
import sources
import sub_parser as sp
import subscriptions as subs_mod


PLACEHOLDER_UUID = '00000000-0000-4000-8000-000000000001'
PLACEHOLDER_HY2_PW = 'demo-hy2-secret-placeholder-01'
PLACEHOLDER_SS_PW = 'demo-ss-secret-placeholder-02'
PLACEHOLDER_PBK = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
PLACEHOLDER_SID = 'a1b2c3d4'


class ParserAndSerializerTests(unittest.TestCase):
    def test_hysteria2_independent_server_and_sni_roundtrip(self):
        """Critical check: server=v6.example.com must NEVER overwrite sni=sni.example.com."""
        uri = (
            f'hy2://{PLACEHOLDER_HY2_PW}@v6.example.com:15447'
            f'?sni=sni.example.com&insecure=0#Edge-IPv6-Hysteria2'
        )
        node = sp.parse_uri(uri)
        self.assertEqual(node['protocol'], 'hysteria2')
        self.assertEqual(node['name'], 'Edge-IPv6-Hysteria2')
        self.assertEqual(node['server'], 'v6.example.com')
        self.assertEqual(node['port'], 15447)
        self.assertEqual(node['sni'], 'sni.example.com')
        self.assertFalse(node['skipCertVerify'])
        self.assertEqual(node['password'], PLACEHOLDER_HY2_PW)

        # Round-trip URI serialization preserves both distinct server and sni
        out_uri = sp.to_uri(node)
        self.assertIn('@v6.example.com:15447?', out_uri)
        self.assertIn('sni=sni.example.com', out_uri)
        self.assertNotIn('insecure=1', out_uri)
        reparsed = sp.parse_uri(out_uri)
        self.assertEqual(reparsed['server'], 'v6.example.com')
        self.assertEqual(reparsed['sni'], 'sni.example.com')
        self.assertFalse(reparsed['skipCertVerify'])

        # Mihomo YAML preserves both distinct server and sni and parses validly via PyYAML
        rendered = sp.render_clash_yaml([node])
        doc = yaml.safe_load(rendered)
        proxy = doc['proxies'][0]
        self.assertEqual(proxy['type'], 'hysteria2')
        self.assertEqual(proxy['server'], 'v6.example.com')
        self.assertEqual(proxy['port'], 15447)
        self.assertEqual(proxy['sni'], 'sni.example.com')
        self.assertIs(proxy['skip-cert-verify'], False)
        self.assertEqual(proxy['password'], PLACEHOLDER_HY2_PW)

        # Editing server without changing sni preserves original sni
        edited = sp.validate_node({'server': 'v6-alt.example.com'}, existing=node)
        self.assertEqual(edited['server'], 'v6-alt.example.com')
        self.assertEqual(edited['sni'], 'sni.example.com')

        # Explicitly leaving sni empty does NOT auto-fill from server
        no_sni = sp.validate_node({
            'name': 'No-SNI-HY2', 'protocol': 'hysteria2',
            'server': 'edge.example.com', 'port': 443, 'password': PLACEHOLDER_HY2_PW,
        })
        self.assertEqual(no_sni['sni'], '')
        self.assertNotIn('sni:', sp.to_mihomo_proxy_yaml(no_sni))

    def test_vless_tls_vision_and_reality_roundtrip(self):
        vless_tls = (
            f'vless://{PLACEHOLDER_UUID}@edge1.example.com:443'
            '?encryption=none&type=tcp&security=tls&sni=tls.example.com'
            '&flow=xtls-rprx-vision&fp=chrome#Edge-VLESS-Vision'
        )
        vless_reality = (
            f'vless://{PLACEHOLDER_UUID}@[2001:db8::1]:8443'
            f'?encryption=none&type=tcp&security=reality&sni=www.example.org'
            f'&flow=xtls-rprx-vision&fp=safari&pbk={PLACEHOLDER_PBK}&sid={PLACEHOLDER_SID}#V4-Reality-v6'
        )
        n1 = sp.parse_uri(vless_tls)
        n2 = sp.parse_uri(vless_reality)
        self.assertEqual(n1['server'], 'edge1.example.com')
        self.assertEqual(n1['sni'], 'tls.example.com')
        self.assertEqual(n1['flow'], 'xtls-rprx-vision')
        self.assertEqual(n1['fp'], 'chrome')

        self.assertEqual(n2['server'], '2001:db8::1')
        self.assertEqual(n2['sni'], 'www.example.org')
        self.assertEqual(n2['pbk'], PLACEHOLDER_PBK)
        self.assertEqual(n2['sid'], PLACEHOLDER_SID)
        self.assertIn('[2001:db8::1]:8443', sp.to_uri(n2))

        # Round-trip both via Shadowrocket Base64
        b64 = sp.render_shadowrocket_base64([n1, n2])
        parsed_back, skipped = sp.parse_subscription_payload(b64)
        self.assertEqual(skipped, 0)
        self.assertEqual(len(parsed_back), 2)
        self.assertEqual(parsed_back[0]['sni'], 'tls.example.com')
        self.assertEqual(parsed_back[1]['pbk'], PLACEHOLDER_PBK)
        self.assertEqual(parsed_back[1]['sid'], PLACEHOLDER_SID)

        # Mihomo YAML check
        doc = yaml.safe_load(sp.render_clash_yaml([n1, n2]))
        p1, p2 = doc['proxies']
        self.assertEqual(p1['servername'], 'tls.example.com')
        self.assertEqual(p1['flow'], 'xtls-rprx-vision')
        self.assertEqual(p1['client-fingerprint'], 'chrome')
        self.assertIs(p1['udp'], True)
        self.assertIs(p1['tls'], True)
        self.assertEqual(p2['reality-opts']['public-key'], PLACEHOLDER_PBK)
        self.assertEqual(p2['reality-opts']['short-id'], PLACEHOLDER_SID)
        self.assertIs(doc['ipv6'], True)
        group_names = [g['name'] for g in doc['proxy-groups']]
        self.assertIn('Auto-Failover', group_names)
        failover = next(g for g in doc['proxy-groups'] if g['name'] == 'Auto-Failover')
        self.assertEqual(failover['proxies'], ['Edge-VLESS-Vision', 'V4-Reality-v6'])

    def test_shadowsocks_sip002_and_legacy_base64(self):
        userinfo = base64.b64encode(f'aes-256-gcm:{PLACEHOLDER_SS_PW}'.encode()).decode()
        sip002 = f'ss://{userinfo}@ss1.example.com:23456#JMS-S1'
        legacy_raw = base64.b64encode(f'chacha20-ietf-poly1305:{PLACEHOLDER_SS_PW}@ss2.example.com:23457'.encode()).decode()
        legacy = f'ss://{legacy_raw}#JMS-S2'

        n1 = sp.parse_uri(sip002)
        n2 = sp.parse_uri(legacy)
        self.assertEqual((n1['cipher'], n1['server'], n1['port']), ('aes-256-gcm', 'ss1.example.com', 23456))
        self.assertEqual((n2['cipher'], n2['server'], n2['port']), ('chacha20-ietf-poly1305', 'ss2.example.com', 23457))

        doc = yaml.safe_load(sp.render_clash_yaml([n1, n2]))
        self.assertEqual(doc['proxies'][0]['type'], 'ss')
        self.assertEqual(doc['proxies'][0]['cipher'], 'aes-256-gcm')
        self.assertIs(doc['proxies'][0]['udp'], True)

    def test_yaml_injection_and_template_validation(self):
        # Node name containing YAML-like syntax must stay a safe scalar string
        tricky = sp.validate_node({
            'name': 'Node: "quoted" & {evil: [1, 2]} # comment',
            'protocol': 'ss',
            'server': 'safe.example.com',
            'port': 8388,
            'cipher': 'aes-256-gcm',
            'password': 'pass: "with" #special &chars',
        })
        doc = yaml.safe_load(sp.render_clash_yaml([tricky]))
        self.assertEqual(doc['proxies'][0]['name'], 'Node: "quoted" & {evil: [1, 2]} # comment')
        self.assertEqual(doc['proxies'][0]['password'], 'pass: "with" #special &chars')

        # Control characters in fields are rejected
        with self.assertRaises(sp.ParseError):
            sp.validate_node({
                'name': 'Bad\n  - name: injected',
                'protocol': 'ss', 'server': 'a.example.com', 'port': 443,
                'cipher': 'aes-256-gcm', 'password': 'secret',
            })

        # Template validator catches bad YAML and dangerous tags
        self.assertEqual(sp.validate_yaml_template(sp.DEFAULT_CLASH_TEMPLATE), [])
        for bad_tpl in [
            'proxies:\n\t- bad-tab',
            'proxies:\n  - name: "unclosed',
            '%YAML 1.2\nproxies: []',
            'evil: !!python/object/apply:os.system ["id"]',
            'just-invalid-top-level-text',
        ]:
            with self.assertRaises(sp.ParseError):
                sp.validate_yaml_template(bad_tpl)

    def test_duplicate_node_name_disambiguation(self):
        n1 = sp.parse_uri(f'hy2://{PLACEHOLDER_HY2_PW}@a.example.com:443?sni=a.example.com#Same')
        n2 = sp.parse_uri(f'hy2://{PLACEHOLDER_HY2_PW}@b.example.com:443?sni=b.example.com#Same')
        doc = yaml.safe_load(sp.render_clash_yaml([n1, n2]))
        names = [p['name'] for p in doc['proxies']]
        self.assertEqual(names, ['Same', 'Same #2'])

    def test_surge_export_protocols_sni_separation_compat_and_anti_injection(self):
        hy2 = sp.parse_uri(
            f'hy2://{PLACEHOLDER_HY2_PW}@v6.example.com:15447'
            '?sni=sni.example.com&down=500Mbps&insecure=0#Edge-IPv6-Hysteria2'
        )
        vless_real = sp.parse_uri(
            f'vless://{PLACEHOLDER_UUID}@v4.example.com:8443'
            f'?security=reality&sni=www.example.com&fp=chrome&flow=xtls-rprx-vision'
            f'&pbk={PLACEHOLDER_PBK}&sid={PLACEHOLDER_SID}&type=tcp#BWG-Reality'
        )
        ss_node = sp.validate_node({
            'name': 'Evil,Name=[Rule]#inject',
            'protocol': 'ss', 'server': 'ss.example.com', 'port': 8388,
            'cipher': 'aes-256-gcm', 'password': 'pw,with=comma space',
        })
        hy2_obfs = sp.validate_node({
            'name': 'HY2-Obfs', 'protocol': 'hysteria2',
            'server': 'obfs.example.com', 'port': 443, 'password': PLACEHOLDER_HY2_PW,
            'obfs': 'salamander', 'obfsPassword': 'obfs-secret-placeholder',
        })
        vless_grpc = sp.validate_node({
            'name': 'VLESS-gRPC', 'protocol': 'vless',
            'server': 'grpc.example.com', 'port': 443, 'uuid': PLACEHOLDER_UUID,
            'network': 'grpc', 'security': 'tls', 'sni': 'grpc.example.com', 'serviceName': 'tun',
        })

        conf_bytes, meta = sp.render_surge_conf([hy2, vless_real, ss_node, hy2_obfs, vless_grpc])
        conf = conf_bytes.decode('utf-8')
        self.assertEqual(meta['exportedCount'], 3)
        self.assertEqual(meta['skippedCount'], 2)
        self.assertIn('[General]\n', conf)
        self.assertIn('ipv6 = true', conf)
        self.assertIn('[Proxy]\n', conf)
        self.assertIn('[Proxy Group]\n', conf)
        self.assertIn('[Rule]\n', conf)
        self.assertIn('IP-CIDR,192.168.0.0/16,🏠 私有直连,no-resolve', conf)

        self.assertIn(
            f'Edge-IPv6-Hysteria2 = hysteria2, v6.example.com, 15447, '
            f'password={PLACEHOLDER_HY2_PW}, sni=sni.example.com, skip-cert-verify=false, download-bandwidth=500',
            conf,
        )
        self.assertIn(
            f'BWG-Reality = vless, v4.example.com, 8443, uuid={PLACEHOLDER_UUID}, tls=true, '
            f'sni=www.example.com, flow=xtls-rprx-vision, publicKey={PLACEHOLDER_PBK}, shortId={PLACEHOLDER_SID}',
            conf,
        )
        self.assertEqual(conf.count('\n[Rule]\n'), 1)
        self.assertIn('Evil-Name-Rule-inject = ss, ss.example.com, 8388, encrypt-method=aes-256-gcm, password="pw,with=comma space", udp-relay=true', conf)
        self.assertNotIn('HY2-Obfs = hysteria2', conf)
        self.assertNotIn('VLESS-gRPC = vless', conf)
        self.assertIn('# skipped: HY2-Obfs:', conf)

    def test_singbox_111_export_protocols_sni_separation_and_schema(self):
        hy2 = sp.parse_uri(
            f'hy2://{PLACEHOLDER_HY2_PW}@v6.example.com:15447'
            '?sni=sni.example.com&up=100Mbps&down=500Mbps&insecure=0#Edge-IPv6-Hysteria2'
        )
        vless_tls = sp.parse_uri(
            f'vless://{PLACEHOLDER_UUID}@edge.example.com:443'
            '?security=tls&sni=tls.example.com&fp=chrome&flow=xtls-rprx-vision&type=tcp#Edge-Vision'
        )
        vless_real = sp.parse_uri(
            f'vless://{PLACEHOLDER_UUID}@[2001:db8::1]:8443'
            f'?security=reality&sni=www.example.org&fp=safari&flow=xtls-rprx-vision'
            f'&pbk={PLACEHOLDER_PBK}&sid={PLACEHOLDER_SID}&type=tcp#BWG-Reality'
        )
        ss_node = sp.validate_node({
            'name': 'direct',
            'protocol': 'ss', 'server': 'ss.example.com', 'port': 8388,
            'cipher': 'aes-256-gcm', 'password': PLACEHOLDER_SS_PW,
        })
        no_sni_hy2 = sp.validate_node({
            'name': 'No-SNI-HY2', 'protocol': 'hysteria2',
            'server': 'nosni.example.com', 'port': 443, 'password': PLACEHOLDER_HY2_PW,
        })

        raw = sp.render_singbox_json([hy2, vless_tls, vless_real, ss_node, no_sni_hy2])
        doc = json.loads(raw.decode('utf-8'))

        types = [o['type'] for o in doc['outbounds']]
        self.assertNotIn('block', types)
        self.assertNotIn('dns', types)
        self.assertIn('selector', types)
        self.assertIn('urltest', types)
        self.assertIn('direct', types)

        by_tag = {o['tag']: o for o in doc['outbounds']}
        out_hy2 = by_tag['Edge-IPv6-Hysteria2']
        self.assertEqual(out_hy2['type'], 'hysteria2')
        self.assertEqual(out_hy2['server'], 'v6.example.com')
        self.assertEqual(out_hy2['server_port'], 15447)
        self.assertEqual(out_hy2['tls']['server_name'], 'sni.example.com')
        self.assertIs(out_hy2['tls']['insecure'], False)
        self.assertEqual(out_hy2['up_mbps'], 100)
        self.assertEqual(out_hy2['down_mbps'], 500)

        self.assertNotIn('server_name', by_tag['No-SNI-HY2']['tls'])

        out_vt = by_tag['Edge-Vision']
        self.assertEqual(out_vt['flow'], 'xtls-rprx-vision')
        self.assertEqual(out_vt['tls']['server_name'], 'tls.example.com')
        self.assertEqual(out_vt['tls']['utls'], {'enabled': True, 'fingerprint': 'chrome'})

        out_vr = by_tag['BWG-Reality']
        self.assertEqual(out_vr['server'], '2001:db8::1')
        self.assertEqual(out_vr['tls']['reality'], {'enabled': True, 'public_key': PLACEHOLDER_PBK, 'short_id': PLACEHOLDER_SID})

        self.assertIn('direct #2', by_tag)
        self.assertEqual(by_tag['direct #2']['type'], 'shadowsocks')
        self.assertEqual(by_tag['direct']['type'], 'direct')

        self.assertIn({'action': 'sniff'}, doc['route']['rules'])
        self.assertIn({'protocol': 'dns', 'action': 'hijack-dns'}, doc['route']['rules'])
        self.assertTrue(any(r.get('ip_is_private') is True and r.get('outbound') == 'direct' for r in doc['route']['rules']))


class SubscriptionEngineAndSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state = self.root / 'state'
        self.state.mkdir(mode=0o700)

    def tearDown(self):
        self.tmp.cleanup()

    def test_ssrf_protection_blocks_private_and_http(self):
        for bad in [
            'http://example.com/sub',
            'http://127.0.0.1:8080/sub',
            'https://127.0.0.1/sub',
            'https://192.168.1.1/sub',
            'https://10.0.0.5/sub',
            'https://169.254.169.254/latest/meta-data',
            'https://localhost/sub',
            'https://router.lan/sub',
            'https://user:pass@example.com/sub',
            'file:///etc/passwd',
        ]:
            with self.assertRaises(subs_mod.SubError, msg=bad):
                subs_mod.validate_upstream_url(bad, allow_local=False)

        # DNS resolving to private IP is blocked at connection time
        fake_dns = [(2, 1, 6, '', ('192.168.10.20', 443))]
        with patch('socket.getaddrinfo', return_value=fake_dns):
            with self.assertRaises(PermissionError):
                subs_mod.fetch_upstream('https://rebind.example.com/sub', allow_local=False)

    def test_upstream_sync_and_anti_avalanche_cache_fallback(self):
        """When upstream later fails or returns 0 nodes, previous cached nodes stay intact."""
        payload_state = {'mode': 'ok'}
        sample_uris = '\n'.join([
            f'ss://{base64.b64encode(f"aes-256-gcm:{PLACEHOLDER_SS_PW}".encode()).decode()}@jms1.example.com:10001#JMS-S1',
            f'vless://{PLACEHOLDER_UUID}@jms2.example.com:443?security=reality&sni=www.example.com&fp=chrome&pbk={PLACEHOLDER_PBK}&sid={PLACEHOLDER_SID}#JMS-S2-Reality',
        ])
        b64_payload = base64.b64encode(sample_uris.encode('utf-8'))

        class MockUpstream(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                mode = payload_state['mode']
                if mode == 'ok':
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b64_payload)
                elif mode == '500':
                    self.send_response(500)
                    self.end_headers()
                    self.wfile.write(b'upstream failure')
                elif mode == 'empty':
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(base64.b64encode(b'not-a-valid-node-line\n'))

        srv = HTTPServer(('127.0.0.1', 0), MockUpstream)
        t = threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True)
        t.start()
        try:
            url = f'http://127.0.0.1:{srv.server_port}/secret-upstream-token-xyz'
            with patch.dict(os.environ, {'MONITOR_SUB_ALLOW_LOCAL': '1'}):
                mgr = subs_mod.SubscriptionManager(state_dir=self.state)
                res = mgr.mutate_upstream({'action': 'add', 'name': 'JMS-Mock', 'url': url, 'intervalMinutes': 60})
                uid = res['changed']

                # 1. Initial sync succeeds
                synced = mgr.mutate_upstream({'action': 'sync', 'id': uid})
                self.assertTrue(synced['sync'][0]['ok'])
                self.assertEqual(synced['upstreams'][0]['nodeCount'], 2)
                first_ok_at = synced['upstreams'][0]['lastSuccessAt']
                self.assertIsNotNone(first_ok_at)

                # Verify URL secret is never exposed in overview
                overview_json = json.dumps(synced)
                self.assertNotIn('secret-upstream-token-xyz', overview_json)
                self.assertNotIn(PLACEHOLDER_SS_PW, overview_json)
                self.assertNotIn(PLACEHOLDER_UUID, overview_json)

                # 2. Upstream returns HTTP 500 -> anti-avalanche keeps all 2 cached nodes!
                payload_state['mode'] = '500'
                failed_500 = mgr.mutate_upstream({'action': 'sync', 'id': uid})
                self.assertFalse(failed_500['sync'][0]['ok'])
                self.assertEqual(failed_500['upstreams'][0]['nodeCount'], 2)
                self.assertTrue(failed_500['upstreams'][0]['usingCache'])
                self.assertEqual(failed_500['upstreams'][0]['lastSuccessAt'], first_ok_at)
                self.assertNotIn('secret-upstream-token-xyz', failed_500['upstreams'][0]['lastError'])

                # 3. Upstream returns 200 with 0 valid nodes -> STILL preserves previous 2 cached nodes!
                payload_state['mode'] = 'empty'
                failed_empty = mgr.mutate_upstream({'action': 'sync', 'id': uid})
                self.assertFalse(failed_empty['sync'][0]['ok'])
                self.assertEqual(failed_empty['upstreams'][0]['nodeCount'], 2)
                self.assertEqual(failed_empty['stats']['totalCount'], 2)

                # Export still returns HTTP 200 with all 2 cached nodes
                token = json.loads((self.state / 'subs_vault.json').read_bytes())['subscriptions'][0]['token']
                code, body, _, _ = mgr.export(token, client_param='clash')
                self.assertEqual(code, 200)
                doc = yaml.safe_load(body)
                self.assertEqual([p['name'] for p in doc['proxies']], ['JMS-S1', 'JMS-S2-Reality'])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_monitor_linkage_policies_and_anti_empty_fallback(self):
        fake_up = base64.b64encode(
            f'ss://{base64.b64encode(f"aes-256-gcm:{PLACEHOLDER_SS_PW}".encode()).decode()}@up.example.com:8388#Upstream-S1'.encode()
        )
        mgr = subs_mod.SubscriptionManager(state_dir=self.state, fetcher=lambda _u: fake_up)

        # Add 2 self-built nodes linked to dmit & bandwagon
        mgr.mutate_node({
            'action': 'add',
            'node': {
                'name': 'Edge-HY2', 'protocol': 'hysteria2',
                'server': 'v6.example.com', 'port': 15447,
                'sni': 'sni.example.com', 'password': PLACEHOLDER_HY2_PW,
                'vpsId': 'dmit', 'policy': 'inherit',
            },
        })
        mgr.mutate_node({
            'action': 'add',
            'node': {
                'name': 'V4-VLESS', 'protocol': 'vless',
                'server': 'v4.example.com', 'port': 443,
                'sni': 'v4.example.com', 'uuid': PLACEHOLDER_UUID,
                'security': 'tls', 'flow': 'xtls-rprx-vision',
                'vpsId': 'bandwagon', 'policy': 'inherit',
            },
        })
        up_id = mgr.mutate_upstream({'action': 'add', 'name': 'JMS', 'url': 'https://sub.example.com/list'})['changed']
        mgr.mutate_upstream({'action': 'sync', 'id': up_id})

        token = json.loads((self.state / 'subs_vault.json').read_bytes())['subscriptions'][0]['token']

        def exported_names():
            code, body, _, _ = mgr.export(token, client_param='clash')
            self.assertEqual(code, 200)
            return [p['name'] for p in yaml.safe_load(body)['proxies']]

        # All online: custom priority order, then upstream
        mgr.update_health({
            'dmit': {'id': 'dmit', 'name': 'DMIT', 'status': 'online', 'quotaExhausted': False},
            'bandwagon': {'id': 'bandwagon', 'name': '搬瓦工', 'status': 'online', 'quotaExhausted': False},
        })
        self.assertEqual(exported_names(), ['Edge-HY2', 'V4-VLESS', 'Upstream-S1'])

        # Default policy = demote: when DMIT goes offline, Edge-HY2 sinks to bottom after Upstream-S1
        mgr.update_health({
            'dmit': {'id': 'dmit', 'name': 'DMIT', 'status': 'offline', 'quotaExhausted': False},
            'bandwagon': {'id': 'bandwagon', 'name': '搬瓦工', 'status': 'online', 'quotaExhausted': False},
        })
        self.assertEqual(exported_names(), ['V4-VLESS', 'Upstream-S1', 'Edge-HY2'])

        # Quota exhausted also triggers demote
        mgr.update_health({
            'dmit': {'id': 'dmit', 'name': 'DMIT', 'status': 'online', 'quotaExhausted': False},
            'bandwagon': {'id': 'bandwagon', 'name': '搬瓦工', 'status': 'online', 'quotaExhausted': True},
        })
        self.assertEqual(exported_names(), ['Edge-HY2', 'Upstream-S1', 'V4-VLESS'])

        # Policy = keep: offline DMIT stays first
        mgr.update_settings({'policy': 'keep'})
        mgr.update_health({
            'dmit': {'id': 'dmit', 'name': 'DMIT', 'status': 'offline', 'quotaExhausted': False},
            'bandwagon': {'id': 'bandwagon', 'name': '搬瓦工', 'status': 'online', 'quotaExhausted': False},
        })
        self.assertEqual(exported_names(), ['Edge-HY2', 'V4-VLESS', 'Upstream-S1'])

        # Policy = exclude: offline DMIT excluded while healthy BWG + Upstream remain
        mgr.update_settings({'policy': 'exclude'})
        self.assertEqual(exported_names(), ['V4-VLESS', 'Upstream-S1'])

        # Anti-empty safety fallback: disable upstream & mark ALL VPS offline under exclude policy -> MUST NOT return empty!
        mgr.mutate_upstream({'action': 'toggle', 'id': up_id, 'enabled': False})
        mgr.update_health({
            'dmit': {'id': 'dmit', 'name': 'DMIT', 'status': 'offline', 'quotaExhausted': False},
            'bandwagon': {'id': 'bandwagon', 'name': '搬瓦工', 'status': 'offline', 'quotaExhausted': False},
        })
        ov = mgr.overview()
        self.assertTrue(ov['stats']['fallbackActive'])
        self.assertEqual(exported_names(), ['Edge-HY2', 'V4-VLESS'])

    def test_legacy_v1_vault_seamless_migration(self):
        """Legacy v1 single-subscription vault auto-migrates to v2 keeping the exact old token."""
        legacy_token = secrets.token_urlsafe(32)
        v1 = {
            'version': 1,
            'revision': 5,
            'token': legacy_token,
            'tokenRotatedAt': 1700000123,
            'policy': 'keep',
            'nodes': [
                dict(sp.parse_uri(f'hy2://{PLACEHOLDER_HY2_PW}@v6.example.com:15447?sni=sni.example.com#Edge-HY2'), id='n_legacy1')
            ],
            'upstreams': [],
            'template': sp.DEFAULT_CLASH_TEMPLATE,
        }
        vpath = self.state / 'subs_vault.json'
        vpath.write_text(json.dumps(v1), encoding='utf-8')
        vpath.chmod(0o600)

        mgr = subs_mod.SubscriptionManager(state_dir=self.state)
        ov = mgr.overview()
        self.assertEqual(len(ov['subscriptions']), 1)
        self.assertEqual(ov['subscriptions'][0]['name'], '我的VPS')
        self.assertEqual(ov['subscriptions'][0]['policy'], 'keep')
        self.assertEqual(ov['subscriptions'][0]['tokenRotatedAt'], 1700000123)

        disk = json.loads(vpath.read_bytes())
        self.assertEqual(disk['version'], 2)
        self.assertEqual(disk['subscriptions'][0]['token'], legacy_token)
        self.assertEqual(stat.S_IMODE(vpath.stat().st_mode), 0o600)

        for fmt in ('shadowrocket', 'clash', 'surge', 'singbox'):
            code, body, _, _ = mgr.export(legacy_token, client_param=fmt)
            self.assertEqual(code, 200, fmt)
            self.assertTrue(len(body) > 20)

    def test_multi_subscription_scope_order_policy_template_and_token_isolation(self):
        fake_up = base64.b64encode(
            f'ss://{base64.b64encode(f"aes-256-gcm:{PLACEHOLDER_SS_PW}".encode()).decode()}@up.example.com:8388#JMS-S1'.encode()
        )
        mgr = subs_mod.SubscriptionManager(state_dir=self.state, fetcher=lambda _u: fake_up)

        n1_id = mgr.mutate_node({
            'action': 'add',
            'node': {
                'name': 'Edge-HY2', 'protocol': 'hysteria2',
                'server': 'v6.example.com', 'port': 15447,
                'sni': 'sni.example.com', 'password': PLACEHOLDER_HY2_PW,
                'vpsId': 'dmit',
            },
        })['changed']
        n2_id = mgr.mutate_node({
            'action': 'add',
            'node': {
                'name': 'V4-VLESS', 'protocol': 'vless',
                'server': 'v4.example.com', 'port': 443, 'sni': 'v4.example.com',
                'uuid': PLACEHOLDER_UUID, 'security': 'tls', 'flow': 'xtls-rprx-vision',
                'vpsId': 'bandwagon',
            },
        })['changed']
        up_id = mgr.mutate_upstream({'action': 'add', 'name': 'JMS', 'url': 'https://sub.example.com/list'})['changed']
        mgr.mutate_upstream({'action': 'sync', 'id': up_id})

        default_id = mgr.overview()['subscriptions'][0]['id']

        custom_tpl = 'mixed-port: 7899\nipv6: true\nproxies:\n  {{PROXIES}}\nproxy-groups:\n  - name: "Mobile"\n    type: select\n    proxies:\n      - "{{PROXY_NAMES}}"\nrules:\n  - MATCH,Mobile\n'
        res_mobile = mgr.mutate_profile({
            'action': 'add',
            'name': '手机专用',
            'scope': 'selected',
            'nodeIds': [n1_id, n2_id],
            'upstreamIds': [],
            'autoIncludeNew': True,
            'orderMode': 'custom',
            'customOrder': [n2_id, n1_id],
            'policy': 'exclude',
            'useGlobalTemplate': False,
            'template': custom_tpl,
        })
        mobile_id = res_mobile['changed']

        res_router = mgr.mutate_profile({
            'action': 'add',
            'name': '软路由专用',
            'scope': 'selected',
            'nodeIds': [n1_id],
            'upstreamIds': [up_id],
            'autoIncludeNew': False,
            'orderMode': 'global',
            'policy': 'demote',
            'useGlobalTemplate': True,
        })
        router_id = res_router['changed']

        n3_id = mgr.mutate_node({
            'action': 'add',
            'node': {
                'name': 'HK-SS', 'protocol': 'ss', 'server': 'hk.example.com',
                'port': 8388, 'cipher': 'aes-256-gcm', 'password': PLACEHOLDER_SS_PW,
            },
        })['changed']
        ov = mgr.overview()
        subs_by_id = {s['id']: s for s in ov['subscriptions']}
        self.assertIn(n3_id, subs_by_id[mobile_id]['nodeIds'])
        self.assertNotIn(n3_id, subs_by_id[router_id]['nodeIds'])

        mgr.update_health({
            'dmit': {'id': 'dmit', 'name': 'DMIT', 'status': 'offline', 'quotaExhausted': False},
            'bandwagon': {'id': 'bandwagon', 'name': '搬瓦工', 'status': 'online', 'quotaExhausted': False},
        })

        disk = json.loads((self.state / 'subs_vault.json').read_bytes())
        tok = {s['id']: s['token'] for s in disk['subscriptions']}
        self.assertEqual(len(set(tok.values())), 3)

        _, body_def, _, _ = mgr.export(tok[default_id], client_param='clash')
        self.assertEqual([p['name'] for p in yaml.safe_load(body_def)['proxies']], ['V4-VLESS', 'HK-SS', 'JMS-S1', 'Edge-HY2'])

        _, body_mob, _, _ = mgr.export(tok[mobile_id], client_param='clash')
        mob_doc = yaml.safe_load(body_mob)
        self.assertEqual(mob_doc['mixed-port'], 7899)
        self.assertEqual([p['name'] for p in mob_doc['proxies']], ['V4-VLESS', 'HK-SS'])

        _, body_rtr, _, _ = mgr.export(tok[router_id], client_param='singbox')
        rtr_doc = json.loads(body_rtr.decode('utf-8'))
        rtr_nodes = [o['tag'] for o in rtr_doc['outbounds'] if o['type'] not in ('selector', 'urltest', 'direct')]
        self.assertEqual(rtr_nodes, ['JMS-S1', 'Edge-HY2'])

        mgr.rotate_token(confirm=True, sub_id=mobile_id)
        self.assertEqual(mgr.export(tok[mobile_id], client_param='clash')[0], 403)
        self.assertEqual(mgr.export(tok[default_id], client_param='clash')[0], 200)
        self.assertEqual(mgr.export(tok[router_id], client_param='surge')[0], 200)

        mgr.mutate_profile({'action': 'toggle', 'id': router_id, 'enabled': False})
        self.assertEqual(mgr.export(tok[router_id], client_param='clash')[0], 403)
        self.assertEqual(mgr.export(tok[default_id], client_param='clash')[0], 200)

        mgr.mutate_profile({'action': 'remove', 'id': mobile_id, 'confirm': True})
        mgr.mutate_profile({'action': 'remove', 'id': router_id, 'confirm': True})
        with self.assertRaises(subs_mod.SubError) as ctx:
            mgr.mutate_profile({'action': 'remove', 'id': default_id, 'confirm': True})
        self.assertEqual(ctx.exception.status, 409)


class HTTPIntegrationSecurityAndPerformanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.private = self.root / 'private'
        self.state = self.root / 'state'
        self.private.mkdir(mode=0o700)
        self.state.mkdir(mode=0o700)
        self.password = secrets.token_urlsafe(24)
        pw_path = self.private / 'password'
        pw_path.write_text(self.password)
        pw_path.chmod(0o600)

        self.p1 = patch.object(sources, 'CONFIG', self.private)
        self.p2 = patch.object(access, 'CONFIG', self.private)
        self.p3 = patch.object(monitor, 'STATE', self.state)
        self.p4 = patch.object(sources, 'STATE', self.state)
        for p in (self.p1, self.p2, self.p3, self.p4):
            p.start()

        self.httpd = server.Server(('127.0.0.1', 0), server.Handler)
        self.httpd.monitor = monitor.Monitor('test')
        self.httpd.gate = access.Access()
        self.httpd.subs = subs_mod.SubscriptionManager(state_dir=self.state)
        self.httpd.monitor.health_listener = self.httpd.subs.update_health
        self.port = self.httpd.server_port
        self.origin = f'http://127.0.0.1:{self.port}'
        self.thread = threading.Thread(target=self.httpd.serve_forever, args=(0.05,), daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.subs.close()
        self.httpd.monitor.close()
        self.httpd.server_close()
        for p in (self.p4, self.p3, self.p2, self.p1):
            p.stop()
        self.tmp.cleanup()

    def req(self, method, path, body=None, *, cookie='', headers=None):
        con = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        hdrs = {'Host': f'127.0.0.1:{self.port}'}
        if cookie:
            hdrs['Cookie'] = cookie
        if method == 'POST':
            hdrs['Origin'] = self.origin
        if isinstance(body, (dict, list)):
            raw = json.dumps(body).encode('utf-8')
            hdrs['Content-Type'] = 'application/json'
        elif isinstance(body, str):
            raw = body.encode('utf-8')
            hdrs['Content-Type'] = 'text/plain'
        else:
            raw = body
        if headers:
            hdrs.update(headers)
        con.request(method, path, raw, hdrs)
        res = con.getresponse()
        data = res.read()
        resp_headers = dict(res.getheaders())
        con.close()
        return res.status, data, resp_headers

    def login(self):
        status, _, hdrs = self.req('POST', '/gate/login', self.password)
        self.assertEqual(status, 200)
        return hdrs['Set-Cookie'].split(';')[0]

    def test_full_http_security_zero_leak_token_rotation_and_latency(self):
        # 1. Unauthenticated access rejected
        self.assertEqual(self.req('GET', '/gate/subs')[0], 401)
        self.assertEqual(self.req('POST', '/gate/subs/nodes', {'action': 'add'})[0], 401)
        self.assertEqual(self.req('POST', '/gate/subs/export-url', {'client': 'clash'})[0], 401)

        cookie = self.login()

        # 2. CSRF Origin check blocks cross-origin POST
        st, _, _ = self.req('POST', '/gate/subs/settings', {'policy': 'keep'},
                            cookie=cookie, headers={'Origin': 'https://evil.invalid'})
        self.assertEqual(st, 403)

        # 3. Add Hysteria2 (with distinct server vs sni) & VLESS Vision via HTTP
        st, raw, _ = self.req('POST', '/gate/subs/nodes', {
            'action': 'add',
            'node': {
                'name': 'Edge-IPv6-Hysteria2', 'protocol': 'hysteria2',
                'server': 'v6.example.com', 'port': 15447,
                'sni': 'sni.example.com', 'password': PLACEHOLDER_HY2_PW,
                'skipCertVerify': False,
            },
        }, cookie=cookie)
        self.assertEqual(st, 200)
        hy2_id = json.loads(raw)['changed']

        st, raw, _ = self.req('POST', '/gate/subs/nodes', {
            'action': 'import_uri',
            'uri': f'vless://{PLACEHOLDER_UUID}@edge.example.com:443?security=tls&sni=tls.example.com&type=tcp&flow=xtls-rprx-vision&fp=chrome#Edge-Vision',
        }, cookie=cookie)
        self.assertEqual(st, 200)

        # 4. File permission check: subs_vault.json MUST be 0600, isolated from status.json
        vault_path = self.state / 'subs_vault.json'
        self.assertTrue(vault_path.exists())
        self.assertEqual(stat.S_IMODE(vault_path.stat().st_mode), 0o600)
        vault_data = json.loads(vault_path.read_bytes())
        orig_token = vault_data['subscriptions'][0]['token']
        default_sub_id = vault_data['subscriptions'][0]['id']

        st, raw_p2, _ = self.req('POST', '/gate/subs/profiles', {
            'action': 'add', 'name': '手机专用', 'scope': 'all', 'policy': 'keep',
        }, cookie=cookie)
        self.assertEqual(st, 200)
        sub2_token = json.loads(vault_path.read_bytes())['subscriptions'][1]['token']

        # 5. ZERO secret leakage on /gate/status and GET /gate/subs (including ALL subscription tokens!)
        st_status, raw_status, _ = self.req('GET', '/gate/status', cookie=cookie)
        self.assertEqual(st_status, 200)
        st_subs, raw_subs, _ = self.req('GET', '/gate/subs', cookie=cookie)
        self.assertEqual(st_subs, 200)
        for blob in (raw_status, raw_subs):
            text = blob.decode('utf-8')
            self.assertNotIn(PLACEHOLDER_HY2_PW, text)
            self.assertNotIn(PLACEHOLDER_UUID, text)
            self.assertNotIn(orig_token, text)
            self.assertNotIn(sub2_token, text)

        # 6. Edit node leaving password blank preserves original secret
        st, _, _ = self.req('POST', '/gate/subs/nodes', {
            'action': 'edit', 'id': hy2_id,
            'node': {'name': 'Edge-IPv6-HY2-Edited', 'protocol': 'hysteria2',
                     'server': 'v6.example.com', 'port': 15447,
                     'sni': 'sni.example.com', 'password': ''},
        }, cookie=cookie)
        self.assertEqual(st, 200)

        # 7. Fetch signed export URLs for ALL 4 clients via admin POST
        for client_key in ('shadowrocket', 'clash', 'surge', 'singbox'):
            st, raw_u, _ = self.req('POST', '/gate/subs/export-url', {'client': client_key, 'subId': default_sub_id}, cookie=cookie)
            self.assertEqual(st, 200)
            self.assertIn(f'/sub/{orig_token}?client={client_key}', json.loads(raw_u)['url'])

        # 8. Export endpoints: all 4 explicit clients + User-Agent auto-detection + Cache-Control: no-store
        st, sr_body, sr_hdrs = self.req('GET', f'/sub/{orig_token}?client=shadowrocket')
        self.assertEqual(st, 200)
        self.assertIn('no-store', sr_hdrs.get('Cache-Control', ''))
        decoded_uris = base64.b64decode(sr_body).decode('utf-8')
        self.assertIn(f'hy2://{PLACEHOLDER_HY2_PW}@v6.example.com:15447?sni=sni.example.com#Edge-IPv6-HY2-Edited', decoded_uris)
        self.assertIn('flow=xtls-rprx-vision', decoded_uris)

        st, clash_body, clash_hdrs = self.req('GET', f'/sub/{orig_token}', headers={'User-Agent': 'clash-verge/mihomo'})
        self.assertEqual(st, 200)
        self.assertIn('yaml', clash_hdrs.get('Content-Type', ''))
        doc = yaml.safe_load(clash_body)
        self.assertEqual(doc['proxies'][0]['server'], 'v6.example.com')
        self.assertEqual(doc['proxies'][0]['sni'], 'sni.example.com')
        self.assertEqual(doc['proxies'][0]['password'], PLACEHOLDER_HY2_PW)

        st, surge_body, surge_hdrs = self.req('GET', f'/sub/{orig_token}', headers={'User-Agent': 'Surge/5.8.0'})
        self.assertEqual(st, 200)
        self.assertIn('no-store', surge_hdrs.get('Cache-Control', ''))
        surge_text = surge_body.decode('utf-8')
        self.assertIn('Edge-IPv6-HY2-Edited = hysteria2, v6.example.com, 15447', surge_text)
        self.assertIn('sni=sni.example.com', surge_text)

        for ua in ('sing-box/1.11.4', 'SFA/1.11.0', 'SFI/1.11.0', 'SFM/1.11.0'):
            st, sb_body, sb_hdrs = self.req('GET', f'/sub/{orig_token}', headers={'User-Agent': ua})
            self.assertEqual(st, 200, ua)
            self.assertIn('application/json', sb_hdrs.get('Content-Type', ''))
            sb_doc = json.loads(sb_body.decode('utf-8'))
            hy2_out = next(o for o in sb_doc['outbounds'] if o['tag'] == 'Edge-IPv6-HY2-Edited')
            self.assertEqual(hy2_out['server'], 'v6.example.com')
            self.assertEqual(hy2_out['tls']['server_name'], 'sni.example.com')
        st_alias, sb_alias, _ = self.req('GET', f'/sub/{orig_token}?client=sing-box')
        self.assertEqual(st_alias, 200)
        self.assertIn('outbounds', json.loads(sb_alias.decode('utf-8')))

        # 9. Performance benchmark: 50 requests x 4 formats must stay well under 10ms p95
        for fmt in ('shadowrocket', 'clash', 'surge', 'singbox'):
            latencies_ms = []
            for _ in range(50):
                t0 = time.perf_counter()
                code, body, _ = self.req('GET', f'/sub/{orig_token}?client={fmt}')
                dt = (time.perf_counter() - t0) * 1000
                self.assertEqual(code, 200)
                self.assertTrue(len(body) > 50)
                latencies_ms.append(dt)
            latencies_ms.sort()
            self.assertLess(latencies_ms[47], 10.0, f'{fmt} p95 latency {latencies_ms[47]:.2f}ms exceeded 10ms')

        # 10. Token rotation on default sub revokes ONLY default's old token; sub2 stays 200!
        st, _, _ = self.req('POST', '/gate/subs/rotate-token', {'confirm': True, 'subId': default_sub_id}, cookie=cookie)
        self.assertEqual(st, 200)
        self.assertEqual(self.req('GET', f'/sub/{orig_token}?client=clash')[0], 403)
        self.assertEqual(self.req('GET', f'/sub/{sub2_token}?client=singbox')[0], 200)
        st, raw_new_url, _ = self.req('POST', '/gate/subs/export-url', {'client': 'clash', 'subId': default_sub_id}, cookie=cookie)
        new_token = json.loads(raw_new_url)['url'].split('/sub/')[1].split('?')[0]
        self.assertNotEqual(new_token, orig_token)
        self.assertEqual(self.req('GET', f'/sub/{new_token}?client=clash')[0], 200)

        # 11. Brute-force rate limiting triggers HTTP 429 on repeated invalid tokens
        statuses = [self.req('GET', f'/sub/invalid-token-attempt-{i:04d}')[0] for i in range(15)]
        self.assertIn(403, statuses)
        self.assertIn(429, statuses)

    def test_decoupled_from_monitor_failure_and_home_lan_isolation(self):
        cookie = self.login()
        self.req('POST', '/gate/subs/nodes', {
            'action': 'add',
            'node': {
                'name': 'Standalone-SS', 'protocol': 'ss',
                'server': 'edge.example.com', 'port': 8388,
                'cipher': 'aes-256-gcm', 'password': PLACEHOLDER_SS_PW,
            },
        }, cookie=cookie)
        st, raw_url, _ = self.req('POST', '/gate/subs/export-url', {'client': 'clash'}, cookie=cookie)
        self.assertEqual(st, 200)
        token = json.loads(raw_url)['url'].split('/sub/')[1].split('?')[0]

        # Even if monitor.view() raises an exception (e.g., severe monitor error), /sub/<token> still serves 200!
        with patch.object(self.httpd.monitor, 'view', side_effect=RuntimeError('monitor exploded')):
            st_sub, body_sub, _ = self.req('GET', f'/sub/{token}?client=clash')
            self.assertEqual(st_sub, 200)
            self.assertIn(b'Standalone-SS', body_sub)

        # Read-only Home LAN listener (present in Mac/root server) rejects subscription endpoints cleanly
        if hasattr(self.httpd, 'home'):
            fake_home = type('FakeHome', (), {
                'address': '127.0.0.1',
                'accepts': staticmethod(lambda _ip: True),
                'active': staticmethod(lambda: True),
            })()
            self.httpd.home = fake_home
            try:
                self.assertEqual(self.req('GET', '/gate/subs', cookie=cookie)[0], 403)
                self.assertEqual(self.req('POST', '/gate/subs/nodes', {'action': 'add'}, cookie=cookie)[0], 403)
                self.assertEqual(self.req('GET', f'/sub/{token}?client=clash')[0], 404)
            finally:
                self.httpd.home = None

    def test_trusted_proxy_ip_resolution_and_spoof_rejection(self):
        # 1. Direct untrusted mode ignores all spoofed forwarded headers
        spoofed = {
            'CF-Connecting-IP': '198.51.100.10',
            'X-Forwarded-For': '203.0.113.20, 10.0.0.1',
            'X-Real-IP': '192.0.2.30',
        }
        self.assertEqual(subs_mod.resolve_client_ip(spoofed, '127.0.0.1', trust_proxy=False), '127.0.0.1')

        # 2. Trusted proxy mode follows strict precedence: CF-Connecting-IP > XFF first hop > X-Real-IP > socket
        self.assertEqual(subs_mod.resolve_client_ip(spoofed, '127.0.0.1', trust_proxy=True), '198.51.100.10')
        self.assertEqual(
            subs_mod.resolve_client_ip({'CF-Connecting-IP': 'not-an-ip', 'X-Forwarded-For': '203.0.113.20, 10.0.0.1', 'X-Real-IP': '192.0.2.30'}, '127.0.0.1', trust_proxy=True),
            '203.0.113.20',
        )
        self.assertEqual(
            subs_mod.resolve_client_ip({'X-Forwarded-For': 'bad-hop, 203.0.113.20', 'X-Real-IP': '192.0.2.30'}, '127.0.0.1', trust_proxy=True),
            '192.0.2.30',
        )
        self.assertEqual(
            subs_mod.resolve_client_ip({'X-Real-IP': '[2001:db8::1]'}, '127.0.0.1', trust_proxy=True),
            '2001:db8::1',
        )
        self.assertEqual(
            subs_mod.resolve_client_ip({'CF-Connecting-IP': '::ffff:198.51.100.44'}, '127.0.0.1', trust_proxy=True),
            '198.51.100.44',
        )
        self.assertEqual(subs_mod.resolve_client_ip({}, '127.0.0.1', trust_proxy=True), '127.0.0.1')

        # 3. HTTP end-to-end: default server.py ignores spoofed headers; MONITOR_TRUST_PROXY=1 honors precedence
        cookie = self.login()
        self.req('POST', '/gate/subs/nodes', {
            'action': 'add',
            'node': {'name': 'N1', 'protocol': 'ss', 'server': 'a.example.com', 'port': 8388,
                     'cipher': 'aes-256-gcm', 'password': PLACEHOLDER_SS_PW},
        }, cookie=cookie)
        st, raw_u, _ = self.req('POST', '/gate/subs/export-url', {'client': 'clash'}, cookie=cookie)
        self.assertEqual(st, 200)
        token = json.loads(raw_u)['url'].split('/sub/')[1].split('?')[0]

        with patch.dict(os.environ, {'MONITOR_TRUST_PROXY': '0'}):
            st, _, _ = self.req('GET', f'/sub/{token}', headers={
                'User-Agent': 'Shadowrocket/2.2.50',
                'CF-Connecting-IP': '198.51.100.99',
                'X-Forwarded-For': '203.0.113.99',
                'X-Real-IP': '192.0.2.99',
            })
            self.assertEqual(st, 200)
        ov = json.loads(self.req('GET', '/gate/subs', cookie=cookie)[1])
        ips = [c['ip'] for c in ov['subscriptions'][0]['telemetry']['clients']]
        self.assertEqual(ips, ['127.0.0.1'])

        with patch.dict(os.environ, {'MONITOR_TRUST_PROXY': '1'}):
            self.assertEqual(self.req('GET', f'/sub/{token}', headers={
                'User-Agent': 'ClashMeta/1.18',
                'CF-Connecting-IP': '198.51.100.10',
                'X-Forwarded-For': '203.0.113.10',
            })[0], 200)
            self.assertEqual(self.req('GET', f'/sub/{token}', headers={
                'User-Agent': 'Surge/5.8.0',
                'X-Forwarded-For': '203.0.113.11, 10.0.0.2',
            })[0], 200)
            self.assertEqual(self.req('GET', f'/sub/{token}', headers={
                'User-Agent': 'sing-box/1.11.4',
                'X-Real-IP': '192.0.2.12',
            })[0], 200)

        ov = json.loads(self.req('GET', '/gate/subs', cookie=cookie)[1])
        clients = {c['ip']: c for c in ov['subscriptions'][0]['telemetry']['clients']}
        self.assertEqual(clients['198.51.100.10']['clientLabel'], 'Clash / Mihomo')
        self.assertEqual(clients['203.0.113.11']['clientLabel'], 'Surge')
        self.assertEqual(clients['192.0.2.12']['clientLabel'], 'Sing-box')

        # 4. If nas_server.py exists in this workspace (release/), verify trusted MONITOR_PROXY peer resolves CF-Connecting-IP even without MONITOR_TRUST_PROXY=1
        nas_path = Path(__file__).resolve().parent / 'nas_server.py'
        if nas_path.exists():
            import importlib
            with patch.dict(os.environ, {'MONITOR_INGEST_URL': 'https://mantispa.example.com', 'MONITOR_PROXY': '127.0.0.1', 'MONITOR_TRUST_PROXY': '0'}):
                nas_mod = importlib.import_module('nas_server')
                nas_mod = importlib.reload(nas_mod)
                nas_httpd = server.Server(('127.0.0.1', 0), nas_mod.SiteHandler)
                nas_httpd.monitor = self.httpd.monitor
                nas_httpd.gate = self.httpd.gate
                nas_httpd.subs = self.httpd.subs
                nas_thread = threading.Thread(target=nas_httpd.serve_forever, args=(0.05,), daemon=True)
                nas_thread.start()
                try:
                    con = http.client.HTTPConnection('127.0.0.1', nas_httpd.server_port, timeout=5)
                    con.request('GET', f'/sub/{token}?client=clash', headers={
                        'Host': 'mantispa.example.com',
                        'X-Forwarded-Proto': 'https',
                        'CF-Connecting-IP': '198.51.100.77',
                        'User-Agent': 'Shadowrocket/2.2.52',
                    })
                    res = con.getresponse()
                    res.read()
                    con.close()
                    self.assertEqual(res.status, 200)
                    ov_nas = json.loads(self.req('GET', '/gate/subs', cookie=cookie)[1])
                    nas_ips = [c['ip'] for c in ov_nas['subscriptions'][0]['telemetry']['clients']]
                    self.assertIn('198.51.100.77', nas_ips)
                finally:
                    nas_httpd.shutdown()
                    nas_httpd.server_close()

    def test_ua_classification_xss_sanitization_lru_and_retention(self):
        self.assertEqual(subs_mod.classify_client_ua('Shadowrocket/2.2.50')[0:2], ('shadowrocket', 'Shadowrocket'))
        self.assertEqual(subs_mod.classify_client_ua('clash-verge/1.7.0')[0:2], ('clash', 'Clash / Mihomo'))
        self.assertEqual(subs_mod.classify_client_ua('Surge/5.8.0')[0:2], ('surge', 'Surge'))
        self.assertEqual(subs_mod.classify_client_ua('SFI/1.11.2')[0:2], ('singbox', 'Sing-box'))
        self.assertEqual(subs_mod.classify_client_ua('Mozilla/5.0 Chrome/130.0')[0:2], ('other', 'Browser / Other'))

        dirty = subs_mod.sanitize_ua_summary('<script>alert("xss")</script>\r\n' + 'A' * 120)
        self.assertNotIn('<', dirty)
        self.assertNotIn('>', dirty)
        self.assertNotIn('\r', dirty)
        self.assertNotIn('\n', dirty)
        self.assertLessEqual(len(dirty), 80)

        # Bounded LRU cap (50 devices) + 30-day retention (keeps manually blocked)
        mgr = subs_mod.SubscriptionManager(state_dir=self.state / 'lru_state')
        sub_id = mgr.overview()['subscriptions'][0]['id']
        token = json.loads((self.state / 'lru_state' / 'subs_vault.json').read_bytes())['subscriptions'][0]['token']
        try:
            for i in range(60):
                code, _, _, _ = mgr.export(token, user_agent='Shadowrocket/2.2', client_ip=f'198.51.100.{i + 1}')
                self.assertEqual(code, 200)
            ov = mgr.overview()
            tel = ov['subscriptions'][0]['telemetry']
            self.assertEqual(len(tel['clients']), subs_mod.MAX_TELEMETRY_DEVICES)
            self.assertEqual(tel['totalPulls'], 60)

            # Block one device and age two devices past 30 days: unblocked stale one pruned, blocked one preserved
            blocked_key = tel['clients'][0]['deviceKey']
            unblocked_key = tel['clients'][1]['deviceKey']
            mgr.mutate_clients({'action': 'block', 'subId': sub_id, 'deviceKey': blocked_key})
            old_ts = int(time.time()) - (31 * 86400)
            with mgr._telemetry_lock:
                devs = mgr._telemetry['subscriptions'][sub_id]['devices']
                devs[blocked_key]['lastSeenAt'] = old_ts
                devs[unblocked_key]['lastSeenAt'] = old_ts
            ov2 = mgr.overview()
            keys_after = {c['deviceKey'] for c in ov2['subscriptions'][0]['telemetry']['clients']}
            self.assertIn(blocked_key, keys_after)
            self.assertNotIn(unblocked_key, keys_after)
        finally:
            mgr.close()

    def test_device_limit_warn_vs_block_manual_block_clear_rotate_and_persistence(self):
        cookie = self.login()
        self.req('POST', '/gate/subs/nodes', {
            'action': 'add',
            'node': {'name': 'Edge-SS', 'protocol': 'ss', 'server': 'edge.example.com', 'port': 8388,
                     'cipher': 'aes-256-gcm', 'password': PLACEHOLDER_SS_PW},
        }, cookie=cookie)
        ov0 = json.loads(self.req('GET', '/gate/subs', cookie=cookie)[1])
        sub1_id = ov0['subscriptions'][0]['id']

        # Create a 2nd subscription to verify isolation during token rotation
        st_p2, raw_p2, _ = self.req('POST', '/gate/subs/profiles', {
            'action': 'add', 'name': '家庭备份', 'scope': 'all', 'maxDevices': 5, 'limitAction': 'warn',
        }, cookie=cookie)
        self.assertEqual(st_p2, 200)
        sub2_id = json.loads(raw_p2)['changed']

        vault_path = self.state / 'subs_vault.json'
        vault_data = json.loads(vault_path.read_bytes())
        tok_by_id = {s['id']: s['token'] for s in vault_data['subscriptions']}
        tok1, tok2 = tok_by_id[sub1_id], tok_by_id[sub2_id]

        # 1. Configure sub1: maxDevices=2, limitAction='warn' -> 3rd device still gets 200, overLimit=True
        st, _, _ = self.req('POST', '/gate/subs/profiles', {
            'action': 'edit', 'id': sub1_id, 'maxDevices': 2, 'limitAction': 'warn',
        }, cookie=cookie)
        self.assertEqual(st, 200)
        vault_mtime_before = vault_path.stat().st_mtime_ns

        with patch.dict(os.environ, {'MONITOR_TRUST_PROXY': '1'}):
            for ip in ('198.51.100.10', '198.51.100.11', '198.51.100.12'):
                st, body, hdrs = self.req('GET', f'/sub/{tok1}?client=clash', headers={
                    'CF-Connecting-IP': ip, 'User-Agent': 'ClashMeta/1.18',
                })
                self.assertEqual(st, 200)
                self.assertNotIn(b'198.51.100.', body)  # /sub/* never leaks downstream IP list
            # Also pull sub2 once
            self.assertEqual(self.req('GET', f'/sub/{tok2}?client=clash', headers={
                'CF-Connecting-IP': '203.0.113.50', 'User-Agent': 'Surge/5.8',
            })[0], 200)

        # Verify subs_vault.json was NOT touched by /sub/<token> pulls!
        self.assertEqual(vault_path.stat().st_mtime_ns, vault_mtime_before)

        ov_warn = json.loads(self.req('GET', '/gate/subs', cookie=cookie)[1])
        s1_warn = next(s for s in ov_warn['subscriptions'] if s['id'] == sub1_id)
        self.assertEqual(s1_warn['telemetry']['active24h'], 3)
        self.assertEqual(s1_warn['telemetry']['pulls24h'], 3)
        self.assertTrue(s1_warn['telemetry']['overLimit'])

        # 2. Clear sub1 & switch to limitAction='block' (maxDevices=2)
        self.assertEqual(self.req('POST', '/gate/subs/clients', {'action': 'clear', 'subId': sub1_id}, cookie=cookie)[0], 200)
        self.assertEqual(self.req('POST', '/gate/subs/profiles', {
            'action': 'edit', 'id': sub1_id, 'maxDevices': 2, 'limitAction': 'block',
        }, cookie=cookie)[0], 200)

        with patch.dict(os.environ, {'MONITOR_TRUST_PROXY': '1'}):
            # First 2 devices succeed
            self.assertEqual(self.req('GET', f'/sub/{tok1}?client=shadowrocket', headers={
                'CF-Connecting-IP': '198.51.100.21', 'User-Agent': 'Shadowrocket/2.2.50',
            })[0], 200)
            self.assertEqual(self.req('GET', f'/sub/{tok1}?client=clash', headers={
                'CF-Connecting-IP': '198.51.100.22', 'User-Agent': 'ClashMeta/1.18',
            })[0], 200)

            # 3rd new device is BLOCKED with HTTP 403 + Cache-Control: no-store
            st3, _, hdrs3 = self.req('GET', f'/sub/{tok1}?client=surge', headers={
                'CF-Connecting-IP': '198.51.100.23', 'User-Agent': 'Surge/5.8.0',
            })
            self.assertEqual(st3, 403)
            self.assertIn('no-store', hdrs3.get('Cache-Control', ''))

            # Existing 24h allowed devices MUST continue pulling normally (200)!
            self.assertEqual(self.req('GET', f'/sub/{tok1}?client=shadowrocket', headers={
                'CF-Connecting-IP': '198.51.100.21', 'User-Agent': 'Shadowrocket/2.2.50',
            })[0], 200)

        ov_blk = json.loads(self.req('GET', '/gate/subs', cookie=cookie)[1])
        s1_blk = next(s for s in ov_blk['subscriptions'] if s['id'] == sub1_id)
        self.assertEqual(s1_blk['telemetry']['active24h'], 2)
        self.assertEqual(s1_blk['telemetry']['limitBlocked24h'], 1)
        by_ip = {c['ip']: c for c in s1_blk['telemetry']['clients']}
        self.assertEqual(by_ip['198.51.100.23']['blockedReason'], 'limit_exceeded')
        self.assertEqual(by_ip['198.51.100.23']['blockedCount'], 1)

        # 3. Auth & CSRF guards on /gate/subs/clients
        dev1_key = by_ip['198.51.100.21']['deviceKey']
        self.assertEqual(self.req('POST', '/gate/subs/clients', {'action': 'block', 'subId': sub1_id, 'deviceKey': dev1_key})[0], 401)
        self.assertEqual(self.req('POST', '/gate/subs/clients', {'action': 'block', 'subId': sub1_id, 'deviceKey': dev1_key},
                                  cookie=cookie, headers={'Origin': 'https://evil.invalid'})[0], 403)

        # 4. Manual block on device 1 immediately returns 403, persists 0600 sub_telemetry.json, AND frees slot for device 3!
        st_mb, _, _ = self.req('POST', '/gate/subs/clients', {'action': 'block', 'subId': sub1_id, 'deviceKey': dev1_key}, cookie=cookie)
        self.assertEqual(st_mb, 200)
        tel_path = self.state / 'sub_telemetry.json'
        self.assertTrue(tel_path.exists())
        self.assertEqual(stat.S_IMODE(tel_path.stat().st_mode), 0o600)

        with patch.dict(os.environ, {'MONITOR_TRUST_PROXY': '1'}):
            st_d1, _, hdrs_d1 = self.req('GET', f'/sub/{tok1}?client=shadowrocket', headers={
                'CF-Connecting-IP': '198.51.100.21', 'User-Agent': 'Shadowrocket/2.2.50',
            })
            self.assertEqual(st_d1, 403)
            self.assertIn('no-store', hdrs_d1.get('Cache-Control', ''))
            # Slot freed -> device 3 now succeeds!
            self.assertEqual(self.req('GET', f'/sub/{tok1}?client=surge', headers={
                'CF-Connecting-IP': '198.51.100.23', 'User-Agent': 'Surge/5.8.0',
            })[0], 200)

        # 5. Restart persistence: flush on close & reload SubscriptionManager from disk
        self.httpd.subs.close()
        reloaded = subs_mod.SubscriptionManager(state_dir=self.state)
        self.httpd.subs = reloaded
        ov_reloaded = reloaded.overview()
        s1_rel = next(s for s in ov_reloaded['subscriptions'] if s['id'] == sub1_id)
        rel_by_ip = {c['ip']: c for c in s1_rel['telemetry']['clients']}
        self.assertTrue(rel_by_ip['198.51.100.21']['blocked'])
        self.assertEqual(rel_by_ip['198.51.100.21']['blockedReason'], 'manual')
        self.assertEqual(s1_rel['telemetry']['active24h'], 2)

        # 6. Clear with keepBlocked=True keeps manually blocked device; unblock restores 200
        self.assertEqual(self.req('POST', '/gate/subs/clients', {
            'action': 'clear', 'subId': sub1_id, 'keepBlocked': True,
        }, cookie=cookie)[0], 200)
        ov_kb = json.loads(self.req('GET', '/gate/subs', cookie=cookie)[1])
        s1_kb = next(s for s in ov_kb['subscriptions'] if s['id'] == sub1_id)
        self.assertEqual([c['deviceKey'] for c in s1_kb['telemetry']['clients']], [dev1_key])
        self.assertEqual(s1_kb['telemetry']['totalPulls'], 0)

        self.assertEqual(self.req('POST', '/gate/subs/clients', {
            'action': 'unblock', 'subId': sub1_id, 'deviceKey': dev1_key,
        }, cookie=cookie)[0], 200)
        with patch.dict(os.environ, {'MONITOR_TRUST_PROXY': '1'}):
            self.assertEqual(self.req('GET', f'/sub/{tok1}?client=shadowrocket', headers={
                'CF-Connecting-IP': '198.51.100.21', 'User-Agent': 'Shadowrocket/2.2.50',
            })[0], 200)

        # 7. Rotating sub1 token automatically resets sub1 telemetry & blocklist without affecting sub2!
        self.assertEqual(self.req('POST', '/gate/subs/clients', {
            'action': 'block', 'subId': sub1_id, 'deviceKey': dev1_key,
        }, cookie=cookie)[0], 200)
        self.assertEqual(self.req('POST', '/gate/subs/rotate-token', {
            'confirm': True, 'subId': sub1_id,
        }, cookie=cookie)[0], 200)
        ov_rot = json.loads(self.req('GET', '/gate/subs', cookie=cookie)[1])
        s1_rot = next(s for s in ov_rot['subscriptions'] if s['id'] == sub1_id)
        s2_rot = next(s for s in ov_rot['subscriptions'] if s['id'] == sub2_id)
        self.assertEqual(s1_rot['telemetry']['clients'], [])
        self.assertEqual(s1_rot['telemetry']['totalPulls'], 0)
        self.assertEqual(s2_rot['telemetry']['totalPulls'], 1)
        self.assertEqual(len(s2_rot['telemetry']['clients']), 1)


if __name__ == '__main__':
    unittest.main()
