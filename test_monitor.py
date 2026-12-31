"""Offline tests. All network destinations are mocked except HTTP on loopback."""
from datetime import datetime
import http.client
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch, Mock

import access
import accounting as a
import monitor
import server
import sources as s

PLAN = dict(dmit_day=5, jms_day=7, huanacloud_mbps=10, dmit_gib=256)
IDS = s.HOSTS + s.NODES
ROOT = Path(__file__).resolve().parent


def epoch(iso):
    return int(datetime.fromisoformat(iso).timestamp())


BASE = epoch('2001-01-10T12:00:00+00:00')


def sample(delta=0):
    return dict(at=BASE+delta, boot='a'*36, uptime=200+delta, nic='eth0', bits=64,
                rx=100+delta*2, tx=100+delta*3, mem=32, disk=18, ticks=1000+4*delta,
                idle=100+delta)


def fixture(folder):
    folder.mkdir(mode=0o700, exist_ok=True)
    for src in (ROOT/'examples').glob('*.example'):
        (folder/src.stem).write_bytes(src.read_bytes())
    for key in s.HOSTS:
        (folder/(key+'_ed25519')).write_bytes(b'')
    (folder/'known_hosts').write_bytes(b'')
    password = secrets.token_urlsafe(24).encode()
    (folder/'password').write_bytes(password)
    for p in folder.iterdir():
        p.chmod(0o600)
    return password


class Counting(unittest.TestCase):
    def test_baseline_and_zero(self):
        first = a.advance('dmit', {}, sample(), PLAN)
        self.assertIsNone(first['used'])
        self.assertIsNone(first['rates']['cpu'])
        second = a.advance('dmit', first, sample(30), PLAN)
        self.assertEqual(second['used'], 150)
        self.assertEqual(second['rates'], dict(cpu=75, rx=2, tx=3))
        quiet = a.advance('dmit', first, dict(sample(30), rx=100, tx=100), PLAN)
        self.assertEqual(quiet['used'], 0)
        self.assertIsNone(a.metered('huanacloud', quiet, BASE+30, PLAN)['limit'])

    def test_gap_restart_counter_drop(self):
        first = a.advance('dmit', {}, sample(), PLAN)
        late = a.advance('dmit', first, sample(140), PLAN)
        self.assertIsNone(late['rates']['rx'])
        self.assertEqual(late['used'], 700)
        for change in [dict(boot='b'*36), dict(nic='eth1'), dict(rx=1)]:
            next_row = a.advance('dmit', late, dict(sample(170), **change), PLAN)
            self.assertTrue(next_row['gaps'])
            self.assertEqual(next_row['used'], 700)
            self.assertIsNone(next_row['rates']['rx'])
        self.assertEqual(a.change(2**32-5, 3, 32), 8)
        with self.assertRaises(ValueError):
            a.advance('dmit', late, sample(), PLAN)

    def test_reset_and_la_clock(self):
        for month, hour in [('02',8),('07',7)]:
            edge = epoch(f'2001-{month}-07T0{hour}:00:00+00:00')
            self.assertEqual(a.period(edge, 7, a.LA)[0], edge)
            self.assertTrue(a.subscription({'at':edge-1},edge,PLAN)['expired'])
        edge = epoch('2002-01-05T00:00:00+00:00')
        old = a.advance('dmit', {}, dict(sample(), at=edge-10), PLAN)
        new = a.advance('dmit', old, dict(sample(30), at=edge+20), PLAN)
        self.assertIsNone(new['used'])
        self.assertIsNone(a.metered('dmit', old, edge, PLAN)['at'])
        self.assertEqual(a.period(edge, 5, a.UTC)[1], '2002-02-05')
        cn = epoch('2001-02-28T16:00:00+00:00')
        self.assertEqual(a.period(cn,1,a.CN)[0],cn)

    def test_month_end_and_year_rollover(self):
        for today, following in [('2001-01-28','2001-02-28'),('2001-02-27','2001-02-28'),
                                 ('2001-02-28','2001-03-28'),('2000-02-29','2000-03-28'),
                                 ('2001-12-31','2002-01-28')]:
            with self.subTest(today=today):
                at = epoch(today+'T12:00:00+00:00')
                self.assertEqual(a.period(at,28,a.UTC)[1],following)

    def test_clamped_reset_days_29_30_31_and_boundaries(self):
        cases = [
            # (reset_day, iso_at, expected_start_iso, expected_next_date, zone)
            (31, '2026-12-31T00:00:00+00:00', '2026-12-31T00:00:00+00:00', '2027-01-31', a.UTC),
            (31, '2026-12-31T12:00:00+00:00', '2026-12-31T00:00:00+00:00', '2027-01-31', a.UTC),
            (31, '2027-01-30T23:59:59+00:00', '2026-12-31T00:00:00+00:00', '2027-01-31', a.UTC),
            (31, '2027-01-31T00:00:00+00:00', '2027-01-31T00:00:00+00:00', '2027-02-28', a.UTC),
            (31, '2027-01-31T12:00:00+00:00', '2027-01-31T00:00:00+00:00', '2027-02-28', a.UTC),
            (31, '2027-02-15T12:00:00+00:00', '2027-01-31T00:00:00+00:00', '2027-02-28', a.UTC),
            (31, '2027-02-27T23:59:59+00:00', '2027-01-31T00:00:00+00:00', '2027-02-28', a.UTC),
            (31, '2027-02-28T00:00:00+00:00', '2027-02-28T00:00:00+00:00', '2027-03-31', a.UTC),
            (31, '2027-02-28T12:00:00+00:00', '2027-02-28T00:00:00+00:00', '2027-03-31', a.UTC),
            (31, '2027-04-29T23:59:59+00:00', '2027-03-31T00:00:00+00:00', '2027-04-30', a.UTC),
            (31, '2027-04-30T00:00:00+00:00', '2027-04-30T00:00:00+00:00', '2027-05-31', a.UTC),
            (31, '2027-04-30T12:00:00+00:00', '2027-04-30T00:00:00+00:00', '2027-05-31', a.UTC),
            (31, '2028-02-28T23:59:59+00:00', '2028-01-31T00:00:00+00:00', '2028-02-29', a.UTC),
            (31, '2028-02-29T00:00:00+00:00', '2028-02-29T00:00:00+00:00', '2028-03-31', a.UTC),
            (31, '2028-02-29T12:00:00+00:00', '2028-02-29T00:00:00+00:00', '2028-03-31', a.UTC),
            (30, '2027-02-15T12:00:00+00:00', '2027-01-30T00:00:00+00:00', '2027-02-28', a.UTC),
            (30, '2027-02-28T00:00:00+00:00', '2027-02-28T00:00:00+00:00', '2027-03-30', a.UTC),
            (30, '2027-04-30T00:00:00+00:00', '2027-04-30T00:00:00+00:00', '2027-05-30', a.UTC),
            (30, '2028-02-29T00:00:00+00:00', '2028-02-29T00:00:00+00:00', '2028-03-30', a.UTC),
            (29, '2027-02-15T12:00:00+00:00', '2027-01-29T00:00:00+00:00', '2027-02-28', a.UTC),
            (29, '2027-02-28T00:00:00+00:00', '2027-02-28T00:00:00+00:00', '2027-03-29', a.UTC),
            (29, '2028-02-28T23:59:59+00:00', '2028-01-29T00:00:00+00:00', '2028-02-29', a.UTC),
            (29, '2028-02-29T00:00:00+00:00', '2028-02-29T00:00:00+00:00', '2028-03-29', a.UTC),
            # Existing normal days unchanged
            (1,  '2027-02-15T12:00:00+00:00', '2027-02-01T00:00:00+00:00', '2027-03-01', a.UTC),
            (18, '2027-02-17T23:59:59+00:00', '2027-01-18T00:00:00+00:00', '2027-02-18', a.UTC),
            (18, '2027-02-18T00:00:00+00:00', '2027-02-18T00:00:00+00:00', '2027-03-18', a.UTC),
            # Non-UTC timezones (Asia/Shanghai & America/Los_Angeles across DST)
            (31, '2027-02-27T16:00:00+00:00', '2027-02-28T00:00:00+08:00', '2027-03-31', a.CN),
            (31, '2027-02-27T15:59:59+00:00', '2027-01-31T00:00:00+08:00', '2027-02-28', a.CN),
            (31, '2027-02-28T08:00:00+00:00', '2027-02-28T00:00:00-08:00', '2027-03-31', a.LA),
            (31, '2027-03-31T07:00:00+00:00', '2027-03-31T00:00:00-07:00', '2027-04-30', a.LA),
        ]
        for day_num, at_iso, start_iso, next_date, zone in cases:
            with self.subTest(day=day_num, at=at_iso, zone=str(zone)):
                start, end = a.period(epoch(at_iso), day_num, zone)
                self.assertEqual(start, epoch(start_iso))
                self.assertEqual(end, next_date)
        for bad_day in (0, -1, 32, 99, True, '31'):
            with self.assertRaises(ValueError):
                a.period(epoch('2027-01-15T00:00:00+00:00'), bad_day, a.UTC)

    def test_stale_and_unknown(self):
        self.assertIsNone(a.bill(None,BASE)['used'])
        b = dict(date='2001-01-01', reset='2001-02-01', used=200, limit=100)
        self.assertTrue(a.bill(b, BASE)['stale'])
        self.assertTrue(a.bill(b, BASE+30*86400)['expired'])
        self.assertTrue(a.host_info(dict(sample=sample()), BASE+101)['stale'])
        self.assertTrue(a.subscription(dict(at=BASE), BASE+661, PLAN)['stale'])
        card=dict(id='jms',kind='jms',keys=list(s.NODES),day=7)
        empty = a.describe({}, [dict(card=card)], BASE, 'test')
        self.assertIsNone(empty['tcp']['s1']['median'])
        self.assertIsNone(empty['quotas']['jms']['used'])

    def test_schema(self):
        s.validate(sample(), BASE)
        for v in [dict(mem=None), dict(disk=float('nan')), dict(rx=-1), dict(nic='lo'),
                  dict(bits=16), dict(at=BASE-101), dict(at=BASE+10)]:
            with self.assertRaises((TypeError,ValueError)):
                s.validate(dict(sample(), **v), BASE)
        good = dict(monthly_bw_limit_b='123', bw_counter_b=0, bw_reset_day_of_month='7')
        self.assertEqual(s.parse_counter(good,7)['used'],0)
        for v in (None, '', True, -1, 0.3, ' 1', 2**53):
            with self.assertRaises(ValueError):
                s.parse_counter(dict(good,bw_counter_b=v),7)
        with self.assertRaises(ValueError):
            s.parse_counter(good, 8)

    def test_tcp_connect_only(self):
        with patch('sources.socket.socket') as socket:
            conn = socket.return_value.__enter__.return_value
            for problem, result in [(TimeoutError,'timeout'),(OSError,'failed')]:
                conn.connect.side_effect = problem
                self.assertEqual(s.tcp_check(('192.0.2.1',8443)), result)
            conn.connect.side_effect = None
            self.assertIsInstance(s.tcp_check(('192.0.2.1',8443)), float)
            conn.settimeout.assert_called_with(5)
            conn.send.assert_not_called()
            conn.sendall.assert_not_called()

    def test_https_does_not_redirect(self):
        with patch('sources.http.client.HTTPSConnection') as cls:
            con = cls.return_value
            con.getresponse.return_value.status = 302
            with self.assertRaises(OSError):
                s.counter(('counter.example.invalid','/'), 7)
            self.assertEqual(con.request.call_count, 1)
            con.close.assert_called_once()

    def test_ssh_output_and_deadline(self):
        with self.assertRaises(PermissionError):
            s.capture([sys.executable,'-c','import sys;sys.exit("timeout-user: Permission denied")'])
        with self.assertRaises(ValueError):
            s.capture([sys.executable,'-c','print("a"*2050)'])
        with self.assertRaises(TimeoutError):
            s.capture([sys.executable,'-c','import time;time.sleep(1)'],timeout=0.05)


class Private(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.private = self.base/'private'
        self.password = fixture(self.private)
        for key, value in [('sources.CONFIG',self.private),('access.CONFIG',self.private),
                           ('monitor.STATE',self.base/'state')]:
            ctx = patch(key,value)
            ctx.start()
            self.addCleanup(ctx.stop)

    def service(self):
        m = monitor.Monitor('test')
        self.addCleanup(m.close)
        return m

    def test_inputs(self):
        tcp, ssh, _, plan = s.settings()
        self.assertEqual(set(tcp),set(IDS))
        self.assertEqual(plan,PLAN)
        cmd = s.command('dmit',ssh['dmit'])
        self.assertIn('-oStrictHostKeyChecking=yes',cmd)
        self.assertEqual(cmd[-1],'snapshot')
        path = self.private/'sources.json'
        cfg = s.read('sources.json')
        cfg['counter_host'] = 'other.example.invalid'
        path.write_text(json.dumps(cfg))
        with self.assertRaises(ValueError):
            s.settings()
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            s.read('sources.json')

    def test_limited_login(self):
        gate = access.Access()
        for _ in range(8):
            self.assertEqual(gate.login(b'')[0],401)
        self.assertEqual(gate.login(self.password)[0],429)
        with patch('access.time.monotonic', return_value=time.monotonic()+61):
            code, token = gate.login(self.password)
        self.assertEqual(code,200)
        with patch('access.time.monotonic',return_value=time.monotonic()+access.LIFETIME+100):
            self.assertFalse(gate.current(token))

    def test_frequency_singleton(self):
        m = self.service()
        with self.assertRaises(BlockingIOError):
            monitor.lock_state()
        with patch.object(m.pool,'submit') as submit:
            m.schedule(BASE)
            self.assertEqual(submit.call_count,5)
            m.schedule(BASE+400)
            self.assertEqual(submit.call_count,5)
            m.busy.clear()
            for n,count in [(29,5),(30,8),(60,12),(299,16),(300,17)]:
                m.schedule(BASE+n)
                m.busy.clear()
                self.assertEqual(submit.call_count,count)
            for _ in range(20):
                m.view()
            self.assertEqual(submit.call_count,17)

    @patch('sources.route_type', return_value='host')
    @patch('sources.tcp_check', return_value=2.0)
    def test_unique_and_thirty(self, check, route):
        m = self.service()
        m.tcp['s1'] = m.tcp['s2']
        m.collect('tcp',BASE)
        self.assertEqual(check.call_count,8)
        with patch.object(m,'measure') as measure:
            for i,v in enumerate([0.8]*29+['timeout','failed',3.2]):
                measure.return_value = 'host',dict.fromkeys(IDS,v)
                m.collect('tcp',BASE+60*(i+1))
        d=m.view()
        self.assertEqual(len(d['history']),30)
        self.assertTrue(d['tcp_stale'])
        self.assertEqual(d['tcp']['s1'],dict(latest=3.2,median=0.8,failures=2,total=30))
        m.close()
        self.assertEqual(self.service().view()['history'], d['history'])

    def test_failure_and_recovery(self):
        m = self.service()
        with patch('sources.snapshot',side_effect=[sample(),TimeoutError,sample(30)]):
            m.collect('dmit',BASE)
            m.collect('dmit',BASE+10)
            self.assertEqual(m.view()['hosts']['dmit']['error'],'timeout')
            m.collect('dmit',BASE+30)
            self.assertIsNone(m.view()['hosts']['dmit']['error'])
        with patch('sources.counter',side_effect=[dict(used=9,limit=20),ValueError,
                                                 dict(used=10,limit=20)]):
            m.collect('jms',BASE)
            m.collect('jms',BASE+300)
            q = m.view()['quotas']['jms']
            self.assertTrue(q['stale'])
            self.assertEqual(q['used'],9)
            m.collect('jms',BASE+600)
            self.assertFalse(m.view()['quotas']['jms']['stale'])

    def add_agent(self,m,name='Example',**options):
        return m.change(dict(action='add',kind='vps',push=True,name=name,
                             revision=m.view()['revision'],**options))

    def test_monitoring_timeout_window_and_recovery(self):
        m=self.service()
        def take(t,value,key='dmit'):
            with patch('sources.snapshot',side_effect=[value]),patch('time.time',return_value=BASE+t):
                m.collect(key,BASE+t)
        def read(t,status,reason):
            with patch('time.time',return_value=BASE+t):
                h=m.view()['hosts']['dmit']
            self.assertEqual((h['presence']['status'],h['presence']['reason']),(status,reason))
            return h

        read(0,'pending','first')
        take(0,TimeoutError)
        read(0,'unknown','no_sample')
        take(30,sample(30))
        read(30,'online','fresh')
        for t in (60,90,120):
            take(t,TimeoutError)
            read(t,'online','retry')
        read(130,'online','retry')
        m.data['history']=[dict(at=BASE+131,route='tunnel',values={'dmit':0.1})]
        read(131,'unknown','unconfirmed')
        take(132,sample(132),'huanacloud')
        h=read(132,'offline','timeouts')
        self.assertEqual(h['presence']['timeouts'],3)
        self.assertEqual(h['presence']['lastSuccess'],BASE+30)
        self.assertTrue(h['stale'])
        self.assertEqual(h['mem'],32)
        read(166,'unknown','paused')
        take(180,TimeoutError)
        self.assertEqual(read(180,'unknown','confirming')['presence']['timeouts'],1)
        for t,exc,why in ((210,PermissionError,'denied'),(240,ValueError,'invalid'),(270,OSError,'failed')):
            take(t,exc)
            self.assertEqual(read(t,'unknown',why)['presence']['timeouts'],0)
        take(300,sample(300))
        self.assertEqual(read(300,'online','fresh')['presence']['lastSuccess'],BASE+300)
        self.assertEqual(len(m.view()['history']),1)

    def test_push_requires_evidence_and_continuous_observation(self):
        m=self.service()
        sid=self.add_agent(m)
        with patch('time.time',return_value=BASE):
            self.assertEqual(m.view()['hosts'][sid]['presence']['reason'],'enroll')
            token=m.issue(sid).split('printf "%s" "')[1].split('"')[0]
            key=secrets.token_urlsafe(32)
            m.receive('enroll',token,dict(key=key,sample=sample(),meta={}), '192.0.2.3')
        def read(t,status,why):
            with patch('time.time',return_value=BASE+t),patch.object(m.pool,'submit'):
                m.schedule(BASE+t)
                p=m.view()['hosts'][sid]['presence']
                self.assertEqual((p['status'],p['reason']),(status,why))
        read(0,'online','fresh')
        read(40,'online','fresh')
        read(70,'online','retry')
        read(100,'online','retry')
        read(101,'unknown','unconfirmed')
        m.data['hosts']['dmit']={'sample':sample(100)}
        read(102,'offline','heartbeat')
        m.data['hosts']['dmit']={'sample':sample(200)}
        read(200,'unknown','observing')
        with patch('time.time',return_value=BASE+210):
            with self.assertRaises(ValueError):
                m.receive('report',key,dict(sample=sample(210),meta=None), '192.0.2.3')
            read(210,'unknown','invalid')
            with self.assertRaises(ValueError):
                m.receive('report',key,dict(sample=sample(0),meta={}), '192.0.2.3')
            read(210,'unknown','invalid')
            m.receive('report',key,dict(sample=sample(210),meta={}), '192.0.2.3')
            read(210,'online','fresh')
            with self.assertRaises(PermissionError):
                m.receive('report',token,{},'192.0.2.3')
            read(210,'online','fresh')

    def test_no_link_inference_from_quota_or_tcp(self):
        card=dict(id='demo',kind='vps',mode='bill',probe=True,keys=['demo'])
        bill=dict(date='2001-01-01',reset='2001-01-20',used=105,limit=100)
        data=dict(hosts={'demo':dict(sample=sample())},
                  history=[dict(at=BASE,route='tunnel',values={'demo':0.2})])
        for change,status in (({},'online'),({'missing':True},'unknown'),({'tcpOnly':True},'tcp')):
            d=a.describe(data,[dict(card=dict(card,**change),bill=bill)],BASE,'test')
            self.assertTrue(d['quotas']['demo']['stale'])
            self.assertEqual(d['hosts']['demo']['presence']['status'],status)
        data['hosts']['demo']['sample']=sample(10)
        d=a.describe(data,[dict(card=card,bill=bill)],BASE,'test')
        self.assertEqual(d['hosts']['demo']['presence']['reason'],'clock')

    def test_agent_enrollment(self):
        m=self.service()
        sid=self.add_agent(m,limit=120,day=2,zone='UTC',port=8443,direction='tx')
        self.assertEqual(len(m.view()['cards']),5)
        def ticket():
            cmd=m.issue(sid)
            return cmd.split('printf "%s" "')[1].split('"')[0]
        old=ticket()
        token=ticket()
        key=secrets.token_urlsafe(32)
        now=int(time.time())
        request=dict(key=key,sample=dict(sample(),at=now),meta={'os':'Linux','secret':token})
        with self.assertRaises(PermissionError):
            m.receive('enroll',old,request,'192.0.2.31')
        m.receive('enroll',token,request,'192.0.2.31')
        with self.assertRaises(PermissionError):
            m.receive('enroll',token,request,'192.0.2.31')
        with self.assertRaises(PermissionError):
            m.receive('report',token,request,'192.0.2.31')
        serialized=json.dumps(m.view())
        for secret in (token,key,'192.0.2.31','secret'):
            self.assertFalse(secret in serialized)
        self.assertIsNone(m.view()['quotas'][sid]['used'])
        self.assertEqual(m.tcp[sid],('192.0.2.31',8443))
        with self.assertRaises(ValueError):
            m.receive('report',key,request,'192.0.2.31')
        with patch('time.time',return_value=now+30):
            request.update(sample=dict(sample(30),at=now+30,load=.5))
            m.receive('report',key,request,'192.0.2.31')
            self.assertEqual(m.view()['quotas'][sid]['used'],90)
            self.assertEqual(m.view()['hosts'][sid]['load'],.5)
        m.close()
        m=self.service()
        self.assertEqual(m.view()['hosts'][sid]['totalTx'],190)
        m.change(dict(action='remove',id=sid,confirm=True,revision=1))
        self.assertNotIn(sid,m.tcp)
        with self.assertRaises(PermissionError):
            m.receive('report',key,request,'192.0.2.31')
        m.close()
        self.assertEqual(len(self.service().view()['cards']),4)

    def test_empty_list_and_jms(self):
        (self.private/'sources.json').unlink()
        m=self.service()
        self.assertEqual(m.view()['cards'],[])
        folder=self.private/'services'
        folder.mkdir(mode=0o700)
        (self.private/'jms.json').rename(folder/'demo.json')
        entry=m.choices()['sources'][0]
        sid=m.change(dict(action='add',kind='jms',id=entry['id'],name='Subscription',revision=0))
        self.assertEqual(len(m.tcp),6)
        with patch('sources.counter',return_value=dict(used=123,limit=1000,reset=7)):
            m.collect(sid,int(time.time()))
        self.assertEqual(m.view()['quotas'][sid]['used'],123)
        self.assertEqual(m.choices()['sources'],[])
        m.change(dict(action='remove',id=sid,confirm=True,revision=1))
        self.assertEqual(m.view()['cards'],[])
        self.assertTrue((folder/'demo.json').exists())
        m.close()
        self.assertEqual(self.service().view()['cards'],[])

    def test_invalid_edit_and_retry(self):
        import catalog
        m=self.service()
        for args in [dict(name=''),dict(name='A'*25),dict(name='<script>'),
                     dict(day=99),dict(direction='bad'),dict(port=65536),dict(limit=-2),
                     dict(zone='../invalid')]:
            with self.assertRaises(catalog.Invalid):
                self.add_agent(m,**args)
        with patch('monitor.save',side_effect=OSError):
            with self.assertRaises(OSError):
                self.add_agent(m)
        self.assertEqual(m.view()['revision'],0)
        sid=self.add_agent(m)
        with self.assertRaises(catalog.Invalid):
            self.add_agent(m)
        with self.assertRaises(catalog.Invalid):
            m.change(dict(action='remove',id=sid,revision=1))
        with self.assertRaises(catalog.Invalid):
            m.change(dict(action='remove',id=sid,revision=0,confirm=True))
        m.change(dict(action='edit',id=sid,kind='vps',name='Changed',revision=1,port=1234))
        self.assertEqual(m.view()['cards'][-1]['name'],'Changed')

    def test_web_subscription_lifecycle(self):
        import catalog
        (self.private/'sources.json').unlink()
        m=self.service()
        example=s.read('jms.json')
        connection={k:f"{a['ip']}:{a['port']}" for k,a in example['nodes'].items()}
        connection['counter']=example['counter']
        add=dict(action='add',kind='jms',name='Demo',connection=connection,day=7,revision=0)
        for invalid in [{},dict(connection,counter='http://invalid'),dict(connection,s1='127.0.0.1:80'),
                        dict(connection,s1=connection['s2']),dict(connection,s1='192.0.2.1:0'),
                        dict(connection,counter=connection['counter']+'#x')]:
            with self.assertRaises(catalog.Invalid):
                m.change(dict(add,connection=invalid))
        sid=m.change(add)
        self.assertEqual(len(m.tcp),6)
        self.assertEqual((self.base/'state/status.json').stat().st_mode & 0o777,0o600)
        self.assertFalse(any(v in json.dumps([m.view(),m.choices()]) for v in
                             ('counter.example','192.0.2.','getbwcounter','REPLACE')))
        with self.assertRaises(catalog.Invalid):
            m.change(dict(add,name='Duplicate',revision=1))
        with patch('sources.counter',return_value=dict(used=22,limit=120,reset=7)) as run:
            m.collect(sid,int(time.time()))
            self.assertTrue(run.call_args.kwargs['public_only'])
        self.assertEqual(m.view()['quotas'][sid]['used'],22)
        m.data['history']=[dict(at=int(time.time()),values={k:2 for k in m.tcp})]
        edit=dict(action='edit',kind='jms',name='New',id=sid,revision=1,day=8,
                  connection={'s2':'192.0.2.177:8081'})
        with patch('monitor.save',side_effect=OSError),self.assertRaises(OSError):
            m.change(edit)
        self.assertEqual(m.view()['revision'],1)
        m.change(edit)
        m.close()
        m=self.service()
        self.assertEqual(m.tcp[sid+'_s2'],('192.0.2.177',8081))
        self.assertEqual(len(m.view()['history'][0]['values']),5)
        self.assertIsNone(m.view()['quotas'][sid]['used'])
        self.assertEqual(m.view()['cards'][0]['day'],8)
        self.assertEqual('https://'+''.join(m.available[sid]['counter']),connection['counter'])
        m.change(dict(action='remove',id=sid,confirm=True,revision=2))
        self.assertNotIn(sid,m.available)
        self.assertNotIn('getbwcounter',(self.base/'state/status.json').read_text())
        m.close()
        self.assertEqual(self.service().view()['cards'],[])

    def test_web_tcp_only(self):
        import catalog
        (self.private/'sources.json').unlink()
        m=self.service()
        new=dict(kind='vps',name='TCP sample',action='add',connection={'tcp':'192.0.2.10:443'},revision=0)
        with self.assertRaises(catalog.Invalid):
            m.change(dict(new,connection={'tcp':'127.0.0.1:1234'}))
        sid=m.change(new)
        self.assertTrue(m.view()['cards'][0]['tcpOnly'])
        self.assertNotIn('192.0.2.',json.dumps(m.view()))
        with self.assertRaises(catalog.Invalid):
            m.change(dict(new,name='Duplicate',revision=1))
        with patch('sources.route_type',return_value='host'),patch('sources.tcp_check',return_value=10):
            m.collect('tcp',int(time.time()))
        self.assertEqual(m.view()['tcp'][sid]['latest'],10)
        m.change(dict(new,id=sid,action='edit',revision=1,connection={'tcp':'192.0.2.11:443'}))
        self.assertIsNone(m.view()['tcp'][sid]['latest'])
        m.close()
        m=self.service()
        self.assertEqual(m.tcp[sid],('192.0.2.11',443))
        m.change(dict(action='remove',id=sid,revision=2,confirm=True))
        self.assertFalse(m.tcp)

    def test_web_counter_public_only(self):
        for ip in ['127.0.0.1','10.0.0.1','169.254.1.1','224.0.0.1']:
            with patch('sources.socket.getaddrinfo',return_value=[(0,0,0,'',(ip,443))]), \
                    patch('sources.socket.create_connection') as connect,self.assertRaises(ValueError):
                s.public_counter_socket('example.invalid',Mock())
            connect.assert_not_called()

    def test_expired_code_and_removed_source(self):
        m=self.service()
        sid=self.add_agent(m)
        token=m.issue(sid).split('printf "%s" "')[1].split('"')[0]
        with patch('time.time',return_value=time.time()+601):
            with self.assertRaises(PermissionError):
                m.receive('enroll',token,{},'192.0.2.1')
        m.change(dict(action='remove',id='bandwagon',revision=1,confirm=True))
        self.assertNotIn('bandwagon',m.tcp)
        self.assertNotIn('bandwagon',m.jobs)
        self.assertTrue((self.private/'bandwagon_ed25519').exists())
        m.close()
        self.assertNotIn('bandwagon',self.service().view()['hosts'])

    def test_http(self):
        httpd=server.Server(('127.0.0.1',0),server.Handler)
        self.addCleanup(httpd.server_close)
        httpd.gate=access.Access()
        httpd.monitor=self.service()
        worker=threading.Thread(target=httpd.serve_forever, args=(0.02,),daemon=True)
        worker.start()
        self.addCleanup(httpd.shutdown)
        def request(path, body=None, headers=None):
            conn=http.client.HTTPConnection('127.0.0.1', httpd.server_port, timeout=2)
            args={'Origin':f'http://127.0.0.1:{httpd.server_port}','Content-Type':'text/plain'}
            conn.request('GET' if body is None else 'POST',path,body,{**args,**(headers or {})})
            res=conn.getresponse()
            payload=res.read()
            conn.close()
            return res,payload
        status,login='/gate/status','/gate/login'
        self.assertEqual(request(status)[0].status,401)
        for path in ['/gate/services','/gate/install']:
            self.assertEqual(request(path,b'{}')[0].status,401)
        self.assertEqual(request('/gate/sources')[0].status,401)
        self.assertEqual(request('/probe/report',b'{}')[0].status,403)
        self.assertEqual(request(login,b'bad')[0].status,401)
        self.assertEqual(request(login,self.password,{'Origin':'null'})[0].status,403)
        self.assertEqual(request(status,headers={'Host':'localhost.invalid'})[0].status,403)
        res,_=request(login,self.password)
        self.assertEqual(res.status,200)
        cookie=res.getheader('Set-Cookie')
        self.assertTrue('HttpOnly' in cookie and 'SameSite=Strict' in cookie)
        headers={'Cookie':cookie.split(';')[0]}
        res,payload=request(status,headers=headers)
        self.assertEqual(res.status,200)
        self.assertIn('no-store',res.getheader('Cache-Control'))
        self.assertEqual(len(json.loads(payload)['quotas']),4)
        for path in ['/','/app.js','/site.css']:
            r,page=request(path)
            self.assertEqual(r.status,200)
            payload+=page
        for term in [self.password,b'192.0.2.',b'counter.example.invalid',b'monitor_read',b'getbwcounter']:
            self.assertFalse(term in payload)
        self.assertEqual(request('/gate/logout',b'',headers)[0].status,200)
        self.assertEqual(request(status,headers=headers)[0].status,401)

    def test_service_reorder_validation_persistence_and_mixed_types(self):
        import catalog
        m=self.service()
        push_sid=self.add_agent(m,name='Probe VPS',limit=200,day=3,zone='UTC',port=8443)
        tcp_sid=m.change(dict(action='add',kind='vps',name='TCP Node',
                              connection={'tcp':'192.0.2.99:443'},revision=m.view()['revision']))
        initial=['bandwagon','huanacloud','dmit','jms',push_sid,tcp_sid]
        self.assertEqual([c['id'] for c in m.view()['cards']],initial)
        rev=m.view()['revision']

        # Invalid reorder inputs must be rejected without mutating revision or order
        for bad in [
            dict(action='reorder',order=initial,revision=rev-1),
            dict(action='reorder',order=initial,revision=True),
            dict(action='reorder',order=[],revision=rev),
            dict(action='reorder',order=['dmit','dmit'],revision=rev),
            dict(action='reorder',order=['dmit','nonexistent'],revision=rev),
            dict(action='reorder',order='dmit',revision=rev),
            dict(action='reorder',order=[123],revision=rev),
            dict(action='reorder',order=['dmit'],revision=rev,extra='bad'),
            dict(action='reorder',order=['dmit'],revision=rev,connection={'tcp':'192.0.2.1:443'}),
        ]:
            with self.assertRaises(catalog.Invalid):
                m.change(bad)
        self.assertEqual(m.view()['revision'],rev)
        self.assertEqual([c['id'] for c in m.view()['cards']],initial)

        # Atomic persistence failure must leave in-memory state untouched
        with patch('monitor.save',side_effect=OSError):
            with self.assertRaises(OSError):
                m.change(dict(action='reorder',order=['dmit','huanacloud','jms',push_sid,tcp_sid,'bandwagon'],revision=rev))
        self.assertEqual(m.view()['revision'],rev)
        self.assertEqual([c['id'] for c in m.view()['cards']],initial)

        # Full reorder across SSH + JMS + push agent + TCP-only services
        full_order=['dmit','huanacloud','jms',push_sid,tcp_sid,'bandwagon']
        changed=m.change(dict(action='reorder',order=full_order,revision=rev))
        self.assertEqual(changed,'order')
        self.assertEqual(m.view()['revision'],rev+1)
        self.assertEqual([c['id'] for c in m.view()['cards']],full_order)
        self.assertEqual((self.base/'state/status.json').stat().st_mode & 0o777,0o600)

        # Partial reorder appends unlisted existing services in original relative order
        changed=m.change(dict(action='reorder',order=[tcp_sid,'dmit'],revision=rev+1))
        self.assertEqual(changed,'order')
        expected_partial=[tcp_sid,'dmit','huanacloud','jms',push_sid,'bandwagon']
        self.assertEqual([c['id'] for c in m.view()['cards']],expected_partial)
        self.assertIn(tcp_sid,m.tcp)
        self.assertIn('dmit',m.jobs)
        self.assertIn('jms',m.jobs)

        # Restart persistence
        m.close()
        m=self.service()
        self.assertEqual([c['id'] for c in m.view()['cards']],expected_partial)
        self.assertEqual(m.view()['revision'],rev+2)

        # Empty services list reorder is a clean no-op
        m.close()
        (self.base/'state/status.json').unlink()
        (self.private/'sources.json').unlink()
        m=self.service()
        self.assertEqual(m.view()['cards'],[])
        self.assertEqual(m.change(dict(action='reorder',order=[],revision=0)),'order')
        self.assertEqual(m.view()['cards'],[])

    def test_http_service_reorder(self):
        httpd=server.Server(('127.0.0.1',0),server.Handler)
        self.addCleanup(httpd.server_close)
        httpd.gate=access.Access()
        httpd.monitor=self.service()
        threading.Thread(target=httpd.serve_forever,args=(0.02,),daemon=True).start()
        self.addCleanup(httpd.shutdown)
        def req(path,body=None,headers=None):
            conn=http.client.HTTPConnection('127.0.0.1',httpd.server_port,timeout=2)
            base_hdr={'Origin':f'http://127.0.0.1:{httpd.server_port}'}
            if body is not None:
                if isinstance(body,dict):
                    body=json.dumps(body).encode()
                    base_hdr['Content-Type']='application/json'
                else:
                    base_hdr['Content-Type']='text/plain'
            conn.request('GET' if body is None else 'POST',path,body,{**base_hdr,**(headers or {})})
            res=conn.getresponse()
            raw=res.read()
            conn.close()
            return res,raw

        # Unauthenticated reorder rejected
        self.assertEqual(req('/gate/services',{'action':'reorder','order':['dmit'],'revision':0})[0].status,401)
        res,_=req('/gate/login',self.password)
        self.assertEqual(res.status,200)
        hdr={'Cookie':res.getheader('Set-Cookie').split(';')[0]}

        desired=['dmit','huanacloud','jms','bandwagon']
        res,raw=req('/gate/services',{'action':'reorder','order':desired,'revision':0},hdr)
        self.assertEqual(res.status,200)
        body=json.loads(raw)
        self.assertEqual(body['changed'],'order')
        self.assertEqual(body['revision'],1)
        self.assertEqual([c['id'] for c in body['cards']],desired)

        # /gate/status reflects new order
        res,raw=req('/gate/status',headers=hdr)
        self.assertEqual(res.status,200)
        self.assertEqual([c['id'] for c in json.loads(raw)['cards']],desired)

        # Stale revision and invalid ID return 409
        self.assertEqual(req('/gate/services',{'action':'reorder','order':desired,'revision':0},hdr)[0].status,409)
        self.assertEqual(req('/gate/services',{'action':'reorder','order':['dmit','bad_id'],'revision':1},hdr)[0].status,409)

    def test_legacy_bandwagon_bill_compat_and_switch_to_metered(self):
        # 1. With bill.json present, bandwagon remains in backward-compatible bill mode
        m = self.service()
        card = next(c for c in m.view()['cards'] if c['id'] == 'bandwagon')
        self.assertEqual(card['mode'], 'bill')
        self.assertIn('bill', m.available['bandwagon'])
        self.assertEqual(m.view()['quotas']['bandwagon']['limit'], 987654321)

        # Simulate pre-existing status.json from bill mode where bandwagon has stale used
        # accumulated from an earlier cycle (since = 2026-12-01 < 2026-12-31T00:00Z).
        t0 = epoch('2026-12-31T11:50:00+00:00')
        old_since = epoch('2026-12-01T00:05:00+00:00')
        m.data.setdefault('hosts', {})['bandwagon'] = dict(
            sample=dict(sample(), at=t0),
            rates=dict(cpu=10.0, rx=1.0, tx=1.0),
            note=None,
            used=1234567890,
            since=old_since,
            gaps=False,
            trend=[],
            received=t0,
            attempted=t0,
            error=None,
        )
        monitor.save(m.data)
        m.close()

        # 2. Remove bill.json and configure bandwagon_gib=500, bandwagon_day=31 in sources.json
        (self.private/'bill.json').unlink()
        cfg = s.read('sources.json')
        cfg.update(bandwagon_gib=500, bandwagon_day=31)
        (self.private/'sources.json').write_text(json.dumps(cfg))
        (self.private/'sources.json').chmod(0o600)

        m = self.service()
        self.assertNotIn('bill', m.available['bandwagon'])
        with patch('time.time', return_value=t0 + 30):
            view = m.view()
            card = next(c for c in view['cards'] if c['id'] == 'bandwagon')
            self.assertEqual(card['mode'], 'metered')
            self.assertEqual(card['limit'], 500)
            self.assertEqual(card['day'], 31)
            q_before = view['quotas']['bandwagon']
            # Old cycle used (since < 2026-12-31T00:00Z) must NOT leak into new period
            self.assertIsNone(q_before['used'])
            self.assertEqual(q_before['limit'], 500 * 2**30)
            self.assertEqual(q_before['next'], '2027-01-31')

        # Collect two fresh samples in the new cycle
        s1 = dict(sample(30), at=t0 + 30)
        s2 = dict(sample(60), at=t0 + 60)
        with patch('sources.snapshot', return_value=s1), patch('time.time', return_value=t0 + 30):
            m.collect('bandwagon', t0 + 30)
        with patch('sources.snapshot', return_value=s2), patch('time.time', return_value=t0 + 60):
            m.collect('bandwagon', t0 + 60)
            q = m.view()['quotas']['bandwagon']
            self.assertFalse(q['stale'])
            self.assertFalse(q.get('expired', False))
            self.assertEqual(q['limit'], 500 * 2**30)
            self.assertEqual(q['used'], 150)
            self.assertEqual(q['limit'] - q['used'], 500 * 2**30 - 150)
            self.assertEqual(q['since'], t0 + 30)
            self.assertEqual(q['next'], '2027-01-31')

        # Editing only expires on bandwagon while inheriting 500/31 keeps current-cycle used intact
        rev = m.view()['revision']
        m.change(dict(action='edit', id='bandwagon', kind='vps', name='搬瓦工',
                      limit=500, day=31, expires='2027-12-31', revision=rev))
        with patch('time.time', return_value=t0 + 65):
            q_after = m.view()['quotas']['bandwagon']
            self.assertEqual(q_after['used'], 150)
            self.assertFalse(q_after['stale'])

        # Restart persists edited limit/day
        m.close()
        m = self.service()
        card = next(c for c in m.view()['cards'] if c['id'] == 'bandwagon')
        self.assertEqual((card['mode'], card['limit'], card['day'], card['expires']),
                         ('metered', 500, 31, '2027-12-31'))

    def test_legacy_generic_quotas_and_web_edit_persistence(self):
        import catalog
        (self.private/'bill.json').unlink()

        # Generic quotas.<host_id>.limit_gib / day with backward-compatible dmit_gib / dmit_day
        cfg = s.read('sources.json')
        cfg['quotas'] = {
            'bandwagon': {'limit_gib': 500, 'day': 31},
            'huanacloud': {'limit_gib': 1000, 'day': 30},
        }
        (self.private/'sources.json').write_text(json.dumps(cfg))
        (self.private/'sources.json').chmod(0o600)

        m = self.service()
        cards = {c['id']: c for c in m.view()['cards']}
        self.assertEqual((cards['bandwagon']['mode'], cards['bandwagon']['limit'], cards['bandwagon']['day']),
                         ('metered', 500, 31))
        self.assertEqual((cards['huanacloud']['mode'], cards['huanacloud']['limit'], cards['huanacloud']['day']),
                         ('metered', 1000, 30))
        self.assertEqual((cards['dmit']['mode'], cards['dmit']['limit'], cards['dmit']['day']),
                         ('metered', 256, 5))
        m.close()

        # Invalid quota day/fields in sources.json must fail validation
        for bad in [
            {'bandwagon_day': 32},
            {'bandwagon_day': 0},
            {'dmit_day': 32},
            {'quotas': {'bandwagon': {'day': 32}}},
            {'quotas': {'unknown_host': {'limit_gib': 100, 'day': 1}}},
            {'quotas': {'bandwagon': {'limit_gib': 100, 'limit': 100}}},
        ]:
            bad_cfg = s.read('sources.json')
            bad_cfg.pop('quotas', None)
            bad_cfg.update(bad)
            (self.private/'sources.json').write_text(json.dumps(bad_cfg))
            (self.private/'sources.json').chmod(0o600)
            with self.assertRaises(ValueError):
                s.settings()

        # Restore clean sources.json (no bandwagon_gib / quotas) and clean state
        clean_cfg = json.loads((ROOT/'examples/sources.json.example').read_text())
        (self.private/'sources.json').write_text(json.dumps(clean_cfg))
        (self.private/'sources.json').chmod(0o600)
        (self.base/'state/status.json').unlink()

        # Start without bill.json -> bandwagon defaults to metered unlimited, editable via Web settings
        m = self.service()
        card = next(c for c in m.view()['cards'] if c['id'] == 'bandwagon')
        self.assertEqual((card['mode'], card['limit'], card['day']), ('metered', 0, 1))

        # Day 0 / 32 rejected, day 29/30/31 accepted and persisted across restart
        for bad_day in (0, 32):
            with self.assertRaises(catalog.Invalid):
                m.change(dict(action='edit', id='bandwagon', kind='vps', name='搬瓦工',
                              limit=500, day=bad_day, revision=m.view()['revision']))
        m.change(dict(action='edit', id='bandwagon', kind='vps', name='搬瓦工',
                      limit=500, day=31, revision=m.view()['revision']))
        # Also verify JMS and push agent accept day=31
        m.change(dict(action='edit', id='jms', kind='jms', name='Just My Socks',
                      day=31, revision=m.view()['revision']))
        push_sid = self.add_agent(m, name='MonthEndVPS', limit=200, day=31, zone='UTC')
        m.close()

        # Restart and verify nothing reverts
        m = self.service()
        cards = {c['id']: c for c in m.view()['cards']}
        self.assertEqual((cards['bandwagon']['mode'], cards['bandwagon']['limit'], cards['bandwagon']['day']),
                         ('metered', 500, 31))
        self.assertEqual(cards['jms']['day'], 31)
        self.assertEqual((cards[push_sid]['limit'], cards[push_sid]['day']), (200, 31))


if __name__=='__main__':
    unittest.main()
