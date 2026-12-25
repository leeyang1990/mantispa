"""Explicit local smoke test using an already built image and no external network."""
from pathlib import Path
import subprocess
import sys
import time


def smoke(image):
    root = Path(__file__).resolve().parent
    start = """
import os,sys
from pathlib import Path
sys.path.insert(0,'/checks')
import test_monitor
test_monitor.fixture(Path('/private'))
os.execv(sys.executable, [sys.executable, '-B', 'server.py'])
"""
    inspect = """
import http.client,json,os,pwd
from pathlib import Path
import server
assert pwd.getpwuid(os.getuid()).pw_name=='monitor'
assert not Path('/proc/net/route').read_text().splitlines()[1:]
assert all(p.name not in {'private','state','examples','evidence'} for p in Path('/app').iterdir())
def call(path,pw=None,cookie=''):
    c=http.client.HTTPConnection('127.0.0.1',server.PORT,timeout=2)
    c.request('POST' if pw else 'GET',path,pw,{'Cookie':cookie,'Content-Type':'text/plain',
        'Origin':f'http://127.0.0.1:{server.PORT}'})
    r=c.getresponse()
    data=r.read()
    c.close()
    return r,data
assert call('/')[0].status==200
r,mbody=call('/manifest.webmanifest')
assert r.status==200 and json.loads(mbody)['display']=='standalone'
r,_=call('/sw.js')
assert r.status==200 and r.getheader('Service-Worker-Allowed')=='/'
for icon in ('/icon-192.png','/icon-512.png','/icon-maskable-512.png','/apple-touch-icon.png'):
    ir,ibody=call(icon)
    assert ir.status==200 and ir.getheader('Content-Type')=='image/png' and ibody.startswith(b'\\x89PNG')
assert call('/gate/status')[0].status==401
pw=Path('/private/password').read_bytes()
r,_=call('/gate/login',pw)
assert r.status==200
r,body=call('/gate/status',cookie=r.getheader('Set-Cookie').split(';')[0])
assert r.status==200 and pw not in body and b'192.0.2.' not in body
d=json.loads(body)
assert len(d['quotas'])==4 and len(d['tcp'])==9
assert d['history'] and all(v['latest']=='failed' for v in d['tcp'].values())
assert d['quotas']['jms']['used'] is None and d['quotas']['jms']['error']
assert all(not h['at'] and h['error'] for h in d['hosts'].values())
print('isolated container: startup, authorization, nine failure records and absent data OK')
"""
    cid = subprocess.check_output([
        'docker','run','--detach','--network','none','--read-only','--cap-drop','ALL',
        '--security-opt','no-new-privileges:true','--pids-limit','64',
        '--tmpfs','/private:rw,uid=99,gid=100,mode=0700',
        '--tmpfs','/state:rw,uid=99,gid=100,mode=0700',
        '-v',str(root/'test_monitor.py')+':/checks/test_monitor.py:ro',
        '-v',str(root/'examples')+':/checks/examples:ro',
        image,'python','-B','-c',start],text=True).strip()
    try:
        assert subprocess.check_output(['docker','inspect','--format',
                                        '{{.HostConfig.NetworkMode}}',cid],text=True).strip()=='none'
        for _ in range(15):
            time.sleep(1)
            result = subprocess.run(['docker','exec',cid,'python','-B','-c',inspect],
                                    capture_output=True, text=True)
            if result.returncode==0:
                print(result.stdout.strip())
                break
        else:
            raise SystemExit('Container test failed: '+result.stderr[-600:])
    finally:
        subprocess.run(['docker','rm','-f',cid],check=True,stdout=subprocess.DEVNULL)


if __name__=='__main__':
    smoke(sys.argv[1])
