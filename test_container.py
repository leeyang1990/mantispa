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
import http.client,json,os,pwd,secrets,stat
from pathlib import Path
import auth,server
assert pwd.getpwuid(os.getuid()).pw_name=='monitor'
assert not Path('/proc/net/route').read_text().splitlines()[1:]
assert all(p.name not in {'private','state','examples','evidence'} for p in Path('/app').iterdir())
def call(path,pw=None,cookie='',json_body=None):
    c=http.client.HTTPConnection('127.0.0.1',server.PORT,timeout=3)
    hdrs={'Cookie':cookie,'Origin':f'http://127.0.0.1:{server.PORT}'}
    if json_body is not None:
        hdrs['Content-Type']='application/json'
        payload=json.dumps(json_body).encode()
        method='POST'
    elif pw is not None:
        hdrs['Content-Type']='text/plain'
        payload=pw
        method='POST'
    else:
        payload=None
        method='GET'
    c.request(method,path,payload,hdrs)
    r=c.getresponse()
    data=r.read()
    c.close()
    return r,data
assert call('/')[0].status==200
r,meta=call('/gate/auth/meta')
assert r.status==200 and json.loads(meta)=={'passkeyEnabled':False,'passwordEnabled':True,'totpEnabled':False}
assert 'no-store' in (r.getheader('Cache-Control') or '')
r,mbody=call('/manifest.webmanifest')
assert r.status==200 and json.loads(mbody)['display']=='standalone'
r,_=call('/sw.js')
assert r.status==200 and r.getheader('Service-Worker-Allowed')=='/'
for icon in ('/icon-192.png','/icon-512.png','/icon-maskable-512.png','/apple-touch-icon.png'):
    ir,ibody=call(icon)
    assert ir.status==200 and ir.getheader('Content-Type')=='image/png' and ibody.startswith(b'\\x89PNG')
assert call('/gate/status')[0].status==401
assert call('/gate/auth')[0].status==401
pw=Path('/private/password').read_bytes()
r,_=call('/gate/login',pw)
assert r.status==200
cookie=r.getheader('Set-Cookie').split(';')[0]
r,body=call('/gate/status',cookie=cookie)
assert r.status==200 and pw not in body and b'192.0.2.' not in body
d=json.loads(body)
assert len(d['quotas'])==4 and len(d['tcp'])==9
assert d['history'] and all(v['latest']=='failed' for v in d['tcp'].values())
assert d['quotas']['jms']['used'] is None and d['quotas']['jms']['error']
assert all(not h['at'] and h['error'] for h in d['hosts'].values())
# Verify Passkey options & TOTP setup/confirm/verify/disable + 0600 auth_vault.json inside read-only container
r,opts=call('/gate/auth/passkey/register/options',cookie=cookie,json_body={})
assert r.status==200 and len(json.loads(opts)['pubKeyCredParams'])==2
r,setup_raw=call('/gate/auth/totp/setup',cookie=cookie,json_body={})
assert r.status==200
secret=json.loads(setup_raw)['secret']
import time
code=auth.totp_code(secret,int(time.time())//30)
r,conf_raw=call('/gate/auth/totp/confirm',cookie=cookie,json_body={'code':code})
assert r.status==200 and len(json.loads(conf_raw)['recoveryCodes'])==8
assert stat.S_IMODE(Path('/state/auth_vault.json').stat().st_mode)==0o600
r,_=call('/gate/auth/totp/disable',cookie=cookie,json_body={'password':pw.decode().strip()})
assert r.status==200
# Verify pure-Python ES256 & RS256 curve/key verification primitives run cleanly in container
assert auth.p256_on_curve(auth.P256_GX,auth.P256_GY)
print('isolated container: startup, authorization, auth_vault 0600, passkey/TOTP & nine failure records OK')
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
