"""Opt-in integration test inside a disposable, internal-only Docker network."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time


def isolated():
    import http.client
    import server
    import sources
    # Never run installer on the developer's host.
    assert Path('/.dockerenv').exists() and os.getenv('MONITOR_AGENT_TEST')=='yes'
    assert sources.CONFIG==Path('/private') and not sources.CONFIG.exists()
    assert not Path('/run/systemd/system').exists()
    os.umask(0o077)
    sources.CONFIG.mkdir(mode=0o700)
    password=secrets.token_urlsafe(30)
    (sources.CONFIG/'password').write_text(password)
    base='http://127.0.0.1:'+str(server.PORT)
    os.environ['MONITOR_INGEST_URL']=base
    cookie=''

    def call(path,body=None):
        con=http.client.HTTPConnection('127.0.0.1',server.PORT,timeout=3)
        try:
            headers={'Content-Type':'application/json','Cookie':cookie,'Origin':base}
            if isinstance(body,str):
                headers['Content-Type']='text/plain'
            elif body is not None:
                body=json.dumps(body)
            con.request('POST' if body else 'GET','/gate/'+path,body,headers)
            r=con.getresponse()
            content=json.loads(r.read())
            assert r.status==200,(path,r.status)
            if path=='login':
                return r.getheader('Set-Cookie').split(';')[0]
            return content
        finally:
            con.close()

    def start():
        child=subprocess.Popen([sys.executable,'-B','server.py'])
        for _ in range(50):
            time.sleep(.1)
            if child.poll() is not None:
                raise RuntimeError('server failed')
            try:
                return child,call('login',password)
            except OSError:
                pass
        raise TimeoutError

    p,cookie=start()
    try:
        assert call('status')['cards']==[]
        change=dict(action='add',name='Test Linux',kind='vps',push=True,revision=0)
        sid=call('services',change)['changed']
        cmd=call('install',dict(id=sid))['command']
        assert cmd.startswith('d=$(mktemp -d)') and base+'/probe/agent.py' in cmd
        rc=subprocess.run(['/bin/sh'],input=cmd,text=True,capture_output=True,timeout=20)
        if rc.returncode:
            raise RuntimeError('installer failed; no sensitive output logged')
        status=call('status')
        first=status['hosts'][sid]
        assert first['at'] and first['cpu'] is None and first['mem_total']>0
        assert status['cards'][0]['meta']['os']
        print('empty -> create -> install -> first Linux sample OK',flush=True)
        p.terminate()
        p.wait(timeout=8)
        p,cookie=start()
        assert call('status')['hosts'][sid]['at']==first['at']
        for _ in range(45):
            time.sleep(1)
            current=call('status')
            if current['hosts'][sid]['cpu'] is not None:
                break
        else:
            raise AssertionError('no second report')
        assert current['hosts'][sid]['at']>first['at']
        assert current['quotas'][sid]['used'] is not None
        assert current['hosts'][sid]['rx'] is not None
        print('restart, second automatic report, network delta, CPU OK',flush=True)
        update=dict(change,action='edit',revision=1,id=sid,name='Renamed',limit=80)
        assert call('services',update)['cards'][0]['name']=='Renamed'
        delete=dict(id=sid,action='remove',confirm=True,revision=2)
        assert call('services',delete)['cards']==[]
        p.terminate()
        p.wait(timeout=8)
        p,cookie=start()
        assert call('status')['cards']==[]
        print('edit -> remove -> restart empty OK')
    finally:
        p.terminate()
        p.wait(timeout=8)


def docker(image):
    net='monitor-test-'+secrets.token_hex(5)
    subprocess.run(['docker','network','create','--internal',net],check=True,stdout=subprocess.DEVNULL)
    try:
        assert subprocess.check_output(['docker','network','inspect','-f','{{.Internal}}',net],
                                       text=True).strip()=='true'
        subprocess.run(['docker','run','--rm','--network',net,'--user','0:0','--cap-drop','ALL',
                        '--security-opt','no-new-privileges:true','--env','MONITOR_AGENT_TEST=yes',
                        '--env','HOME=/tmp','-v',str(Path(__file__).resolve())+':/app/test_agent.py:ro',
                        image,'python','-B','test_agent.py','inside'],check=True,timeout=95)
    finally:
        subprocess.run(['docker','network','rm',net],check=True,stdout=subprocess.DEVNULL)


if __name__=='__main__':
    if sys.argv[1:]==['inside']:
        isolated()
    else:
        docker(sys.argv[1])
