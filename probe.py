"""Read-only Linux reporter. No inbound listener or remote command channel."""
from pathlib import Path
import http.client
import json
import os
import re
import secrets
import subprocess
import sys
import time
from urllib.parse import urlsplit

# The server appends this module to the standard snapshot collector for download.


def interface():
    for line in Path('/proc/net/route').read_text().splitlines()[1:]:
        nic, dest, _, flags, *_ = line.split()
        if dest=='00000000' and int(flags,16)&1:
            return nic
    choices=sorted(p.name for p in Path('/sys/class/net').iterdir()
                   if p.name!='lo' and (p/'operstate').is_file() and (p/'operstate').read_text().strip()=='up')
    if len(choices)!=1:
        raise ValueError
    return choices[0]


def identity():
    parts={}
    for line in Path('/etc/os-release').read_text().splitlines():
        name, _, value=line.partition('=')
        parts[name]=value.strip('"')
    return dict(os=parts.get('PRETTY_NAME','Linux'),arch=os.uname().machine,
                kernel_version=os.uname().release)


def post(url,path,key,body):
    target=urlsplit(url)
    if target.scheme=='https':
        con=http.client.HTTPSConnection(target.hostname,target.port,timeout=10)
    elif target.scheme=='http' and target.hostname in ('127.0.0.1','localhost'):
        con=http.client.HTTPConnection(target.hostname,target.port,timeout=10)
    else:
        raise ValueError
    try:
        con.request('POST','/probe/'+path,json.dumps(body).encode(),
                    {'Authorization':'Bearer '+key,'Content-Type':'application/json'})
        r=con.getresponse()
        if r.status!=200:
            raise ValueError
    finally:
        con.close()


def report(cfg):
    post(cfg['url'],'report',cfg['key'],dict(sample=collect(cfg['nic']),meta=identity()))


UNIT="""[Unit]
Description=VPS Monitor read-only metrics
After=network-online.target

[Service]
DynamicUser=yes
LoadCredential=identity:/etc/vps-monitor/identity
ExecStart=/usr/bin/python3 -IB /opt/vps-monitor/probe.py run
Restart=on-failure
RestartSec=30
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
"""


def install(url):
    systemd=Path('/run/systemd/system').is_dir()
    folder=Path('/etc/vps-monitor') if systemd else Path.home()/'.local/share/vps-monitor-agent'
    folder.mkdir(parents=True,mode=0o700,exist_ok=True)
    cred=folder/'identity'
    if cred.exists():
        sys.exit('此用户已安装探针，请先核对原有服务。')
    config=dict(url=url,nic=interface(),key=secrets.token_urlsafe(32))
    body=dict(sample=collect(config['nic']),meta=identity(),key=config['key'])
    token=sys.stdin.readline().strip()
    os.umask(0o077)
    with cred.open('x') as f:
        json.dump(config,f)
    try:
        post(url,'enroll',token,body)
    except Exception:
        cred.unlink()
        raise
    code_dir=Path('/opt/vps-monitor') if systemd else folder
    code_dir.mkdir(mode=0o755,exist_ok=True)
    script=code_dir/'probe.py'
    script.write_bytes(Path(__file__).read_bytes())
    if systemd:
        code_dir.chmod(0o755)
        script.chmod(0o644)
        Path('/etc/systemd/system/vps-monitor.service').write_text(UNIT)
        subprocess.run(['systemctl','daemon-reload'],check=True)
        subprocess.run(['systemctl','enable','--now','vps-monitor.service'],check=True)
    else:
        p=subprocess.Popen([sys.executable,'-IB',str(script),'run'],start_new_session=True,
                           stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        (folder/'pid').write_text(str(p.pid))
        print('未发现 systemd，已在后台启动，重启后需重新启动探针。')
    print('注册和首次上报成功。')


def run():
    location=os.getenv('CREDENTIALS_DIRECTORY') or Path(__file__).parent
    config=json.loads((Path(location)/'identity').read_text())
    while True:
        try:
            report(config)
        except Exception:
            pass
        time.sleep(30)


if __name__=='__main__':
    try:
        if sys.argv[1:] == ['run']:
            run()
        elif len(sys.argv)==3 and sys.argv[1]=='install':
            install(sys.argv[2])
        else:
            sys.exit('请从私有监控页复制安装命令。')
    except Exception:
        sys.exit('探针未能完成启动，请检查系统、网络、授权有效期和服务状态。')
