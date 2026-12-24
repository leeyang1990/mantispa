"""Short-lived, one-time enrollment. Only the reporter retains its permanent key."""
from hashlib import sha256
import hmac
import os
from pathlib import Path
import re
import secrets
import time

import accounting
import catalog
import sources


def public_url():
    url=os.environ.get('MONITOR_INGEST_URL','http://127.0.0.1:8080').rstrip('/')
    if not re.fullmatch(r'(?:https://[A-Za-z0-9.-]+|http://(?:127\.0\.0\.1|localhost))(?::[0-9]{1,5})?',url):
        raise ValueError
    return url


def script():
    folder=Path(__file__).parent
    helper=(folder/'collector.py').read_text().split("if __name__")[0]
    return (helper+'\n'+(folder/'probe.py').read_text()).encode()


def digest(value):
    return sha256(value.encode('ascii')).hexdigest()


def command(data, sid):
    if not any(r['id']==sid and r.get('push') for r in data['services']):
        raise catalog.Invalid('请先添加 Linux 主机')
    url=public_url()
    code=secrets.token_urlsafe(32)
    data.setdefault('agents',{}).setdefault(sid,{})['invite']=[digest(code),int(time.time())+600]
    # The one-time token goes to stdin, never a URL or the sudo argument list.
    checksum=sha256(script()).hexdigest()
    return (f'd=$(mktemp -d) && python3 -IB -c \'import sys,urllib.request as u; '
            f'sys.stdout.buffer.write(u.urlopen("{url}/probe/agent.py",timeout=15).read(65536))\' > "$d/agent.py" && '
            f'echo "{checksum}  $d/agent.py" | sha256sum -c - >/dev/null && '
            f'printf "%s" "{code}" | $(if [ "$(id -u)" != 0 ]; then echo sudo; fi) '
            f'python3 -IB "$d/agent.py" install {url} && rm -f "$d/agent.py" && rmdir "$d"')


def agent_profile(row):
    return dict(kind='vps',name=row['name'],meta={},day=row.get('day',1),push=True)


class InvalidReport(ValueError):
    def __init__(self,sid):
        self.sid=sid


def accept(data, path, token, body, peer):
    if not re.fullmatch(r'[A-Za-z0-9_-]{43}',token):
        raise PermissionError
    now=int(time.time())
    hashed=digest(token)
    for sid,agent in data.get('agents',{}).items():
        if path=='enroll':
            stored,deadline=agent.get('invite',('',0))
            if deadline<=now:
                continue
        else:
            stored=agent.get('digest','')
        if hmac.compare_digest(hashed,stored):
            break
    else:
        raise PermissionError
    row=next(r for r in data['services'] if r['id']==sid and r.get('push'))
    old=data.setdefault('hosts',{}).get(sid,{})
    if path=='enroll':
        if not re.fullmatch(r'[A-Za-z0-9_-]{43}',body['key']):
            raise ValueError
        old={}
    elif now-agent.get('at',0)<5:
        raise ValueError
    try:
        sample=body['sample']
        sources.validate(sample,now)
        if not isinstance(body['meta'],dict):
            raise ValueError
        meta=catalog.info(body['meta'])
        new=accounting.advance(sid,old,sample,row)
    except (ValueError,TypeError,KeyError):
        if path=='report':
            raise InvalidReport(sid) from None
        raise
    if path=='enroll':
        agent.clear()
        agent['digest']=digest(body['key'])
    new.update(attempted=now,received=now,error=None)
    data['hosts'][sid]=new
    agent.update(at=now,meta=meta)
    try:
        ip,_=sources.endpoint({'ip':peer,'port':1})
        agent['peer']=ip
    except ValueError:
        agent.pop('peer',None)
    return sid
