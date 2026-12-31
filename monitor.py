"""One scheduler and one private state file. HTTP reads never start collectors."""
from concurrent.futures import ThreadPoolExecutor
import copy
import fcntl
import json
import os
import threading
import time
import secrets

import accounting
import catalog
import enrollment
import sources
from sources import STATE


def save(data):
    tmp=STATE/'status.tmp'
    with tmp.open('w') as f:
        os.fchmod(f.fileno(),0o600)
        json.dump(data,f,allow_nan=False)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(STATE/'status.json')


def lock_state():
    STATE.mkdir(parents=True, mode=0o700, exist_ok=True)
    sources.check(STATE,True)
    handle=(STATE/'run.lock').open('a')
    try:
        fcntl.flock(handle,fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        raise
    return handle


class Monitor:
    def __init__(self, location):
        self.source=location
        self.state_dir=STATE
        self.lock=threading.Lock()
        self.health_listener=None
        self._last_health_push=0.0
        self.watching=self.tick=None
        self.busy=set()
        self.stop=threading.Event()
        self.pool=ThreadPoolExecutor(max_workers=6)
        self.thread=threading.Thread(target=self.run,daemon=True)
        self.instance=lock_state()
        try:
            path=STATE/'status.json'
            self.data=json.loads(path.read_bytes()) if path.exists() else {}
            if self.data.get('source')!=location:
                self.data.update(source=location,history=[])
            if 'jms' in self.data:
                self.data['subscriptions']={'jms':self.data.pop('jms')}
            self.available,self.invalid=catalog.discover()
            for key,profile in self.data.get('connections',{}).items():
                self.available[key]=catalog.parse(profile)
            if 'services' not in self.data:
                # Migrate existing users once. Empty lists stay empty, even after a restart.
                self.data['services']=[catalog.record(k,p) for k,p in self.available.items()
                                       if k in (*sources.HOSTS,'jms')]
                save(self.data)
            self.rebuild()
        except Exception:
            self.instance.close()
            raise

    def rebuild(self):
        self.services=[]
        self.tcp={}
        self.jobs={}
        for row in self.data['services']:
            key=row['id']
            if row.get('push'):
                self.available[key]=enrollment.agent_profile(row)
            p=self.available.get(key)
            endpoints=catalog.endpoints(key,p) if p else {}
            agent=self.data.get('agents',{}).get(key,{})
            if row.get('port') and agent.get('peer'):
                endpoints[key]=(agent['peer'],row['port'])
            self.tcp.update(endpoints)
            p=p or {}
            card=dict(row,keys=list(endpoints),meta=agent.get('meta',p.get('meta',{})),missing=not bool(p),
                      tcpOnly=bool(p.get('addr') and not p.get('ssh') and key in self.data.get('connections',{})),
                      bandwidth=p.get('bandwidth'),day=row.get('day',p.get('day',1)),
                      limit=row['limit'] if 'limit' in row and row['limit'] is not None else (p.get('limit') or 0),
                      mode='bill' if p.get('bill') else 'metered',
                      probe=bool(p.get('ssh') or row.get('push')))
            service=dict(card=card,bill=p.get('bill'))
            self.services.append(service)
            if p.get('counter') or p.get('ssh'):
                self.jobs[key]=(p,card)

    def view(self):
        with self.lock:
            now=int(time.time())
            watching=self.watching if self.tick is not None and 0<=now-self.tick<=accounting.MAX_GAP else None
            result=accounting.describe(self.data,self.services,now,self.source,watching)
            result['localOnly']=enrollment.public_url().startswith('http://')
            return result

    def choices(self):
        found, invalid=catalog.discover()
        with self.lock:
            active={r['id'] for r in self.data['services']}
            return dict(sources=[catalog.record(k,p) for k,p in found.items() if k not in active],
                        invalid=invalid,revision=self.data.get('revision',0))

    def change(self, body):
        if not isinstance(body,dict):
            raise catalog.Invalid('提交内容无效')
        action=body.get('action')
        with self.lock:
            if type(body.get('revision')) is not int or body['revision']!=self.data.get('revision',0):
                raise catalog.Invalid('列表已更新，请重新打开')
            found=dict(self.available)
            if action=='add':
                found.update({k:v for k,v in catalog.discover()[0].items()
                              if k not in self.data.get('connections',{})})
            connection=None
            if 'connection' in body:
                body=body.copy()
                supplied=body.pop('connection')
                kind=body.get('kind')
                if kind not in ('jms','vps') or action not in ('add','edit') or body.get('push'):
                    raise catalog.Invalid('接入方式无效')
                previous=None
                if action=='add':
                    if body.get('id'):
                        raise catalog.Invalid('请选择一种接入方式')
                    body['id']=('j' if kind=='jms' else 't')+secrets.token_hex(10)
                else:
                    previous=found.get(body.get('id'))
                    if not previous or previous['kind']!=kind:
                        raise catalog.Invalid('采集来源已失效')
                if kind=='jms':
                    connection=catalog.subscription(supplied,body.get('name'),body.get('day'),previous)
                else:
                    if previous and (body['id'] not in self.data.get('connections',{}) or not previous.get('addr')):
                        raise catalog.Invalid('请保留原有的主机接入方式')
                    if not isinstance(supplied,dict) or set(supplied)!={'tcp'}:
                        raise catalog.Invalid('请填写授权监测的 TCP 目标')
                    connection=dict(kind='vps',name=catalog.label(body.get('name')),
                                    tcp=catalog.read_target(supplied['tcp'],'TCP'))
                found[body['id']]=catalog.parse(connection)
            if action=='add' and body.get('push') is True and body.get('kind')=='vps':
                catalog.label(body.get('name'))
                ident='a'+secrets.token_hex(10)
                body=dict(body,id=ident)
                found[ident]=enrollment.agent_profile(body)
            rows=catalog.validate_change(action,body,self.data['services'],found)
            key='order' if action=='reorder' else body['id']
            new=copy.deepcopy(self.data)
            new.update(services=rows,revision=body['revision']+1)
            if action=='remove':
                new.get('connections',{}).pop(key,None)
                new.get('agents',{}).pop(key,None)
                new.get('hosts',{}).pop(key,None)
                new.get('subscriptions',{}).pop(key,None)
                new.get('starts',{}).pop(key,None)
                nodes=next(s['card']['keys'] for s in self.services if s['card']['id']==key)
                for r in new.get('history',[]):
                    for node in nodes:
                        r['values'].pop(node,None)
                if not rows:
                    new['history']=[]
                    new.get('starts',{}).pop('tcp',None)
            elif action=='edit':
                before=next(r for r in self.data['services'] if r['id']==key)
                after=next(r for r in rows if r['id']==key)
                if before['kind']=='jms':
                    old=self.available[key]
                    current=found[key]
                    if old['counter']!=current['counter'] or before.get('day',old['day'])!=after['day']:
                        new.get('subscriptions',{}).pop(key,None)
                        new.get('starts',{}).pop(key,None)
                    old_nodes=catalog.endpoints(key,old)
                    for node,addr in catalog.endpoints(key,current).items():
                        if old_nodes[node]!=addr:
                            for r in new.get('history',[]):
                                r['values'].pop(node,None)
                old_profile=self.available.get(key) or {}
                before_day=before.get('day',old_profile.get('day',1))
                before_limit=before.get('limit',old_profile.get('limit') or 0)
                if (before_day!=after.get('day')
                        or any(before.get(k)!=after.get(k) for k in ('zone','direction'))
                        or (not before.get('push') and bool(before_limit)!=bool(after.get('limit')))):
                    new.get('hosts',{}).pop(key,None)
                if (before.get('port')!=after.get('port') or
                        self.available[key].get('addr')!=found[key].get('addr')):
                    for r in new.get('history',[]):
                        r['values'].pop(key,None)
            if connection is not None:
                new.setdefault('connections',{})[key]=connection
            save(new)
            if action=='remove':
                self.available.pop(key,None)
            elif action=='add' or connection is not None:
                self.available[key]=found[key]
            self.data=new
            self.rebuild()
            changed=key
        self._notify_health()
        return changed

    def issue(self,key):
        with self.lock:
            new=copy.deepcopy(self.data)
            command=enrollment.command(new,key)
            save(new)
            self.data=new
            return command

    def receive(self,path,token,body,peer):
        with self.lock:
            new=copy.deepcopy(self.data)
            try:
                enrollment.accept(new,path,token,body,peer)
            except enrollment.InvalidReport as error:
                # Only a verified reporting identity can mark its own source invalid.
                state=self.data.get('hosts',{}).get(error.sid)
                if state:
                    state.update(error='invalid',attempted=int(time.time()))
                raise
            save(new)
            self.data=new
            self.rebuild()
        self._notify_health()

    def known_exit_ips(self):
        """Return a pure-local {normalized_ip: service_name} map for exit translation (no network/DNS)."""
        import ipaddress
        found = {}

        def record(raw_ip, label):
            if not isinstance(raw_ip, str) or not label:
                return
            text = raw_ip.strip()
            if not text or len(text) > 128:
                return
            if text.startswith('['):
                end = text.find(']')
                if end < 0:
                    return
                text = text[1:end]
            elif text.count(':') == 1:
                host, port = text.rsplit(':', 1)
                if port.isdigit():
                    text = host
            try:
                ip = ipaddress.ip_address(text)
            except ValueError:
                return
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            found.setdefault(ip.compressed, label)

        def scan_ip_fields(obj, label):
            if not isinstance(obj, dict):
                return
            for field in ('peer', 'ip', 'ipv4', 'ipv6', 'public_ip', 'public_ipv4', 'public_ipv6'):
                val = obj.get(field)
                if isinstance(val, str):
                    record(val, label)
            ips = obj.get('ips')
            if isinstance(ips, (list, tuple)):
                for item in ips:
                    if isinstance(item, str):
                        record(item, label)

        with self.lock:
            services = list(self.data.get('services', []))
            agents = self.data.get('agents', {})
            connections = self.data.get('connections', {})
            hosts = self.data.get('hosts', {})
            for row in services:
                sid = row.get('id', '')
                name = str(row.get('name') or sid).strip()
                if not sid or not name:
                    continue
                profile = self.available.get(sid) or {}
                addr = profile.get('addr')
                if isinstance(addr, (tuple, list)) and addr:
                    record(addr[0], name)
                ssh = profile.get('ssh')
                if isinstance(ssh, (tuple, list)) and ssh:
                    record(ssh[0], name)
                nodes = profile.get('nodes')
                if isinstance(nodes, dict):
                    for n_addr in nodes.values():
                        if isinstance(n_addr, (tuple, list)) and n_addr:
                            record(n_addr[0], name)
                agent = agents.get(sid)
                if isinstance(agent, dict):
                    scan_ip_fields(agent, name)
                    scan_ip_fields(agent.get('meta'), name)
                conn = connections.get(sid)
                if isinstance(conn, dict):
                    scan_ip_fields(conn, name)
                    tcp = conn.get('tcp')
                    if isinstance(tcp, dict):
                        scan_ip_fields(tcp, name)
                    cnodes = conn.get('nodes')
                    if isinstance(cnodes, dict):
                        for cn in cnodes.values():
                            scan_ip_fields(cn, name)
                host_state = hosts.get(sid)
                if isinstance(host_state, dict):
                    scan_ip_fields(host_state, name)
        return found

    def _notify_health(self):
        listener=self.health_listener
        if not listener:
            return
        try:
            import subscriptions
            listener(subscriptions.health_from_monitor_view(self.view()))
            known_listener=getattr(self,'known_ips_listener',None)
            if known_listener:
                known_listener(self.known_exit_ips())
        except Exception:
            pass

    def run(self):
        while not self.stop.is_set():
            now_int=int(time.time())
            self.schedule(now_int)
            mono=time.monotonic()
            if self.health_listener and mono-self._last_health_push>=5.0:
                self._last_health_push=mono
                self._notify_health()
            self.stop.wait(0.5)

    def schedule(self, now):
        with self.lock:
            if self.tick is None or not 0<=now-self.tick<=accounting.MAX_GAP:
                self.watching=now
            self.tick=now
            starts=self.data.setdefault('starts',{})
            periods={'tcp':60} if self.tcp else {}
            periods.update({k:300 if p.get('counter') else accounting.INTERVAL for k,(p,_) in self.jobs.items()})
            due=[]
            for name,interval in periods.items():
                if name in self.busy or 0<=now-starts.get(name,0)<interval:
                    continue
                starts[name]=now
                self.busy.add(name)
                due.append(name)
            if due:
                self.persist()
                for name in due:
                    self.pool.submit(self.collect,name,now,self.data.get('revision',0))

    def persist(self):
        try:
            self.data.pop('storage_error',None)
            save(self.data)
        except OSError:
            self.data['storage_error']=True

    def measure(self):
        targets=self.tcp.copy()
        with ThreadPoolExecutor(max_workers=9) as jobs:
            paths=set(jobs.map(sources.route_type,set(targets.values())))
            route=paths.pop() if len(paths)==1 else 'mixed'
            checks={addr:jobs.submit(sources.tcp_check,addr) for addr in set(targets.values())}
            return route,{name:checks[addr].result() for name,addr in targets.items()}

    def collect(self, name, start, revision=None):
        error=None
        with self.lock:
            if revision is None:
                revision=self.data.get('revision',0)
            if revision!=self.data.get('revision',0) or (name!='tcp' and name not in self.jobs):
                self.busy.discard(name)
                return
            if name!='tcp':
                profile,card=self.jobs[name]
                managed=name in self.data.get('connections',{})
        try:
            if name=='tcp':
                route,value=self.measure()
            elif profile.get('counter'):
                value=sources.counter(profile['counter'],card['day'],public_only=managed)
            else:
                value=sources.snapshot(profile['key'],profile['ssh'])
        except TimeoutError:
            error='timeout'
        except PermissionError:
            error='denied' if name!='tcp' and profile.get('ssh') else 'failed'
        except (ValueError,TypeError,KeyError):
            error='invalid'
        except Exception:
            error='failed'
        with self.lock:
            try:
                if revision!=self.data.get('revision',0):
                    return
                if name=='tcp':
                    rows=self.data.setdefault('history',[])
                    if error:
                        route='unknown'
                        value={k:'failed' for k in self.tcp}
                    if rows and rows[-1].get('route')!=route:
                        rows.clear()
                    rows.append(dict(at=start,values=value,route=route))
                    del rows[:-30]
                elif profile.get('counter'):
                    last=self.data.setdefault('subscriptions',{}).setdefault(name,{})
                    if not error:
                        last.update(value,at=int(time.time()))
                    last.update(error=error,attempted=start)
                else:
                    hosts=self.data.setdefault('hosts',{})
                    last=hosts.setdefault(name,{})
                    if not error:
                        try:
                            hosts[name]=accounting.advance(name,last,value,card)
                            hosts[name]['received']=int(time.time())
                        except ValueError:
                            error='invalid'
                    if error=='timeout':
                        gap=start-last.get('attempted',0)
                        consecutive=(last.get('error')=='timeout' and
                                     accounting.INTERVAL<=gap<=accounting.MAX_GAP)
                        last['timeouts']=last.get('timeouts',0)+1 if consecutive else 1
                    elif error:
                        last.pop('timeouts',None)
                    hosts[name].update(error=error,attempted=start)
                self.persist()
            finally:
                self.busy.discard(name)
        self._notify_health()

    def close(self):
        self.stop.set()
        if self.thread.is_alive():
            self.thread.join()
        self.pool.shutdown()
        self.instance.close()
