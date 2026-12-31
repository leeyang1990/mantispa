"""Private source registry. No host, credential or counter URL is exposed by the API."""
from datetime import date
import hashlib
import re
import time

import accounting
import sources as s

TEXT = re.compile(r'[\w\u4e00-\u9fff .()（）·+/-]{1,24}')
IDENT = re.compile(r'[a-zA-Z0-9_-]{1,40}')
META = ('region','os','arch','virtualization','cpu_name','kernel_version','package')
SIZES = ('cpu_cores','mem_total','disk_total','swap_total')


class Invalid(Exception):
    pass


def label(value):
    if not isinstance(value, str) or not TEXT.fullmatch(value.strip()):
        raise Invalid('请输入 1 至 24 个字符的服务名称')
    return value.strip()


def number(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise Invalid('额度或重置日期不在有效范围内')
    return value


def info(fields):
    meta = {k:fields[k] for k in META if isinstance(fields.get(k), str) and len(fields[k])<=120}
    for k in SIZES:
        if type(fields.get(k)) is int and 0 <= fields[k] < 2**53:
            meta[k] = fields[k]
    if fields.get('expired_at'):
        meta['expires'] = date.fromisoformat(fields['expired_at'][:10]).isoformat()
    return meta


def legacy():
    """Only initial migration has fixed names. New installs need no legacy files."""
    if not (s.CONFIG/'sources.json').exists():
        return {}
    tcp, ssh, counter, plan = s.settings()
    hw = s.read('hardware.json') if (s.CONFIG/'hardware.json').exists() else {}
    bill = s.read('bill.json') if (s.CONFIG/'bill.json').exists() else None
    if bill is not None:
        accounting.bill(bill,int(time.time()))
    result = {}
    quotas = plan.get('quotas') or {}
    for key,name in zip(s.HOSTS, ('搬瓦工','华纳云','DMIT')):
        result[key] = dict(kind='vps', name=name, addr=tcp[key], ssh=ssh[key], key=key,
                           meta=info(hw.get(key,{})), day=1, limit=None)
    result['huanacloud']['bandwidth'] = plan['huanacloud_mbps']
    result['dmit'].update(limit=plan['dmit_gib'], day=plan['dmit_day'])
    for key in s.HOSTS:
        if key != 'dmit':
            if f'{key}_gib' in plan:
                result[key]['limit'] = plan[f'{key}_gib'] or None
            if f'{key}_day' in plan:
                result[key]['day'] = plan[f'{key}_day']
        if key in quotas:
            q = quotas[key]
            if 'limit_gib' in q:
                result[key]['limit'] = q['limit_gib'] or None
            if 'day' in q:
                result[key]['day'] = q['day']
    if bill:
        result['bandwagon']['bill'] = bill
    result['jms'] = dict(kind='jms', name='Just My Socks', meta=info(hw.get('jms',{})),
                         nodes={k:tcp[k] for k in s.NODES}, counter=counter, day=plan['jms_day'])
    return result


def parse(raw):
    kind = raw['kind']
    item = dict(kind=kind, name=label(raw['name']), meta=info(raw.get('meta',{})),
                day=number(raw.get('day',1),1,31))
    if kind == 'vps':
        item.update(addr=s.endpoint(raw['tcp']),limit=number(raw.get('limit',0),0,4000000) or None)
        if 'ssh' in raw:
            ssh = raw['ssh']
            ident = ssh['identity']
            if not IDENT.fullmatch(ident) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,30}',ssh['user']):
                raise ValueError
            s.check(s.CONFIG/(ident+'_ed25519'))
            s.check(s.CONFIG/'known_hosts')
            item.update(key=ident,ssh=(*s.endpoint(dict(ip=item['addr'][0],port=ssh['port'])),ssh['user']))
        if raw.get('bill') is not None:
            if not raw['bill']:
                raise ValueError
            accounting.bill(raw['bill'],int(time.time()))
            item['bill']=raw['bill']
        if 'bandwidth' in raw:
            item['bandwidth']=number(raw['bandwidth'],1,1000000)
    elif kind == 'jms':
        match=s.COUNTER.fullmatch(raw['counter'])
        if not match or match[1]!=raw['counter_host'] or set(raw['nodes'])!=set(s.NODES):
            raise ValueError
        item.update(counter=match.groups(),nodes={k:s.endpoint(raw['nodes'][k]) for k in s.NODES})
        if len(set(item['nodes'].values()))!=len(s.NODES):
            raise ValueError
    else:
        raise ValueError
    return item


def discover():
    root=s.CONFIG/'services'
    found=legacy()
    invalid=0
    if root.exists():
        s.check(root, True)
        for path in sorted(root.glob('*.json')):
            try:
                if not IDENT.fullmatch(path.stem):
                    raise ValueError
                ident='p'+hashlib.sha256(path.name.encode()).hexdigest()[:16]
                found[ident]=parse(s.read('services/'+path.name))
            except (Invalid,TypeError,ValueError,KeyError,OSError,AttributeError,RecursionError):
                invalid+=1
    return found,invalid


def record(key,profile):
    result=dict(id=key,name=profile['name'],kind=profile['kind'])
    if profile['kind']=='jms':
        result['day']=profile['day']
    if 'expires' in profile['meta']:
        result['expires']=profile['meta']['expires']
    if profile['kind']=='vps' and not profile.get('bill'):
        result.update(limit=profile.get('limit') or 0,day=profile['day'])
    return result


def read_target(value, label):
    try:
        ip,port=value.split(':')
        if not re.fullmatch(r'[0-9]{1,5}',port):
            raise ValueError
        ip,port=s.endpoint(dict(ip=ip,port=int(port)))
        return dict(ip=ip,port=port)
    except (ValueError,AttributeError,TypeError):
        raise Invalid(label+' 请填写公网 IPv4 和端口') from None


def subscription(values, name, day, previous=None):
    """Build private JMS inputs. Blank edit fields keep their server-side values."""
    if not isinstance(values,dict) or set(values)-{'counter',*s.NODES}:
        raise Invalid('订阅信息无效')
    old=previous or {}
    link=values.get('counter','')
    if link=='' and old.get('counter'):
        link='https://'+''.join(old['counter'])
    match=s.COUNTER.fullmatch(link) if isinstance(link,str) and len(link)<=768 else None
    if not match or len(match[1])>253 or not re.fullmatch(
            r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',match[1]):
        raise Invalid('请填写官方 HTTPS 流量计数链接')
    nodes={}
    for node in s.NODES:
        value=values.get(node,'')
        if value=='' and node in old.get('nodes',{}):
            ip,port=old['nodes'][node]
            nodes[node]=dict(ip=ip,port=port)
        else:
            nodes[node]=read_target(value,node.upper())
    if len({(v['ip'],v['port']) for v in nodes.values()})!=len(s.NODES):
        raise Invalid('六个节点的地址和端口组合不能重复')
    return dict(kind='jms',name=label(name),day=number(day,1,31),counter_host=match[1],
                counter=link,nodes=nodes,meta=old.get('meta',{}))


def endpoints(key,profile):
    if profile.get('push'):
        return {}
    if profile['kind']=='vps':
        return {key:profile['addr']}
    return {node if key=='jms' else key+'_'+node:addr for node,addr in profile['nodes'].items()}


def validate_change(action, incoming, records, available):
    if action=='reorder':
        if set(incoming)-{'action','order','revision'}:
            raise Invalid('存在未知字段')
        order=incoming.get('order')
        if not isinstance(order,list) or not all(isinstance(x,str) for x in order):
            raise Invalid('排序列表无效')
        if records and not order:
            raise Invalid('排序列表不能为空')
        by_id={r['id']:r for r in records}
        seen=set()
        ordered=[]
        for sid in order:
            if sid in seen:
                raise Invalid('排序列表包含重复服务')
            if sid not in by_id:
                raise Invalid('排序列表包含无效服务')
            seen.add(sid)
            ordered.append(by_id[sid])
        for row in records:
            if row['id'] not in seen:
                ordered.append(row)
        return ordered
    sid=incoming.get('id')
    if not isinstance(sid,str):
        raise Invalid('请选择一个采集来源')
    existing=next((r for r in records if r['id']==sid),None)
    if action=='remove':
        if not existing or incoming.get('confirm') is not True:
            raise Invalid('请确认解除此服务的监控')
        return [r for r in records if r is not existing]
    if action not in ('add','edit') or sid not in available:
        raise Invalid('采集来源已失效，请重新选择')
    if action=='add' and existing:
        raise Invalid('该服务已在监控中')
    if action=='edit' and not existing:
        raise Invalid('该服务已移除')
    item=available[sid]
    entry=record(sid,item)
    if set(incoming)-{'action','id','name','kind','limit','day','expires','revision',
                      'zone','direction','port','unlimited','push'}:
        raise Invalid('存在未知字段')
    if incoming.get('kind') != item['kind']:
        raise Invalid('服务类型与来源不符')
    entry['name']=label(incoming.get('name'))
    if item['kind']=='jms':
        entry['day']=number(incoming.get('day',item['day']),1,31)
    elif item['kind']=='vps':
        if item.get('push'):
            from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
            zone=incoming.get('zone','Asia/Shanghai')
            if not isinstance(zone,str) or not re.fullmatch(r'[A-Za-z0-9/_+\-]{1,50}',zone):
                raise Invalid('时区无效')
            try:
                ZoneInfo(zone)
            except (ValueError,ZoneInfoNotFoundError):
                raise Invalid('时区无效') from None
            direction=incoming.get('direction','both')
            if direction not in ('both','tx','rx'):
                raise Invalid('统计方式无效')
            if type(incoming.get('unlimited',False)) is not bool:
                raise Invalid('请选择有效的流量套餐')
            entry.update(push=True,zone=zone,direction=direction,
                         port=number(incoming.get('port',0),0,65535),
                         unlimited=incoming.get('unlimited') is True)
        expires=incoming.get('expires') or ''
        if expires:
            try:
                entry['expires']=date.fromisoformat(expires).isoformat()
            except (TypeError,ValueError):
                raise Invalid('到期日期无效') from None
        else:
            entry.pop('expires',None)
        if not item.get('bill'):
            entry['limit']=number(incoming.get('limit',entry['limit']),0,4000000)
            entry['day']=number(incoming.get('day',entry['day']),1,31) if entry['limit'] or item.get('push') else 1
            if entry.get('unlimited'):
                entry['limit']=0
    for other in records:
        if other is existing:
            continue
        if entry['name'].casefold()==other['name'].casefold():
            raise Invalid('服务名称已存在')
        profile=available.get(other['id'])
        if not profile:
            continue
        if item.get('addr') and item['addr']==profile.get('addr'):
            raise Invalid('该主机已在监控中')
        if item.get('counter') and item['counter']==profile.get('counter'):
            raise Invalid('该订阅已在监控中')
    if existing:
        return [entry if r is existing else r for r in records]
    return records+[entry]
