"""Calendar rules and derivations from cumulative Linux counters."""
import calendar
from datetime import datetime
from statistics import median
from zoneinfo import ZoneInfo

from sources import HOSTS, NODES, nat

CN = ZoneInfo('Asia/Shanghai')
LA = ZoneInfo('America/Los_Angeles')
UTC = ZoneInfo('UTC')
FRESH = 100
INTERVAL = 30
MAX_GAP = 45
MIN_TIMEOUTS = 3


def _clamp_day(year, month, day):
    return min(day, calendar.monthrange(year, month)[1])


def _shift_month(year, month, delta):
    total = year * 12 + (month - 1) + delta
    return total // 12, total % 12 + 1


def _month_start(year, month, day, zone):
    return datetime(year, month, _clamp_day(year, month, day), 0, 0, 0, tzinfo=zone)


def period(at, day, zone):
    if type(day) is not int or not 1 <= day <= 31:
        raise ValueError('reset day must be between 1 and 31')
    now = datetime.fromtimestamp(at, zone)
    year, month = now.year, now.month
    start = _month_start(year, month, day, zone)
    if start.timestamp() > at:
        year, month = _shift_month(year, month, -1)
        start = _month_start(year, month, day, zone)
    next_year, next_month = _shift_month(year, month, 1)
    end = _month_start(next_year, next_month, day, zone)
    return int(start.timestamp()), end.date().isoformat()


def _legacy_quota(host, plan):
    q = (plan.get('quotas') or {}).get(host) or {}
    limit = q.get('limit_gib', plan.get(f'{host}_gib'))
    day = q.get('day', plan.get(f'{host}_day', 1))
    return limit, day


def cycle(host, at, plan):
    if plan.get('push'):
        return period(at,plan['day'],ZoneInfo(plan['zone']))
    if 'limit' in plan:
        return period(at, plan['day'], UTC) if plan['limit'] else period(at, 1, CN)
    limit, day = _legacy_quota(host, plan)
    return period(at, day, UTC) if limit else period(at, 1, CN)


def change(a, b, bits):
    if b >= a:
        return b-a
    maximum = 1 << bits
    if a >= maximum*15//16 and b < maximum//16:
        return maximum-a+b
    return None


def advance(host, prev, s, plan):
    """Never allocate bytes from before a reset to the new billing period."""
    old = prev.get('sample')
    start, _ = cycle(host, s['at'], plan)
    prev_since = prev.get('since')
    same_period = bool(old and old['at'] >= start and (prev_since is None or prev_since >= start))
    used = prev.get('used') if same_period else None
    since = prev.get('since') if same_period else s['at']
    gaps = prev.get('gaps', False) if same_period else False
    rates = dict(cpu=None, rx=None, tx=None)
    reason = '等待第二次采样'
    if old:
        dt = s['at']-old['at']
        if dt <= 0:
            raise ValueError
        stable = (s['boot'] == old['boot'] and s['uptime'] >= old['uptime']
                  and abs(s['uptime']-old['uptime']-dt) <= 3)
        if stable and dt <= 100:
            ticks = s['ticks']-old['ticks']
            idle = s['idle']-old['idle']
            if ticks > 0 and 0 <= idle <= ticks:
                rates['cpu'] = 100*(1-idle/ticks)
        if stable and old['nic'] == s['nic'] and old['bits'] == s['bits']:
            rx, tx = (change(old[k], s[k], s['bits']) for k in ('rx', 'tx'))
            if rx is not None and tx is not None:
                if same_period:
                    delta={'both':rx+tx,'tx':tx,'rx':rx}[plan.get('direction','both')]
                    used = (used or 0) + delta
                if dt <= FRESH:
                    rates.update(rx=rx/dt, tx=tx/dt)
                    reason = None if rates['cpu'] is not None else 'CPU 计数异常'
                else:
                    reason = '间隔过长，重新采样'
            else:
                reason, gaps = '网卡计数重置', True
        else:
            reason, gaps = '主机或网卡变化', True
    trend = prev.get('trend', [])[-29:]
    trend.append({**rates, 'at':s['at'], 'mem':s['mem'], 'disk':s['disk'], 'load':s.get('load')})
    return dict(sample=s, rates=rates, note=reason, used=used, since=since, gaps=gaps, trend=trend)


def host_info(state, now):
    s = state.get('sample', {})
    at = s.get('at')
    stale = bool(at and (now-at > FRESH or at > now+5))
    fields = {k: s.get(k) for k in ('mem','disk','uptime','load','cpu_cores','mem_total','disk_total')}
    fields.update(state.get('rates', {}))
    return dict(at=at, stale=stale, error=state.get('error'), note=state.get('note'),
                attempted=state.get('attempted'), totalTx=s.get('tx'), totalRx=s.get('rx'),
                trend=state.get('trend',[]), **fields)


def last_success(state):
    # Older caches have only the remote sample time. Never substitute a failed attempt.
    return state.get('received') or state.get('sample', {}).get('at')


def recent_peer(card, state, now):
    at = state.get('sample', {}).get('at')
    received = last_success(state)
    return (not card.get('missing') and (card.get('push') or card.get('probe'))
            and not state.get('error') and at and -5 <= now-at <= FRESH
            and received and -5 <= now-received <= MAX_GAP)


def presence(card, state, now, peers, watching):
    """Classify the monitoring link. TCP, power state and quota have no vote."""
    at = state.get('sample', {}).get('at')
    received = last_success(state)
    error = state.get('error')
    push = card.get('push')
    count = state.get('timeouts', 0) if error == 'timeout' else 0

    def result(status, reason):
        return dict(status=status, reason=reason, lastSuccess=received, timeouts=count)

    if card.get('missing'):
        return result('unknown', 'missing')
    if not (push or card.get('probe')) or card.get('tcpOnly'):
        return result('tcp', 'tcp')
    if error and error != 'timeout':
        return result('unknown', error)
    if not at:
        if error:
            return result('unknown', 'no_sample')
        return result('pending', 'enroll' if push else 'first')
    if max(at, received) > now+5:
        return result('unknown', 'clock')
    if now-received <= FRESH:
        if now-at > FRESH:
            return result('unknown', 'clock')
        return result('online', 'retry' if error or now-received > MAX_GAP else 'fresh')
    if push:
        if watching is None or now-watching <= FRESH:
            return result('unknown', 'observing')
    else:
        if error != 'timeout' or not 0 <= now-state.get('attempted',0) <= MAX_GAP:
            return result('unknown', 'paused')
        if count < MIN_TIMEOUTS:
            return result('unknown', 'confirming')
    # With no independently fresh, authenticated sample, the panel itself may
    # have lost connectivity. A cached success or tunnel handshake cannot help.
    if not peers.difference({card['id']}):
        return result('unknown', 'unconfirmed')
    return result('offline', 'heartbeat' if push else 'timeouts')


def metered(host, state, now, plan):
    start, end = cycle(host, now, plan)
    at = state.get('sample', {}).get('at')
    since = state.get('since')
    current = (at is not None and start <= at <= now+5
               and (since is None or since >= start))
    if 'limit' in plan:
        limit = (plan.get('limit') or 0)*2**30 or None
    else:
        legacy_gib, _ = _legacy_quota(host, plan)
        limit = (legacy_gib or 0)*2**30 or None
    return dict(used=state.get('used') if current else None, at=at if current else None,
                since=since if current else None,
                gaps=state.get('gaps') if current else False,
                stale=not current or now-at > FRESH or bool(state.get('error')),
                limit=limit, next=end)


def bill(snapshot, now):
    result = dict(at=None, next=None, used=None, limit=None, stale=True, expired=False)
    if not snapshot:
        return result
    taken = datetime.strptime(snapshot['date'], '%Y-%m-%d').date()
    end = datetime.strptime(snapshot['reset'], '%Y-%m-%d').date()
    today = datetime.fromtimestamp(now, CN).date()
    if not taken <= today or end <= taken or not nat(snapshot['limit']):
        raise ValueError
    return dict(at=taken.isoformat(), next=end.isoformat(), used=nat(snapshot['used']),
                limit=snapshot['limit'], stale=today>taken, expired=today>=end)


def subscription(state, now, plan):
    start, end = period(now, plan['jms_day'], LA)
    at = state.get('at')
    expired = bool(at and at < start)
    return dict(at=at, next=end, used=state.get('used'), limit=state.get('limit'),
                error=state.get('error'), attempted=state.get('attempted'), expired=expired,
                stale=bool(not at or now-at > 660 or now < at or expired or state.get('error')))


def describe(data, services, now, source, watching=None):
    """Build the only public projection. No private input object is serialized."""
    history = data.get('history', [])[-30:]
    states = data.get('hosts', {})
    peers = {c['id'] for c in (svc['card'] for svc in services)
             if c['kind']=='vps' and recent_peer(c, states.get(c['id'], {}), now)}
    tcp, hosts, quotas, cards = {}, {}, {}, []
    for svc in services:
        card = svc['card']
        key = card['id']
        cards.append(card)
        for node in card['keys']:
            values = [r['values'][node] for r in history if node in r['values']]
            ok = [v for v in values if type(v) in (int,float)]
            tcp[node] = dict(latest=values[-1] if values else None, total=len(values),
                             median=median(ok) if ok else None, failures=len(values)-len(ok))
        if card['kind']=='jms':
            quotas[key]=subscription(data.get('subscriptions',{}).get(key,{}), now, {'jms_day':card['day']})
        else:
            state=states.get(key,{})
            hosts[key]=host_info(state,now)
            hosts[key]['presence']=presence(card,state,now,peers,watching)
            if card['mode']=='bill':
                quotas[key]=bill(svc.get('bill'),now)
            else:
                quotas[key]=metered(key,state,now,card)
    last=history[-1]['at'] if history else None
    return dict(now=now, source=source, cards=cards, tcp=tcp, hosts=hosts, quotas=quotas,
                revision=data.get('revision',0), storage_error=data.get('storage_error',False),
                history=[dict(at=r['at'],route=r.get('route'),
                              values={k:v for k,v in r['values'].items() if k in tcp}) for r in history],
                tcp_stale=bool(last and (now-last>150 or last>now)))
