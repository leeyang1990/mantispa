"""Optional offline UI regression. All page requests use in-memory responses."""
from pathlib import Path
from urllib.parse import urlsplit
import os

import accounting
from playwright.sync_api import sync_playwright

STATIC = Path(__file__).resolve().parent / 'static'
LOOKS = ('glass', 'obsidian', 'swiss', 'classic', 'activity', 'noc', 'ink', 'pixel', 'ascii', 'terminal')
THEME_COLORS = {
    'glass': '#f2f4f8',
    'obsidian': '#09090b',
    'swiss': '#f8f7f4',
    'classic': '#f7f7f9',
    'ascii': '#efede4',
    'terminal': '#0e151b',
    'activity': '#f3f4f6',
    'noc': '#080f17',
    'ink': '#f4f4ef',
    'pixel': '#d1d4ee',
}


def sample_view(read_only):
    now = 1000000000
    card = dict(id='example', kind='vps', name='示例主机', keys=[], mode='metered',
                push=True, day=1, zone='UTC', direction='both', limit=0, meta={})
    metered = dict(card, id='meter', name='按量主机', keys=['meter'], limit=100,
                   push=False, probe=True)
    unmetered = dict(card, id='free', name='不限量主机', unlimited=True)
    nodes = ['s1','s2','s3','s4','s5','s801']
    sub = dict(id='sub', name='示例订阅', kind='jms', meta={}, keys=nodes, day=1)
    rows = [dict(at=now-60*(29-i), route='tunnel', values={k:i+1 for k in nodes+['meter']}) for i in range(30)]
    rows[-1]['values']['s1'] = 'timeout'
    rows[-2]['values']['meter'] = 'failed'
    sample = dict(at=now-500, cpu_cores=2, mem_total=2**30, mem=60, disk=12, uptime=1800)
    hosts = {'meter':dict(sample=sample, used=15*2**30, error='timeout', rates={'cpu':25},
                          timeouts=4, attempted=now-10),
             'free':dict(sample=dict(sample,at=now))}
    subs = {'sub':dict(at=now, used=2000000000, limit=8000000000)}
    view = accounting.describe(dict(hosts=hosts, subscriptions=subs, history=rows),
                               [dict(card=item) for item in (card,metered,unmetered,sub)], now, 'test')
    view.update(readOnly=read_only, revision=0)
    return view


def exercise(browser, read_only):
    session = False
    disconnected = False
    errors = []
    view = sample_view(read_only)

    def serve(route):
        nonlocal session
        path = urlsplit(route.request.url).path
        assets = {
            '/': 'index.html',
            '/app.js': 'app.js',
            '/site.css': 'site.css',
            '/manifest.webmanifest': 'manifest.webmanifest',
            '/sw.js': 'sw.js',
            '/icon-192.png': 'icon-192.png',
            '/icon-512.png': 'icon-512.png',
            '/icon-maskable-512.png': 'icon-maskable-512.png',
            '/apple-touch-icon.png': 'apple-touch-icon.png',
        }
        if path in assets:
            route.fulfill(path=STATIC / assets[path])
        elif path == '/gate/status':
            if disconnected:
                route.abort()
            else:
                route.fulfill(status=200 if session else 401, json=view if session else {})
        elif path == '/gate/sources' and session and not read_only:
            route.fulfill(json={'sources':[],'invalid':0})
        elif path == '/gate/auth/meta':
            route.fulfill(json={'passkeyEnabled':False,'passwordEnabled':True,'totpEnabled':False})
        elif path == '/gate/auth' and session and not read_only:
            route.fulfill(json={
                'passkeys':[],
                'totp':{'enabled':False,'enabledAt':None,'recoveryRemaining':0},
                'policy':{'passwordDisabled':False,'canDisablePassword':False},
            })
        elif path == '/gate/subs' and session and not read_only:
            stats = {'totalCount':0,'customCount':0,'upstreamCount':0,'demotedCount':0,'excludedCount':0,'surgeSkippedCount':0,'fallbackActive':False,'fallbackReason':'','compiledAt':1000000000,'compileMs':0.1}
            route.fulfill(json={
                'revision':0,'policy':'demote','tokenMask':'••••••••••••','tokenRotatedAt':1000000000,
                'nodes':[],'upstreams':[],'preview':[],'stats':stats,'compileMs':0.1,
                'subscriptions':[{
                    'id':'default','name':'我的VPS','enabled':True,'tokenMask':'••••••••••••','tokenRotatedAt':1000000000,
                    'scope':'all','nodeIds':[],'upstreamIds':[],'autoIncludeNew':True,'orderMode':'global','customOrder':[],
                    'policy':'demote','useGlobalTemplate':True,'template':'','maxDevices':0,'limitAction':'warn',
                    'telemetry':{'active24h':0,'active7d':0,'totalPulls':0,'pulls24h':0,'blockedDevices':0,'limitBlocked24h':0,'overLimit':False,'lastPullAt':None,'clients':[]},
                    'preview':[],'stats':stats,
                }],
                'template':'proxies:\n  {{PROXIES}}\n','vpsOptions':[],
            })
        elif path == '/gate/services' and session and not read_only:
            import json
            payload = json.loads(route.request.post_data or '{}')
            if payload.get('action') == 'reorder':
                order = payload.get('order', [])
                by_id = {c['id']: c for c in view['cards']}
                view['cards'] = [by_id[i] for i in order if i in by_id] + [c for c in view['cards'] if c['id'] not in order]
                view['revision'] += 1
                route.fulfill(json=dict(view, changed='order'))
            else:
                route.fulfill(status=400, json={'error': 'unsupported'})
        elif path in ('/gate/login', '/gate/logout'):
            session = path == '/gate/login'
            route.fulfill(json={})
        elif path == '/favicon.ico':
            route.fulfill(status=204)
        else:
            errors.append('unexpected request')
            route.abort()

    context = browser.new_context(has_touch=read_only, is_mobile=read_only,
                                  service_workers='block')
    context.route('**/*', serve)
    page = context.new_page()
    page.set_default_timeout(4000)
    page.on('pageerror', lambda _: errors.append('page error'))
    find = page.locator
    press = page.tap if read_only else page.click
    page.goto('http://monitor.invalid/')
    page.evaluate("localStorage.setItem('monitor-look','terminal')")
    page.reload()

    def sign_in(expected):
        page.wait_for_selector('#password')
        assert find('#login input').count() == 1
        assert not find('#settings').is_visible() and not find('#looks').is_visible()
        assert not find('#login select, #preset, #theme').count()
        assert find('html').get_attribute('data-theme') is None
        page.fill('#password', 'offline')
        page.press('#password', 'Enter')
        if page.url.endswith('#settings'):
            page.wait_for_selector('#back')
            press('#back')
        page.wait_for_selector('article')
        assert find('html').get_attribute('data-theme') == expected
        assert find('#add').is_visible() == (not read_only)

    sign_in('terminal')
    sizes = [(820,1180), (1180,820), (390,844), (320,640)] if read_only else [(1280,720),(320,640)]
    for width, height in sizes:
        page.set_viewport_size(dict(width=width, height=height))
        for style in LOOKS:
            press('#settings')
            page.wait_for_selector('#looks')
            assert page.url.endswith('#settings')
            assert find('#settings').get_attribute('aria-expanded') == 'true'
            assert find('[data-look]').count() == len(LOOKS)
            assert find('#manage').is_visible() != read_only
            assert find('#readOnlyNote').is_visible() == read_only
            if read_only:
                assert not find('#readOnlyNote a').count()
            assert page.evaluate("""() => {
                const r = document.getElementById('looks').getBoundingClientRect();
                return r.left >= 0 && r.right <= innerWidth &&
                       document.documentElement.scrollWidth <= innerWidth;
            }""")
            press('[data-look=' + style + ']')
            assert not find('#looks').is_visible()
            assert find('html').get_attribute('data-theme') == style
            assert find('meta[name="theme-color"]').get_attribute('content') == THEME_COLORS[style]
            assert page.evaluate("localStorage.getItem('monitor-look')") == style
            page.reload()
            page.wait_for_selector('article')
            assert find('html').get_attribute('data-theme') == style
            assert find('[data-look][aria-pressed=true]').get_attribute('data-look') == style
            assert find('article').count() == 4
            assert find('#example .qvalue').text_content().strip() == '未设额度'
            assert '不限流量' in find('#free .qvalue').inner_text()
            assert find('article .state').all_inner_texts()==['待接入','离线','在线','已同步']
            assert '上次数据' in find('#meter .sampletime').inner_text()
            assert find('#meter').get_attribute('aria-label')=='按量主机 离线 详情'
            assert find('#meter .state').evaluate("""el => {
                const r=el.getBoundingClientRect(), n=el.previousElementSibling.getBoundingClientRect();
                return r.left>=n.right-1 && r.top<n.bottom && r.bottom>n.top && r.right<=innerWidth;
            }""")
            assert '已过期' in find('#meter .qtitle').inner_text()
            assert '85.00' in find('#meter .qvalue').inner_text()
            assert find('#sub .node').count() == 6
            assert '不能代表远端' in find('#origin').inner_text()
            assert '隧道建连' in find('#meter .tcp-name').inner_text()
            assert not find('#sub .node.best').count()
            assert '超时' in find('#sub .node').first.inner_text()
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
            if not read_only:
                press('#settings')
                page.wait_for_selector('#manageAdd')
                assert find('.services li.svc-row').count()==4
                assert find('[data-service-move="up"]').first.is_disabled()
                assert find('[data-service-move="down"]').last.is_disabled()
                if width <= 640:
                    assert page.evaluate("""() => {
                        const btns = [...document.querySelectorAll('#manage .svc-move-btn')];
                        return btns.length === 8 && btns.every(b => {
                            const r = b.getBoundingClientRect();
                            return r.width >= 44 && r.height >= 44;
                        });
                    }""")
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                press('[data-edit=example]')
                assert find('#serviceName').input_value()=='示例主机'
                assert find('#mode').is_visible()
                assert find('#serviceForm input[name=day]').get_attribute('max')=='31'
                assert '29–31 日' in find('#serviceForm').inner_text()
                press('[data-cancel]')
                press('[data-remove=example]')
                assert find('#confirm').is_visible()
                press('[data-cancel]')
                press('#manageAdd')
                page.select_option('#source','tcp')
                assert find('[name=tcp]').is_visible()
                press('[data-kind=jms]')
                assert find('input[name=counter]').is_visible() and find('#save').is_enabled()
                assert find('#serviceForm input[name=day]').get_attribute('max')=='31'
                assert '29–31 日' in find('#serviceForm').inner_text()
                assert find('#serviceForm [type=password]').count()==7
                press('[data-cancel]')
                press('#back')
            press('#meter .name')
            assert find('#detail .state').inner_text()=='离线'
            reason=find('#detail .presence').inner_text()
            assert all(text in reason for text in ('连续 4 次超时','最近成功','无法判断主机是否关机'))
            if width in (1280, 820):
                assert find('#detail .charts').is_visible()
                press('#detail [data-history]')
                assert find('#raw tbody tr').count() == 30
                assert '失败' in find('#raw tbody').text_content()
                assert find('#detail .comparison.focus').is_visible()
                assert find('#raw').evaluate('el => el.open') == (style == 'terminal')
                press('#raw summary')
                page.evaluate('poll()')
                assert find('#raw').evaluate('el => el.open') == (style != 'terminal')
                press('#close')
                assert find('#detail .charts').is_visible()
                press('#close')
                press('#sub [data-history]')
                assert find('.series-list .comparison').count() == 6
                assert '15.00' in find('.series-list .comparison').first.inner_text()
                assert '超时' in find('#raw tbody').text_content()
            press('#close')
        press('#example .name')
        assert find('#edit').is_visible() == (not read_only)
        assert find('#install').is_visible() == (not read_only)
        assert find('#remove').is_visible() == (not read_only)
        press('#close')
        press('#logout')
        page.wait_for_selector('#password')
        page.wait_for_load_state('networkidle')
        assert not session
        sign_in('terminal')

    press('#meter .name')
    disconnected = True
    page.evaluate('poll()')
    assert find('article .state').all_inner_texts()==['状态未知']*4
    assert '断开连接' in find('#detail .presence').inner_text()
    assert find('#warning').is_visible()
    disconnected = False
    view['hosts']['meter'].update(error=None, stale=False,at=view['now'],
                                  presence=view['hosts']['free']['presence'])
    view['quotas']['meter'].update(stale=False, used=102*2**30)
    view['quotas']['sub'].update(stale=True, expired=True)
    page.evaluate('poll()')
    assert '在线' in find('#meter .state').inner_text()
    assert find('#detail .state').inner_text()=='在线'
    assert '关机' not in find('#detail .presence').inner_text()
    assert not find('#warning').is_visible()
    # The same open detail must follow the card through a loss and recovery.
    now=view['now']
    card=view['cards'][1]
    for age,error,count,peers,label,reason in [
        (30,'timeout',1,{'free'},'在线 · 重试','宽限期'),
        (120,'timeout',4,set(),'状态未知','无法排除面板断网'),
        (120,'timeout',4,{'free'},'离线','连续 4 次超时'),
        (120,'denied',0,{'free'},'采集异常','访问被拒绝'),
        (0,None,0,{'free'},'在线','有效主机样本'),
    ]:
        state=dict(sample=dict(at=now-age),error=error,attempted=now,timeouts=count)
        view['hosts']['meter'].update(accounting.host_info(state, now),
            presence=accounting.presence(card,state,now,peers,None))
        page.evaluate('poll()')
        assert find('#meter .state').inner_text()==label
        assert find('#detail .state').inner_text()==label
        assert reason in find('#detail .presence').inner_text()
    press('#close')
    assert '已过期' not in find('#meter .qtitle').inner_text()
    assert '超出 2.00 GiB' in find('#meter .qvalue').inner_text()
    assert '跨期失效' in find('#sub .qvalue').inner_text()

    page.press('#settings', 'Enter')
    page.wait_for_selector('#looks')
    page.press('[data-look=ascii]', 'Enter')
    assert find('html').get_attribute('data-theme') == 'ascii'
    press('#settings')
    page.wait_for_selector('#looks')
    page.keyboard.press('Escape')
    assert not find('#looks').is_visible()
    press('#settings')
    page.reload()
    page.wait_for_selector('#looks')
    session = False
    page.evaluate('poll()')
    page.wait_for_selector('#password')
    assert not find('#looks').is_visible()
    sign_in('ascii')
    assert not errors, errors
    context.close()


def management(browser):
    """Exercise real HTTP storage in an empty installation, with no scheduler."""
    import json
    import secrets
    import tempfile
    import threading
    from unittest.mock import patch
    import access
    import monitor
    import server
    import sources

    with tempfile.TemporaryDirectory() as path:
        root=Path(path)
        private=root/'private'
        private.mkdir(mode=0o700)
        password=secrets.token_urlsafe(24)
        (private/'password').write_text(password)
        (private/'password').chmod(0o600)
        with patch.object(sources,'CONFIG',private), patch.object(access,'CONFIG',private), \
                patch.object(monitor,'STATE',root/'state'), \
                server.Server(('127.0.0.1',0),server.Handler) as httpd:
            context=browser.new_context(viewport={'width':390,'height':844},has_touch=True,is_mobile=True)
            page=context.new_page()
            page.set_default_timeout(5000)
            console_errors=[]
            page_errors=[]
            page.on('console',lambda msg: console_errors.append(msg.text) if msg.type=='error' and 'status of 401' not in msg.text else None)
            page.on('pageerror',lambda err: page_errors.append(str(err)))
            httpd.monitor=monitor.Monitor('test')
            httpd.gate=access.Access()
            threading.Thread(target=httpd.serve_forever,args=(0.05,),daemon=True).start()
            base='http://127.0.0.1:'+str(httpd.server_port)
            tap,fill,find=page.tap,page.fill,page.locator
            def login(settings=False):
                page.goto(base+('/#settings' if settings else '/'))
                page.wait_for_selector('#password')
                fill('#password',password)
                page.press('#password','Enter')
                page.wait_for_selector('#manageAdd' if settings else '#firstAdd')
            def restart():
                page.goto('about:blank')
                httpd.monitor.close()
                httpd.monitor=monitor.Monitor('test')
                httpd.gate=access.Access()
                login(True)
            def save():
                tap('#save')
                page.wait_for_selector('#save',state='hidden')
            try:
                # Verify unauthenticated PWA assets & manifest before login
                manifest_res=context.request.get(base+'/manifest.webmanifest')
                assert manifest_res.status==200
                manifest_json=manifest_res.json()
                assert manifest_json['display']=='standalone' and manifest_json['start_url']=='/'
                for icon_path in ('/icon-192.png','/icon-512.png','/icon-maskable-512.png','/apple-touch-icon.png'):
                    ir=context.request.get(base+icon_path)
                    assert ir.status==200 and ir.headers.get('content-type')=='image/png'
                sw_res=context.request.get(base+'/sw.js')
                assert sw_res.status==200 and sw_res.headers.get('service-worker-allowed')=='/'
                for path in ('status','sources'):
                    assert context.request.get(base+'/gate/'+path).status==401
                assert context.request.post(base+'/gate/services',data={},headers={'Origin':base}).status==401
                login()
                # Verify Service Worker registers cleanly on loopback secure context
                sw_info=page.evaluate("""async () => {
                    const reg = await navigator.serviceWorker.ready;
                    return {scope: reg.scope, scriptURL: reg.active ? reg.active.scriptURL : ''};
                }""")
                assert sw_info['scope'].endswith('/'), sw_info
                assert sw_info['scriptURL'].endswith('/sw.js'), sw_info
                assert find('meta[name="theme-color"]').get_attribute('content')==THEME_COLORS['glass']
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                tap('#firstAdd')
                fill('#serviceName','主机 A')
                save()
                tap('[data-done]')
                tap('#settings')
                tap('[data-edit]')
                fill('#serviceName','主机 B')
                page.select_option('#mode','limit')
                fill('[name=limit]','50')
                fill('[name=day]','7')
                save()
                page.reload()
                tap('#manageJms')
                fill('#serviceName','订阅')
                profile=json.loads((STATIC.parent/'examples/jms.json.example').read_bytes())
                fill('[name=counter]',profile['counter'])
                for key,node in profile['nodes'].items():
                    fill('[name='+key+']',node['ip']+':'+str(node['port']))
                save()
                tap('#manageAdd')
                page.select_option('#source','tcp')
                fill('#serviceName','端口')
                fill('[name=tcp]','192.0.2.1:8443')
                save()
                restart()
                assert find('.services li').count()==3
                assert '主机 B' in find('.services').inner_text()
                assert find('.services li .svc-info strong').all_inner_texts()==['主机 B','订阅','端口']
                assert page.evaluate("""() => {
                    const btns = [...document.querySelectorAll('#manage .svc-move-btn')];
                    return btns.length === 6 && btns.every(b => {
                        const r = b.getBoundingClientRect();
                        return r.width >= 44 && r.height >= 44;
                    }) && document.documentElement.scrollWidth <= innerWidth;
                }""")
                # Move 3rd item ('端口') up twice to 1st, then move '主机 B' down to 3rd -> ['端口', '订阅', '主机 B']
                find('[data-service-move="up"]').nth(2).tap()
                page.wait_for_function("() => [...document.querySelectorAll('.services .svc-info strong')].map(e=>e.textContent).join(',') === '主机 B,端口,订阅'")
                find('[data-service-move="up"]').nth(1).tap()
                page.wait_for_function("() => [...document.querySelectorAll('.services .svc-info strong')].map(e=>e.textContent).join(',') === '端口,主机 B,订阅'")
                find('[data-service-move="down"]').nth(1).tap()
                page.wait_for_function("() => [...document.querySelectorAll('.services .svc-info strong')].map(e=>e.textContent).join(',') === '端口,订阅,主机 B'")
                # Switch to Overview and verify card order immediately reflects reorder
                tap('#back')
                assert find('article .state').all_inner_texts()==['仅 TCP','待同步','待接入']
                # Reload and verify persisted order on Overview
                page.reload()
                page.wait_for_selector('article')
                assert find('article .state').all_inner_texts()==['仅 TCP','待同步','待接入']
                # Full Monitor restart and verify persisted order in Settings
                restart()
                assert find('.services li .svc-info strong').all_inner_texts()==['端口','订阅','主机 B']
                # Move '主机 B' back to 1st and '端口' to 3rd so subsequent checks test original indices
                find('[data-service-move="up"]').nth(2).tap()
                page.wait_for_function("() => [...document.querySelectorAll('.services .svc-info strong')].map(e=>e.textContent).join(',') === '端口,主机 B,订阅'")
                find('[data-service-move="up"]').nth(1).tap()
                page.wait_for_function("() => [...document.querySelectorAll('.services .svc-info strong')].map(e=>e.textContent).join(',') === '主机 B,端口,订阅'")
                find('[data-service-move="down"]').nth(1).tap()
                page.wait_for_function("() => [...document.querySelectorAll('.services .svc-info strong')].map(e=>e.textContent).join(',') === '主机 B,订阅,端口'")
                result=context.request.get(base+'/gate/status').text()
                assert 'getbwcounter' not in result and '192.0.2' not in result
                cards=json.loads(result)['cards']
                assert cards[0]['limit']==50 and cards[0]['day']==7
                assert cards[1]['kind']=='jms' and cards[2]['tcpOnly']
                tap('#back')
                assert find('article .state').all_inner_texts()==['待接入','待同步','仅 TCP']
                tap('#settings')
                find('[data-edit]').nth(1).tap()
                tap('.options summary')
                assert not find('[name=counter]').input_value()
                fill('[name=s1]','192.0.2.55:8443')
                fill('[name=day]','8')
                save()
                find('[data-edit]').last.tap()
                assert not find('[name=tcp]').input_value()
                fill('[name=tcp]','192.0.2.1:443')
                save()
                restart()
                assert ('192.0.2.55',8443) in httpd.monitor.tcp.values()
                assert ('192.0.2.1',443) in httpd.monitor.tcp.values()
                assert httpd.monitor.view()['cards'][1]['day']==8
                for n in range(3,0,-1):
                    find('[data-remove]').last.tap()
                    tap('[data-cancel]')
                    assert find('.services li').count()==n
                    find('[data-remove]').last.tap()
                    tap('#confirm')
                    page.wait_for_selector('#confirm',state='hidden')
                restart()
                assert not find('.services li').count()
                tap('#back')
                page.wait_for_selector('#firstAdd')
                assert httpd.monitor.view()['cards']==[]
                assert not console_errors, console_errors
                assert not page_errors, page_errors
            finally:
                context.close()
                httpd.shutdown()
                httpd.monitor.close()



def desktop_reorder_e2e(browser):
    """Exercise desktop drag-and-drop + arrow reordering, persistence and Overview sync."""
    import secrets
    import tempfile
    import threading
    from unittest.mock import patch
    import access
    import monitor
    import server
    import sources

    with tempfile.TemporaryDirectory() as path:
        root=Path(path)
        private=root/'private'
        private.mkdir(mode=0o700)
        password=secrets.token_urlsafe(24)
        (private/'password').write_text(password)
        (private/'password').chmod(0o600)
        with patch.object(sources,'CONFIG',private), patch.object(access,'CONFIG',private), \
                patch.object(monitor,'STATE',root/'state'), \
                server.Server(('127.0.0.1',0),server.Handler) as httpd:
            context=browser.new_context(viewport={'width':1280,'height':720},service_workers='block')
            page=context.new_page()
            page.set_default_timeout(5000)
            console_errors=[]
            page_errors=[]
            page.on('console',lambda msg: console_errors.append(msg.text) if msg.type=='error' and 'status of 401' not in msg.text else None)
            page.on('pageerror',lambda err: page_errors.append(str(err)))
            httpd.monitor=monitor.Monitor('test')
            httpd.gate=access.Access()
            threading.Thread(target=httpd.serve_forever,args=(0.05,),daemon=True).start()
            base='http://127.0.0.1:'+str(httpd.server_port)
            find=page.locator
            try:
                for name in ('搬瓦工','华纳云','DMIT'):
                    httpd.monitor.change(dict(action='add',kind='vps',push=True,name=name,
                                              revision=httpd.monitor.view()['revision']))
                page.goto(base+'/#settings')
                page.wait_for_selector('#password')
                page.fill('#password',password)
                page.press('#password','Enter')
                page.wait_for_selector('.services li.svc-row')
                assert find('.services .svc-info strong').all_inner_texts()==['搬瓦工','华纳云','DMIT']

                # Drag 'DMIT' (3rd) above '搬瓦工' (1st)
                src=find('.services li.svc-row').nth(2)
                dst=find('.services li.svc-row').nth(0)
                src.drag_to(dst,target_position={'x':40,'y':4})
                page.wait_for_function("() => [...document.querySelectorAll('.services .svc-info strong')].map(e=>e.textContent).join(',') === 'DMIT,搬瓦工,华纳云'")

                # Click up arrow on '华纳云' (3rd -> 2nd) => ['DMIT', '华纳云', '搬瓦工']
                find('[data-service-move="up"]').nth(2).click()
                page.wait_for_function("() => [...document.querySelectorAll('.services .svc-info strong')].map(e=>e.textContent).join(',') === 'DMIT,华纳云,搬瓦工'")

                # Verify Overview reflects new card order immediately
                page.click('#back')
                page.wait_for_selector('article')
                assert find('article .name').all_inner_texts()==['DMIT','华纳云','搬瓦工']

                # Reload & full Monitor restart persistence
                page.reload()
                page.wait_for_selector('article')
                assert find('article .name').all_inner_texts()==['DMIT','华纳云','搬瓦工']

                page.goto('about:blank')
                httpd.monitor.close()
                httpd.monitor=monitor.Monitor('test')
                httpd.gate=access.Access()
                page.goto(base+'/')
                page.wait_for_selector('#password')
                page.fill('#password',password)
                page.press('#password','Enter')
                page.wait_for_selector('article')
                assert find('article .name').all_inner_texts()==['DMIT','华纳云','搬瓦工']
                assert not console_errors, console_errors
                assert not page_errors, page_errors
            finally:
                context.close()
                httpd.shutdown()
                httpd.monitor.close()


def subs_clients_e2e(browser):
    """Exercise downstream device telemetry, limit warn/block, manual block/unblock, clear & 10-theme drawer layout."""
    import http.client
    import json
    import secrets
    import tempfile
    import threading
    from unittest.mock import patch
    import access
    import monitor
    import server
    import sources
    import subscriptions as subs_mod

    with tempfile.TemporaryDirectory() as path:
        root=Path(path)
        private=root/'private'
        state=root/'state'
        private.mkdir(mode=0o700)
        state.mkdir(mode=0o700)
        password=secrets.token_urlsafe(24)
        (private/'password').write_text(password)
        (private/'password').chmod(0o600)
        with patch.dict(os.environ,{'MONITOR_TRUST_PROXY':'1'}), \
                patch.object(sources,'CONFIG',private), patch.object(access,'CONFIG',private), \
                patch.object(monitor,'STATE',state), patch.object(sources,'STATE',state), \
                server.Server(('127.0.0.1',0),server.Handler) as httpd:
            httpd.monitor=monitor.Monitor('test')
            httpd.gate=access.Access()
            httpd.subs=subs_mod.SubscriptionManager(state_dir=state)
            threading.Thread(target=httpd.serve_forever,args=(0.05,),daemon=True).start()
            base='http://127.0.0.1:'+str(httpd.server_port)

            def pull_sub(token, ip, ua, client='clash'):
                con=http.client.HTTPConnection('127.0.0.1',httpd.server_port,timeout=5)
                con.request('GET',f'/sub/{token}?client={client}',headers={
                    'Host':f'127.0.0.1:{httpd.server_port}',
                    'CF-Connecting-IP':ip,
                    'User-Agent':ua,
                })
                res=con.getresponse()
                res.read()
                con.close()
                return res.status

            # Seed one synthetic node
            httpd.subs.mutate_node({
                'action':'add',
                'node':{
                    'name':'Demo-SS','protocol':'ss','server':'edge.example.com','port':8388,
                    'cipher':'aes-256-gcm','password':'demo-ss-placeholder-pw',
                },
            })
            token=json.loads((state/'subs_vault.json').read_bytes())['subscriptions'][0]['token']

            context=browser.new_context(viewport={'width':1280,'height':720},service_workers='block')
            page=context.new_page()
            page.set_default_timeout(5000)
            console_errors=[]
            page_errors=[]
            page.on('console',lambda msg: console_errors.append(msg.text) if msg.type=='error' and 'status of 401' not in msg.text else None)
            page.on('pageerror',lambda err: page_errors.append(str(err)))
            find=page.locator
            try:
                page.goto(base+'/#subs')
                page.wait_for_selector('#password')
                page.fill('#password',password)
                page.press('#password','Enter')
                page.wait_for_selector('#subExportBox .sub-client-strip')

                # 1. Edit profile to maxDevices=2, limitAction='warn'
                find('#subExportBox [data-prof-edit]').click()
                page.wait_for_selector('#subForm input[name="maxDevices"]')
                page.fill('#subForm input[name="maxDevices"]','2')
                find('#subForm [data-seg-key="limitAction"][data-seg-val="warn"]').click()
                find('#subSaveBtn').click()
                page.wait_for_selector('#subSaveBtn',state='hidden')
                assert '0 / 2 设备' in find('#subExportBox .sub-client-strip').inner_text()

                # 2. Simulate 3 distinct downstream devices pulling (warn mode -> all 200 + overLimit warning)
                assert pull_sub(token,'198.51.100.10','Shadowrocket/2.2.50','shadowrocket')==200
                assert pull_sub(token,'198.51.100.11','ClashMeta/1.18.0','clash')==200
                assert pull_sub(token,'198.51.100.12','Surge/5.8.0','surge')==200

                page.reload()
                page.wait_for_selector('#subExportBox .sub-client-strip')
                strip_text=find('#subExportBox .sub-client-strip').inner_text()
                assert '3 / 2 设备' in strip_text, strip_text
                assert '累计拉取 3 次' in strip_text, strip_text
                assert '超出上限' in strip_text, strip_text

                # 3. Verify 10-theme + desktop / iPad / mobile drawer layout, touch targets >= 44px, zero overflow
                for vw, vh, is_mob in [(1280,720,False),(820,1180,False),(390,844,True)]:
                    page.set_viewport_size({'width':vw,'height':vh})
                    for style in LOOKS:
                        page.evaluate("(s) => { localStorage.setItem('monitor-look', s); setTheme(s); }", style)
                        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), (style, vw)
                        find('[data-open-clients]').click()
                        page.wait_for_selector('#clientsDrawer[open]')
                        assert find('#clientsDrawer .sub-client-row').count()==3
                        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), ('drawer', style, vw)
                        assert page.evaluate("""() => {
                            const d = document.getElementById('clientsDrawer');
                            const r = d.getBoundingClientRect();
                            return r.left >= -1 && r.right <= innerWidth + 1 && d.scrollWidth <= d.clientWidth + 1;
                        }"""), ('drawer-bounds', style, vw)
                        if is_mob:
                            assert page.evaluate("""() => {
                                const btns = [...document.querySelectorAll('#clientsDrawer .sub-client-act-btn, #clientsDrawer #clientsDrawerClose, #clientsDrawer .clients-drawer-foot button')];
                                return btns.length >= 5 && btns.every(b => b.getBoundingClientRect().height >= 44);
                            }"""), ('mobile-touch', style)
                        find('#clientsDrawerClose').click()
                        page.wait_for_selector('#clientsDrawer',state='hidden')

                # 4. Block 1st device from drawer -> immediately returns 403; unblock -> immediately 200
                page.set_viewport_size({'width':1280,'height':720})
                find('.sub-clients-trigger').click()
                page.wait_for_selector('#clientsDrawer[open]')
                first_ip=find('#clientsDrawer .sub-client-row').first.locator('.sub-mono').inner_text().strip()
                first_ua='Surge/5.8.0' if first_ip=='198.51.100.12' else ('ClashMeta/1.18.0' if first_ip=='198.51.100.11' else 'Shadowrocket/2.2.50')
                find('#clientsDrawer [data-client-block]').first.click()
                page.wait_for_selector('#clientsDrawer [data-client-unblock]')
                assert '已拦截' in find('#clientsDrawer .sub-client-row').first.inner_text()
                assert pull_sub(token,first_ip,first_ua)==403
                find('#clientsDrawer [data-client-unblock]').first.click()
                page.wait_for_function("() => !document.querySelector('#clientsDrawer [data-client-unblock]')")
                assert pull_sub(token,first_ip,first_ua)==200

                # 5. Clear records from drawer -> switch to block mode -> verify 3rd new device gets 403 while existing get 200
                find('#clientsClearBtn').click()
                page.wait_for_selector('#subConfirmAction')
                find('#subConfirmAction').click()
                page.wait_for_selector('#subConfirmAction',state='hidden')
                assert '0 / 2 设备' in find('#subExportBox .sub-client-strip').inner_text()

                find('#subExportBox [data-prof-edit]').click()
                page.wait_for_selector('#subForm [data-seg-key="limitAction"][data-seg-val="block"]')
                find('#subForm [data-seg-key="limitAction"][data-seg-val="block"]').click()
                find('#subSaveBtn').click()
                page.wait_for_selector('#subSaveBtn',state='hidden')
                assert '已启用超限拦截' in find('#subExportBox .sub-client-strip').inner_text()

                assert pull_sub(token,'198.51.100.31','Shadowrocket/2.2.50','shadowrocket')==200
                assert pull_sub(token,'198.51.100.32','ClashMeta/1.18.0','clash')==200
                assert pull_sub(token,'198.51.100.33','Surge/5.8.0','surge')==403
                assert pull_sub(token,'198.51.100.31','Shadowrocket/2.2.50','shadowrocket')==200

                page.reload()
                page.wait_for_selector('#subExportBox .sub-client-strip')
                assert '已拦 1 次' in find('#subExportBox .sub-client-strip').inner_text()

                # 6. Rotate Token from drawer -> resets telemetry and revokes old token
                find('.sub-clients-trigger').click()
                page.wait_for_selector('#clientsDrawer[open]')
                find('#clientsRotateBtn').click()
                page.wait_for_selector('#subConfirmAction')
                find('#subConfirmAction').click()
                page.wait_for_selector('#subConfirmAction',state='hidden')
                assert '0 / 2 设备' in find('#subExportBox .sub-client-strip').inner_text()
                assert pull_sub(token,'198.51.100.31','Shadowrocket/2.2.50','shadowrocket')==403

                # 7. v1.6.0 Named Device Link, Exit IP Auto-Translation, Shared Link Toggle & Grouped View E2E
                httpd.subs.mutate_profile({'action':'edit','maxDevices':5,'limitAction':'warn'})
                vps_id=httpd.monitor.change({'action':'add','kind':'vps','push':True,'name':'Tokyo-Edge','revision':0})
                with httpd.monitor.lock:
                    httpd.monitor.data.setdefault('agents',{})[vps_id]={'peer':'198.51.100.77','meta':{'ipv6':'2001:db8:abcd::77'}}
                    httpd.monitor.rebuild()
                httpd.subs.update_known_ips(httpd.monitor.known_exit_ips())

                find('.sub-clients-trigger').click()
                page.wait_for_selector('#clientsDrawer[open]')
                find('#clientsAddDeviceBtn').click()
                page.wait_for_selector('#clientsAddDeviceForm input[name="name"]')
                page.fill('#clientsAddDeviceForm input[name="name"]','软路由 OpenClash')
                page.select_option('#clientsAddDeviceForm select[name="clientHint"]','clash')
                find('#clientsAddDeviceSubmit').click()
                page.wait_for_selector('#clientsDrawer .dev-created-banner')
                created_url=find('#clientsDrawer .dev-created-banner .sub-url-masked').inner_text().strip()
                assert '/sub/' in created_url and '?client=clash' in created_url, created_url
                dev_token=created_url.split('/sub/',1)[1].split('?',1)[0]

                # Pull named device across 3 different IPs & UAs -> strictly 1 device, smart exit badges, recent exits
                assert pull_sub(dev_token,'198.51.100.77','clash-verge/2.6.0','clash')==200
                assert pull_sub(dev_token,'192.168.1.20','clash-verge/v2.6.0','clash')==200
                assert pull_sub(dev_token,'2001:db8:abcd::77','OpenClash/0.46','clash')==200

                # Also pull new shared token with 2 similar Clash Verge UAs across 2 IPs -> grouped view merges into 1 row!
                new_shared_token=json.loads((state/'subs_vault.json').read_bytes())['subscriptions'][0]['token']
                assert pull_sub(new_shared_token,'198.51.100.81','clash-verge/2.6.0','clash')==200
                assert pull_sub(new_shared_token,'2001:db8:2::81','clash-verge/v2.6.0','clash')==200

                page.reload()
                page.wait_for_selector('#subExportBox .sub-device-pill')
                assert '软路由 OpenClash' in find('#subExportBox .sub-device-pills').inner_text()

                find('.sub-device-pill').first.click()
                page.wait_for_selector('#clientsDrawer[open]')
                dev_card_txt=find('#clientsDrawer .named-dev-card').first.inner_text()
                assert '软路由 OpenClash' in dev_card_txt and '经 Tokyo-Edge · IPv6' in dev_card_txt, dev_card_txt
                assert '拉取 3 次' in dev_card_txt, dev_card_txt

                # Expand recent exit trajectory
                find('#clientsDrawer [data-dev-exits]').first.click()
                page.wait_for_selector('#clientsDrawer .dev-exits-tray')
                tray_txt=find('#clientsDrawer .dev-exits-tray').inner_text()
                assert '经 Tokyo-Edge · IPv4' in tray_txt and '局域网直连' in tray_txt, tray_txt

                # Shared grouped view merges the 2 clash-verge exits -> switch to raw view shows 2 rows
                assert '已合并 2 个出口' in find('#clientsDrawer .clients-section.is-shared').inner_text()
                find('#clientsDrawer [data-clients-view="raw"]').click()
                assert find('#clientsDrawer .clients-section.is-shared .sub-client-row').count()==2
                find('#clientsDrawer [data-clients-view="grouped"]').click()

                # Toggle named device off -> 403; toggle back on -> 200
                find('#clientsDrawer [data-dev-toggle]').first.click()
                page.wait_for_selector('#clientsDrawer .named-dev-card.is-disabled')
                assert pull_sub(dev_token,'198.51.100.77','OpenClash/0.46','clash')==403
                find('#clientsDrawer [data-dev-toggle]').first.click()
                page.wait_for_function("() => !document.querySelector('#clientsDrawer .named-dev-card.is-disabled')")
                assert pull_sub(dev_token,'198.51.100.77','OpenClash/0.46','clash')==200

                # Toggle allowSharedLink off -> shared returns 403 while named device returns 200
                find('#clientsDrawer [data-toggle-shared]').click()
                page.wait_for_function("() => document.querySelector('#clientsDrawer [data-toggle-shared]')?.getAttribute('aria-checked') === 'false'")
                assert pull_sub(new_shared_token,'198.51.100.81','clash-verge/2.6.0','clash')==403
                assert pull_sub(dev_token,'198.51.100.77','OpenClash/0.46','clash')==200
                find('#clientsDrawerClose').click()
                page.wait_for_selector('#clientsDrawer',state='hidden')

                assert not console_errors, console_errors
                assert not page_errors, page_errors
            finally:
                context.close()
                httpd.shutdown()
                httpd.subs.close()
                httpd.monitor.close()


def auth_ui_e2e(browser):
    """End-to-end Passkey (real Chromium CDP virtual authenticator) + TOTP offline SVG QR + 10-theme 3-viewport check."""
    import http.client, json, secrets, tempfile, threading, time
    from unittest.mock import patch
    import access, auth, monitor, server, sources, subscriptions as subs_mod

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        private, state = root / 'private', root / 'state'
        private.mkdir(mode=0o700)
        state.mkdir(mode=0o700)
        password = secrets.token_urlsafe(24)
        (private / 'password').write_text(password)
        (private / 'password').chmod(0o600)
        with patch.object(sources, 'CONFIG', private), patch.object(access, 'CONFIG', private), \
                patch.object(monitor, 'STATE', state), patch.object(sources, 'STATE', state), \
                server.Server(('127.0.0.1', 0), server.Handler) as httpd:
            httpd.monitor = monitor.Monitor('test')
            httpd.gate = access.Access()
            httpd.subs = subs_mod.SubscriptionManager(state_dir=state)
            httpd.auth = auth.AuthManager(state_dir=state)
            threading.Thread(target=httpd.serve_forever, args=(0.05,), daemon=True).start()
            # Use localhost so Chromium treats origin as a Secure Context for real WebAuthn!
            base = f'http://localhost:{httpd.server_port}'
            context = browser.new_context(viewport={'width': 1280, 'height': 720}, service_workers='block')
            page = context.new_page()
            page.set_default_timeout(6000)
            console_errors = []
            page_errors = []
            external_reqs = []
            page.on('console', lambda msg: console_errors.append(msg.text)
                    if msg.type == 'error' and 'status of 401' not in msg.text else None)
            page.on('pageerror', lambda err: page_errors.append(str(err)))
            page.on('request', lambda req: external_reqs.append(req.url)
                    if not req.url.startswith(base) and not req.url.startswith('data:') else None)

            # Attach real W3C WebAuthn Virtual Authenticator via Chromium CDP (if supported)
            cdp = None
            try:
                cdp = context.new_cdp_session(page)
                cdp.send('WebAuthn.enable')
                cdp.send('WebAuthn.addVirtualAuthenticator', {
                    'options': {
                        'protocol': 'ctap2',
                        'transport': 'internal',
                        'hasResidentKey': True,
                        'hasUserVerification': True,
                        'isUserVerified': True,
                        'automaticPresenceSimulation': True,
                    }
                })
            except Exception:
                cdp = None

            find = page.locator
            try:
                # 1. Default login page: Passkey box hidden, TOTP form hidden
                page.goto(base + '/#settings')
                page.wait_for_selector('#password')
                assert not find('#loginPasskeyBox').is_visible()
                assert not find('#totpForm').is_visible()
                page.fill('#password', password)
                page.press('#password', 'Enter')
                page.wait_for_selector('#authSecurityCard')
                assert '安全与凭据认证' in find('#authSecurityCard').inner_text()

                # 2. Register real Passkey via Chromium Virtual Authenticator -> logout -> passwordless login!
                if cdp is not None:
                    find('#authAddPasskey').click()
                    page.wait_for_selector('#authForm input[name="name"]')
                    page.fill('#authForm input[name="name"]', 'Bitwarden E2E')
                    find('#authSaveBtn').click()
                    page.wait_for_selector('#authSecurityBody .auth-pk-row')
                    pk_text = find('#authSecurityBody .auth-pk-row').inner_text()
                    assert 'Bitwarden E2E' in pk_text and 'ES256' in pk_text

                    # Logout -> Passkey login button visible -> click -> passwordless login!
                    find('#logout').click()
                    page.wait_for_selector('#passkeyLoginBtn')
                    assert find('#passkeyLoginBtn').is_visible()
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                    find('#passkeyLoginBtn').click()
                    page.wait_for_selector('#dashboard:not([hidden])')

                    # Switch to Settings -> enable Passkey-only mode -> logout -> password hidden -> Passkey login!
                    page.goto(base + '/#settings')
                    page.wait_for_selector('#authPasswordPolicy [data-pw-disabled="true"]')
                    find('#authPasswordPolicy [data-pw-disabled="true"]').click()
                    page.wait_for_selector('#subConfirmAction')
                    find('#subConfirmAction').click()
                    page.wait_for_selector('#subConfirmAction', state='hidden')
                    assert find('#authPasswordPolicy [data-pw-disabled="true"]').get_attribute('aria-checked') == 'true'

                    find('#logout').click()
                    page.wait_for_selector('#passkeyLoginBtn.is-primary')
                    assert not find('#loginPasswordGroup').is_visible()
                    assert find('#loginPasskeyOnlyNote').is_visible()
                    find('#passkeyLoginBtn').click()
                    page.wait_for_selector('#dashboard:not([hidden])')

                    # Re-enable password login for TOTP flow test
                    page.goto(base + '/#settings')
                    page.wait_for_selector('#authPasswordPolicy [data-pw-disabled="false"]')
                    find('#authPasswordPolicy [data-pw-disabled="false"]').click()
                    page.wait_for_function("() => document.querySelector('#authPasswordPolicy [data-pw-disabled=\"false\"]')?.getAttribute('aria-checked') === 'true'")

                # 3. Enable TOTP: verify pure-local offline SVG QR code, zero external requests, confirm & capture recovery codes
                find('#authEnableTotp').click()
                page.wait_for_selector('#authForm svg.auth-qr-svg')
                assert find('#authForm svg.auth-qr-svg path').count() == 1
                assert not external_reqs, f'Unexpected external requests during QR render: {external_reqs}'
                secret = find('#authCopyTotpSecret').get_attribute('data-copy-val')
                assert secret and len(secret) >= 26
                code_now = auth.totp_code(secret, int(time.time()) // 30)
                page.fill('#authForm input[name="code"]', code_now)
                find('#authSaveBtn').click()
                page.wait_for_selector('.auth-recovery-grid code')
                recovery_codes = find('.auth-recovery-grid code').all_inner_texts()
                assert len(recovery_codes) == 8
                find('[data-done]').click()
                page.wait_for_selector('#authDisableTotp')

                # 4. 10-theme x 3-viewport layout, zero horizontal overflow & mobile >= 44px touch targets
                for vw, vh, is_mob in [(1280, 720, False), (820, 1180, False), (390, 844, True)]:
                    page.set_viewport_size({'width': vw, 'height': vh})
                    for style in LOOKS:
                        page.evaluate("(s) => { localStorage.setItem('monitor-look', s); setTheme(s); }", style)
                        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), ('auth-settings', style, vw)
                        assert page.evaluate("""() => {
                            const r = document.getElementById('authSecurityCard').getBoundingClientRect();
                            return r.left >= -1 && r.right <= innerWidth + 1;
                        }"""), ('auth-card-bounds', style, vw)
                        if is_mob:
                            assert page.evaluate("""() => {
                                const btns = [...document.querySelectorAll('#authSecurityCard button')].filter(b => b.offsetParent);
                                return btns.length >= 4 && btns.every(b => b.getBoundingClientRect().height >= 44);
                            }"""), ('auth-mobile-touch', style)

                # 5. Logout -> password login triggers TOTP 2FA screen -> login with one-time recovery code!
                page.set_viewport_size({'width': 390, 'height': 844})
                find('#logout').click()
                page.wait_for_selector('#password')
                page.fill('#password', password)
                page.press('#password', 'Enter')
                page.wait_for_selector('#totpForm:not([hidden])')
                assert find('#totpCode').get_attribute('autocomplete') == 'one-time-code'
                assert find('#totpCode').get_attribute('inputmode') == 'numeric'
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                find('#totpToggleMode').click()
                page.fill('#totpCode', recovery_codes[0])
                find('#totpSubmit').click()
                page.wait_for_selector('#dashboard:not([hidden])')

                # 6. Disable TOTP from Settings using password
                page.goto(base + '/#settings')
                page.wait_for_selector('#authDisableTotp')
                assert '7 / 8' in find('#authSecurityBody').inner_text()
                find('#authDisableTotp').click()
                page.wait_for_selector('#authForm input[name="password"]')
                page.fill('#authForm input[name="password"]', password)
                find('#authSaveBtn').click()
                page.wait_for_selector('#authEnableTotp')

                assert not external_reqs, external_reqs
                assert not console_errors, console_errors
                assert not page_errors, page_errors
            finally:
                context.close()
                httpd.shutdown()
                httpd.subs.close()
                httpd.monitor.close()


def login_resilience_e2e(browser):
    """Regression suite for login/poll race conditions, cold-start errors, and transient retry."""
    view = sample_view(False)
    assets = {
        '/': 'index.html',
        '/app.js': 'app.js',
        '/site.css': 'site.css',
        '/manifest.webmanifest': 'manifest.webmanifest',
        '/sw.js': 'sw.js',
        '/icon-192.png': 'icon-192.png',
        '/icon-512.png': 'icon-512.png',
        '/icon-maskable-512.png': 'icon-maskable-512.png',
        '/apple-touch-icon.png': 'apple-touch-icon.png',
    }

    # Case 1: Cold-start initial poll() aborts/fails -> login opens quietly with NO red error!
    ctx = browser.new_context(service_workers='block')
    try:
        page = ctx.new_page()
        page.set_default_timeout(6000)

        def serve_cold_fail(route):
            path = urlsplit(route.request.url).path
            if path in assets:
                route.fulfill(path=STATIC / assets[path])
            elif path == '/gate/status':
                route.abort()
            elif path == '/gate/auth/meta':
                route.fulfill(json={'passkeyEnabled': False, 'passwordEnabled': True, 'totpEnabled': False})
            else:
                route.fulfill(status=204)

        page.route('**/*', serve_cold_fail)
        page.goto('http://example.invalid/')
        page.wait_for_selector('#loginWrap:not([hidden])')
        assert page.locator('#error').is_hidden(), f'Unexpected cold-start error: {page.locator("#error").inner_text()}'
    finally:
        ctx.close()

    # Case 2: Race condition — user submits login while an earlier unauthenticated poll() is STILL in flight,
    # AND the first post-login /gate/status suffers a transient abort (must auto-retry and enter dashboard on 1st click!)
    ctx = browser.new_context(service_workers='block')
    try:
        page = ctx.new_page()
        page.set_default_timeout(8000)
        state = {'session': False, 'status_calls': 0, 'login_calls': 0, 'post_login_flaked': False}

        def serve_race(route):
            path = urlsplit(route.request.url).path
            if path in assets:
                route.fulfill(path=STATIC / assets[path])
            elif path == '/gate/auth/meta':
                route.fulfill(json={'passkeyEnabled': False, 'passwordEnabled': True, 'totpEnabled': False})
            elif path == '/gate/subs':
                route.fulfill(json={
                    'revision': 0, 'policy': 'demote', 'tokenMask': '••••••••••••',
                    'nodes': [], 'upstreams': [], 'preview': [], 'stats': {}, 'compileMs': 0.1,
                    'subscriptions': [], 'template': '', 'vpsOptions': [],
                })
            elif path == '/gate/login':
                state['login_calls'] += 1
                if state['login_calls'] == 1:
                    # First attempt hits transient 502 gateway blip -> must auto-retry!
                    route.fulfill(status=502, body='Bad Gateway')
                    return
                state['session'] = True
                route.fulfill(status=200, json={})
            elif path == '/gate/status':
                state['status_calls'] += 1
                if not state['session']:
                    route.fulfill(status=401, json={})
                elif not state['post_login_flaked']:
                    # First post-login status call drops transiently -> finishLoginPoll() must auto-retry!
                    state['post_login_flaked'] = True
                    route.abort()
                else:
                    route.fulfill(status=200, json=view)
            else:
                route.fulfill(status=204)

        page.route('**/*', serve_race)
        page.goto('http://example.invalid/')
        page.wait_for_selector('#password')
        # Inject an in-flight unauthenticated poll() right before user submits login
        page.evaluate("""() => {
            const origFetch = window.fetch;
            window.__stalePollReleased = false;
            window.fetch = function(url, opts) {
                if (url === '/gate/status' && !window.__stalePollInjected) {
                    window.__stalePollInjected = true;
                    return new Promise((resolve, reject) => {
                        opts?.signal?.addEventListener('abort', () => {
                            window.__stalePollAborted = true;
                            reject(Object.assign(new Error('aborted'), { name: 'AbortError' }));
                        });
                    });
                }
                return origFetch.call(this, url, opts);
            };
            poll();
        }""")
        page.fill('#password', 'valid-password-123456')
        page.click('#loginSubmit')
        page.wait_for_selector('#dashboard:not([hidden])')
        assert page.evaluate('Boolean(window.__stalePollAborted)'), 'Stale in-flight poll() was not aborted on login submit'
        assert state['login_calls'] == 2, f'Expected 1 automatic retry on 502 login, got {state["login_calls"]}'
        assert state['post_login_flaked'], 'Expected transient post-login status flake to be exercised and recovered'
    finally:
        ctx.close()

    # Case 3: Bare HTTP 403 on login (gateway/WAF without body.error) shows clear HTTP 403 error (NOT "密码登录已禁用"),
    # and typing into #password immediately clears #error.
    ctx = browser.new_context(service_workers='block')
    try:
        page = ctx.new_page()
        page.set_default_timeout(6000)

        def serve_403(route):
            path = urlsplit(route.request.url).path
            if path in assets:
                route.fulfill(path=STATIC / assets[path])
            elif path == '/gate/status':
                route.fulfill(status=401, json={})
            elif path == '/gate/auth/meta':
                route.fulfill(json={'passkeyEnabled': False, 'passwordEnabled': True, 'totpEnabled': False})
            elif path == '/gate/login':
                route.fulfill(status=403, body='Forbidden', content_type='text/plain')
            else:
                route.fulfill(status=204)

        page.route('**/*', serve_403)
        page.goto('http://example.invalid/')
        page.wait_for_selector('#password')
        page.fill('#password', 'any-password-123456')
        page.click('#loginSubmit')
        page.wait_for_selector('#error:not([hidden])')
        err_text = page.locator('#error').inner_text()
        assert '403' in err_text and '密码登录已禁用' not in err_text, err_text
        page.fill('#password', 'retry')
        assert page.locator('#error').is_hidden(), 'Typing in #password should clear previous error'
    finally:
        ctx.close()


if __name__ == '__main__':
    with sync_playwright() as pw:
        channel = os.environ.get('BROWSER_CHANNEL')
        browser = pw.webkit.launch() if channel == 'webkit' else pw.chromium.launch(channel=channel)
        try:
            management(browser)
            print('empty installation, VPS, TCP, JMS & mobile reorder OK',flush=True)
            desktop_reorder_e2e(browser)
            print('desktop drag-and-drop & arrow reorder persistence OK',flush=True)
            subs_clients_e2e(browser)
            print('downstream device telemetry, block/unblock & 10-theme drawer OK',flush=True)
            auth_ui_e2e(browser)
            print('Passkey virtual authenticator, TOTP offline SVG QR & 10-theme 3-viewport auth UI OK',flush=True)
            login_resilience_e2e(browser)
            print('login/poll race guard, cold-start silent login, transient retry & HTTP 403 messaging OK',flush=True)
            for read_only in (False, True):
                exercise(browser, read_only)
                print('read-only touch' if read_only else 'desktop', 'OK')
        finally:
            browser.close()
