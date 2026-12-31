'use strict';
const $=s=>document.querySelector(s);
const modal=$('#modal');
const tplDrawer=$('#tplDrawer');
const clientsDrawer=$('#clientsDrawer');
const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const icons={
  logout:'M10 4H5a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h5 M9 12h12m-5-5 5 5-5 5',
  open:'M13 4h7v7 M20 4l-9 9 M10 6H5a1 1 0 0 0-1 1v12a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-5',
  cube:'M2 8l10-5 10 5-10 5z M2 12l10 5 10-5 M2 16l10 5 10-5',
  quota:'M4 6a8 3 0 1 0 16 0 8 3 0 1 0-16 0 M4 6v12a8 3 0 0 0 16 0V6 M4 12a8 3 0 0 0 16 0',
  cpu:'M5 5h14v14H5z M9 9h6v6H9z M8 2v3m4-3v3m4-3v3M8 19v3m4-3v3m4-3v3M2 8h3m-3 4h3m-3 4h3M19 8h3m-3 4h3m-3 4h3',
  mem:'M2 6h20v11H2z M6 10v3m4-3v3m4-3v3m4-3v3 M5 17v2m4-2v2m6-2v2m4-2v2',
  disk:'M2 14l4-9h12l4 9v6H2z M2 14h20 M6 17h1m3 0h1',
  load:'M3.5 18a10 10 0 1 1 17 0 M12 14l5-7 M12 14h.1',
  net:'M1 13h6l3-10 4 18 3-9h6', up:'M12 20V4 M5 11l7-7 7 7',down:'M12 4v16 M5 13l7 7 7-7',
  globe:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M2 12h20M12 2c-7 5-7 15 0 20 7-5 7-15 0-20',
  time:'M3 11a9 9 0 1 1 2 7M3 5v6h6 M12 7v5l4 2',
  date:'M4 5h16v16H4z M4 10h16 M8 3v4m8-4v4',
  chip:'M3 4h18v6H3z M3 14h18v6H3z M7 7h1 M7 17h1'
};
const icon=k=>`<svg viewBox="0 0 24 24" aria-hidden="true" class="ico i-${k}"><path d="${icons[k]}"/></svg>`;
const CHEV_UP='<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4 10l4-4 4 4"/></svg>';
const CHEV_DN='<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4 6l4 4 4-4"/></svg>';
const num=Number.isFinite;
const fmt=(v,div=1,places=2)=>num(v)?(v/div).toFixed(places):'—';
const clock=new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',hourCycle:'h23',hour:'2-digit',minute:'2-digit',second:'2-digit'});
const date=new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',month:'2-digit',day:'2-digit'});
const time=t=>t?clock.format(t*1000):'—';
const day=t=>t?date.format(t*1000):'—';
const stamp=t=>t?day(t)+' '+time(t):'暂无样本';
const short=t=>t?t.slice(5).replace('-','/'):'待核对';
const err=k=>({timeout:'超时',failed:'失败',invalid:'数据异常'})[k]||'—';
const ms=v=>num(v)?(v<10?v.toFixed(2):Math.round(v))+' ms':err(v);
const pct=n=>num(n)?n.toFixed(1)+'<small>%</small>':'—';
const rate=n=>!num(n)?'—':n*8<1000?Math.round(n*8)+'<small> bps</small>':n*8<1e6?fmt(n*8,1e3,1)+'<small> Kbps</small>':
  n*8<1e9?fmt(n*8,1e6)+'<small> Mbps</small>':fmt(n*8,1e9)+'<small> Gbps</small>';
function bytes(n) {
  if (!num(n)) return '—';
  const i=Math.min(4,Math.max(0,Math.floor(Math.log2(n||1)/10)));
  return Number((n/1024**i).toFixed(i>=3?2:i===2?1:0))+' '+['B','KiB','MiB','GiB','TiB'][i];
}
function duration(n) {
  if(!num(n)) return '—';
  return n>=86400?Math.floor(n/86400)+' 天':n>=3600?Math.floor(n/3600)+' 小时':Math.floor(n/60)+' 分';
}
const live=h=>!data.disconnected&&h?.presence?.reason==='fresh'&&!h.stale;
const latest=d=>d.history.at(-1);
const vantage=d=>({tunnel:'Mac 系统隧道',mixed:'混合路由',container:'容器网络',host:d.source}[latest(d)?.route]||d.source);
const styles=['glass','obsidian','swiss','classic','ascii','terminal','activity','noc','ink','pixel'];
const themeColors={
  login:'#070a10',
  glass:'#f2f4f8',obsidian:'#09090b',swiss:'#f8f7f4',classic:'#f7f7f9',
  ascii:'#efede4',terminal:'#0e151b',activity:'#f3f4f6',noc:'#080f17',
  ink:'#f4f4ef',pixel:'#d1d4ee'
};
function syncThemeColor(name){
  const meta=$('meta[name="theme-color"]');
  if(meta)meta.setAttribute('content',themeColors[name]||themeColors.glass);
}
function registerSW(){
  if(!('serviceWorker' in navigator))return;
  if(location.protocol!=='https:'&&location.hostname!=='localhost'&&location.hostname!=='127.0.0.1')return;
  const run=()=>navigator.serviceWorker.register('/sw.js',{scope:'/'}).catch(()=>{});
  if(document.readyState==='complete')run();
  else window.addEventListener('load',run,{once:true});
}
const tunnel=()=>['tunnel','mixed'].includes(latest(data)?.route);
const tcpTitle=()=>tunnel()?'隧道建连':'TCP 延迟';
let theme='glass',data=null,view='',selected=null,fromDetail=false,pending=false,revision=0,dragServiceId=null;
let timer,request,generation=0;
const cardFor=id=>data?.cards.find(c=>c.id===id);
const isJ=c=>c.kind==='jms';
const isFlagship=()=>['glass','obsidian','swiss'].includes(theme);
const useIcons=()=>['glass','obsidian','classic'].includes(theme);
const isPaper=()=>theme==='ascii';
const isTui=()=>theme==='terminal';
const nodeNames=['S1','S2','S3','S4','S5','S801'];
const records=keys=>data.history.filter(r=>keys.some(k=>Object.hasOwn(r.values,k)));
const valueLabel=(n,unit)=>num(n)?`${n.toFixed(2)}<small>${unit}</small>`:'—';
const delay=v=>num(v)?valueLabel(v,'ms'):err(v);
const failure=v=>v!=null&&!num(v);
const repeat=(n,draw)=>Array.from({length:n},(_,i)=>draw(i)).join('');
function bar(value,color,count=20){
  const fraction=num(value)?Math.min(1,Math.max(0,value/100)):0;
  if(!num(value))return '<span class="no-bar" aria-hidden="true"></span>';
  if(theme==='activity'||theme==='noc')return `<svg class="bar ${color}" viewBox="0 0 100 10" preserveAspectRatio="none" aria-hidden="true"><rect class="dim" width="100" height="10"/><rect width="${100*fraction}" height="10" fill="currentColor"/></svg>`;
  if(theme==='ink')return `<svg class="bar ${color}" viewBox="0 0 200 10" preserveAspectRatio="none" aria-hidden="true"><rect width="${200*fraction}" height="10" fill="currentColor"/>${repeat(19,i=>`<path d="M${(i+1)*10} 0v${i%5===4?10:4}" stroke="currentColor"/>`)}</svg>`;
  if(theme==='pixel')count=count>14?18:10;
  if(isPaper()){
    const cells=count>14?22:10;
    return `<span aria-hidden="true" class="chars ${color}">[${repeat(cells,i=>{
      const part=cells*fraction-i;
      return part>=.99?'<b>#</b>':part>0?'<b>+</b>':'<i>.</i>';
    })}]</span>`;
  }
  const gap=isTui()?1.4:2.2, w=count*10-gap;
  const cells=repeat(count,i=>`<rect x="${10*i}" width="${10-gap}" height="10" rx="${isTui()||theme==='pixel'?0:2.5}"/>`);
  return `<svg class="bar ${color}" viewBox="0 0 ${w} 10" preserveAspectRatio="none" aria-hidden="true">
    <g class="dim">${cells}</g><svg width="${w*fraction}" height="10" overflow="hidden"><g fill="currentColor">${cells}</g></svg></svg>`;
}
// Keep gaps between samples. An isolated success still gets a point.
function lineGraph(pts,peak,color){
  const pixel=theme==='pixel',paper=theme==='ink';
  let curve='',dots='',first=0,out='';
  const flush=()=>{
    if(!curve)return;
    if(!paper&&!pixel)out+=`<path d="${curve} V40H${first}Z" fill="currentColor" opacity=".13"/>`;
    out+=`<path d="${curve}" fill="none" stroke="currentColor" vector-effect="non-scaling-stroke" stroke-width="${paper?1.5:1.7}"/>`;
    curve='';
  };
  pts.forEach((n,i)=>{
    const x=i*10+5;
    if(!num(n)){
      flush();
      if(failure(n))dots+=`<path class="fail" d="M${x-4} 5l4 7 4-7v30l-4-7-4 7Z"/>`;
      return;
    }
    const y=pixel?36-4*Math.round(8*n/peak):+(37-34*n/peak).toFixed(2);
    if(!curve){
      first=x;curve=`M${x} ${y}`;
    }else if(pixel||theme==='noc')curve+=`H${x}V${y}`;
    else curve+=`L${x} ${y}`;
    if(pixel||paper||!num(pts[i-1])||!num(pts[i+1])){
      dots+=pixel?`<rect x="${x-3}" y="${y-2.5}" width="6" height="5"/>`:`<circle cx="${x}" cy="${y}" r="2.1"/>`;
    }
  });
  flush();
  return `<svg class="spark ${color}" viewBox="0 0 ${pts.length*10} 40" preserveAspectRatio="none" aria-hidden="true">${out}<g fill="currentColor">${dots}</g></svg>`;
}
// Missing samples leave holes. A failed connection always gets its own mark.
function spark(values,color='blue',size=30,peak=0,rows=1){
  const samples=values.slice(-size);
  const pts=Array(size-samples.length).fill(null).concat(samples);
  const max=peak||Math.max(.01,...pts.filter(num));
  if(['activity','noc','ink','pixel'].includes(theme))return lineGraph(pts,max,color);
  if(isPaper()){
    const line=repeat(rows,j=>`<span>${pts.map(v=>{
      if(failure(v))return '<em>!</em>';
      if(!num(v))return '<i> </i>';
      const h=v/max*rows-(rows-j-1);
      return h<=0?'<i> </i>':`<i>${'.,:+*#'[Math.min(5,Math.floor(h*6))]}</i>`;
    }).join('')}</span>`);
    return `<span aria-hidden="true" class="trace ${color}">${line}</span>`;
  }
  const marks=pts.map((v,i)=>{
    const x=i*10;
    if(failure(v))return `<rect class="fail" x="${x+2}" y="1" width="6" height="38"/>`;
    if(!num(v))return '';
    if(isTui()){
      const height=Math.round(v/max*10) || (v>0?1:0);
      return repeat(height,n=>`<rect x="${x+1}" y="${36-n*4}" width="8" height="3.15" opacity="${n===height-1?1:.57}"/>`);
    }
    const height=37*v/max;
    return `<rect x="${x+1}" y="${39-height}" width="7.6" height="${height}" rx="1.7"/>`;
  }).join('');
  return `<svg class="spark ${color}" aria-hidden="true" viewBox="0 0 ${size*10} 40" preserveAspectRatio="none">
    <g fill="currentColor">${marks}</g></svg>`;
}
function regionCode(region=''){
  if(/^[\u{1F1E6}-\u{1F1FF}]{2}$/u.test(region))
    return Array.from(region,c=>String.fromCharCode(c.codePointAt(0)-0x1F1E6+65)).join('');
  return /^[a-z]{2}$/i.test(region)?region.toUpperCase():'—';
}
function osMark(meta) {
  const os=meta.os||'';
  const image=os.includes('Ubuntu')?`<svg viewBox="0 0 24 24" class="os" aria-hidden="true">
    <circle cx="12" cy="12" r="8" fill="none" stroke="#ed541d" stroke-width="3.6" stroke-dasharray="13 3.75" stroke-dashoffset="6"/>
    <g fill="#ed541d" stroke="var(--card)" stroke-width="1.2"><circle cx="3" cy="12" r="3.5"/><circle cx="16.5" cy="4" r="3.5"/><circle cx="16.5" cy="20" r="3.5"/></g></svg>`:
    os.includes('Debian')?`<svg class="os" viewBox="0 0 24 24" aria-hidden="true"><path d="M11 23C-3 14 5-1 15 2c10 3 5 15-2 13C7 14 10 7 14 9c-3 0-4 4-1 5 6 2 9-9 1-10C5 2 1 15 11 23Z" fill="#e5084d"/></svg>`:icon('chip');
  return (meta.region?`<span class="flag">${esc(meta.region)}</span>`:'')+image;
}
function statusFor(c){
  const h=data.hosts[c.id],q=data.quotas[c.id],p=h?.presence;
  if(data.disconnected)return ['状态未知','pending','disconnected'];
  if(c.missing)return ['来源失效','bad','missing'];
  if(isJ(c)){
    if(q.error)return ['同步'+err(q.error),'bad'];
    return !q.stale?['已同步','online']:q.at?['已过期','bad']:['待同步','pending'];
  }
  if(c.tcpOnly||p?.status==='tcp')return ['仅 TCP','pending','tcp'];
  if(p?.status==='online')return p.reason==='retry'?['在线 · 重试','pending','retry']:['在线','online','fresh'];
  if(p?.status==='offline')return ['离线','bad offline',p.reason];
  if(p?.status==='pending')return [c.push?'待接入':'待采集','pending',p.reason];
  if(['denied','invalid','failed'].includes(p?.reason))return ['采集异常','bad',p.reason];
  return ['状态未知','pending',p?.reason];
}
function presenceInfo(c){
  if(isJ(c)||c.tcpOnly)return '';
  const h=data.hosts[c.id],p=h.presence;
  const [label,style,reason]=statusFor(c);
  const source=c.push?'探针':'只读采集';
  const why={
    fresh:c.push?'已收到有效探针心跳':'已取得有效主机样本',
    retry:h.error==='timeout'?'最近采集超时，仍在 100 秒宽限期内':'样本延迟，仍在 100 秒宽限期内',
    timeouts:`只读采集连续 ${p?.timeouts} 次超时，超过 100 秒未成功`,
    heartbeat:'超过 100 秒未收到有效探针心跳',
    enroll:'等待探针注册并上报首份样本',first:'等待首次采集',
    no_sample:'采集超时，尚无成功记录',missing:'采集来源缺失，请检查接入配置',
    denied:'访问被拒绝，请检查凭据、权限和主机身份',
    invalid:'采集数据无效，请检查采集源和系统时间',
    failed:'采集失败，请检查采集源、权限与网络',
    clock:'样本时间异常，请检查系统时间',observing:'面板刚启动或恢复，正在重新观察心跳',
    paused:'采集记录中断，等待新一轮采集',confirming:'采集超时，等待连续结果确认',
    unconfirmed:source+'中断，缺少其他主机的新样本，无法排除面板断网',
    disconnected:'浏览器与面板断开连接，正在重试'
  }[reason]||'等待有效监控数据';
  const stampAt=p?.lastSuccess||h.at;
  const last=stampAt?'最近成功 '+stamp(stampAt):'尚未成功采集';
  const note=reason==='timeouts'||reason==='heartbeat'?'仅表示监控失联，无法判断主机是否关机。':'';
  return `<section class="presence ${style}"><div><b>${label}</b> · ${why}</div>
    <span>${last}${h.at&&!live(h)?' · 保留上次读数':''}${note?'。'+note:''}</span></section>`;
}
function identity(c){
  const j=isJ(c),m=c.meta;
  const [label,state]=statusFor(c);
  const subtitle=j?m.package||'Just My Socks · 六节点共享':[(m.os||'Linux').replace('GNU/Linux ','').replace(/ \([^)]+\)$/,''),m.arch,m.virtualization].filter(Boolean).join(' · ');
  const region=j?'JMS':regionCode(m.region);
  const mark=['glass','obsidian','classic','activity'].includes(theme)?(j?icon('cube'):osMark(m)):`<span class="region">${isPaper()?'['+region+']':region}</span>`;
  return `<div class="identity"><div class="name">${mark}<strong>${esc(c.name)}</strong></div>
    <span class="state ${state}">${esc(label)}</span><span class="subtitle">${esc(subtitle)}</span></div>`;
}
function quota(c,full=false){
  if(c.tcpOnly)return '<section class="quota"><div class="qtitle">监控目标</div><div class="qvalue"><strong>仅测 TCP</strong></div><p>未接入资源及流量探针</p></section>';
  const q=data.quotas[c.id], j=isJ(c),bill=c.mode==='bill',u=j||bill?1e9:2**30,unit=j||bill?'GB':'GiB';
  const valid=num(q.used)&&num(q.limit)&&q.limit>0&&!q.expired;
  const stale=q.stale&&q.at, excess=valid&&q.used>q.limit;
  const open=!j&&!bill&&!c.limit;
  const unlimited=open&&(!c.push||c.unlimited);
  const percent=valid?q.used/q.limit*100:null;
  const amount=valid?(q.used>=q.limit?`0<small>${unit}</small>`:valueLabel((q.limit-q.used)/u,unit)):unlimited?'不限流量':open?'未设额度':'—';
  const usage=open?'本期 '+bytes(q.used):`${q.expired?'上期':'已用'} ${fmt(q.used,u)} / ${q.limit?Number(fmt(q.limit,u)):'—'} ${unit}`;
  const zone=c.push?c.zone:c.limit?'UTC':'Asia/Shanghai';
  const rule=({both:'双向',tx:'出站',rx:'入站'})[c.direction]||'双向';
  const source=j?'官方用量':bill?'账单快照':rule+'估算';
  const cycle=j?`每月 ${c.day} 日重置 · 洛杉矶`:
    bill?`${short(q.next)} 重置 · ${short(q.at)} 快照`:
    unlimited?`无配额重置 · ${q.since?day(q.since)+' 起统计':'待采集'}`:
    `每月 ${c.day} 日${open?'统计':'重置'} · ${zone==='Asia/Shanghai'?'北京时间':esc(zone)}`;
  const note=excess?'超出 '+fmt(q.used-q.limit,u)+' '+unit:q.expired?'跨期失效':q.gaps?'覆盖不完整':'';
  const extra=full&&!j?(bill?'供应商账单快照 · '+(q.at||'暂无记录'):'探针估算 · '+rule+'累计自 '+stamp(q.since)+(c.limit?'<br>下次重置 '+q.next:'')):'';
  const percentText=valid?percent.toFixed(2)+'%':c.bandwidth?c.bandwidth+' Mbps':'';
  return `<section class="quota${j?' jquota':''}">
    <div class="qtitle"><span>${stale?'上次剩余':'剩余流量'}</span><span>${source}${stale?' · <em>已过期</em>':''}</span></div>
    <div class="qvalue"><strong class="${excess?'bad':''}">${amount}</strong>${note?'<em>'+note+'</em>':''}</div>
    ${valid?bar(percent,excess?'red':'blue',isTui()?32:24):'<div class="no-limit"></div>'}
    <div class="usage"><span>${usage}</span><span>${percentText}</span></div>
    <div class="cycle">${useIcons()?icon('date'):''}${cycle}</div>
    ${j?'<div class="next">下次重置 <b>'+q.next+'</b></div>':''}
    ${extra?'<p>'+extra+'</p>':''}</section>`;
}
const sampleLabel=c=>{
  const h=data.hosts[c.id],q=data.quotas[c.id];
  if(isJ(c))return `JMS 官方 · 每 5 分钟 <time>${stamp(q.at)}</time>`;
  return `${c.push?'探针上报':c.probe?'只读探针':'仅 TCP'}${h.at&&!live(h)?' · 上次数据':''} <time>${h.at?(live(h)?time(h.at):stamp(h.at).slice(0,-3)):'暂无样本'}</time>`;
};
function latency(c,full=false){
  const rows=records(c.keys), r=rows.at(-1);
  const values=k=>rows.map(x=>x.values[k]);
  const when=data.tcp_stale&&r?'已过期':r?time(r.at):'待测量';
  const title=`data-history="${c.id}" aria-label="${esc(c.name)} TCP 对比"`;
  const source=`<span class="lat-source">${vantage(data)} · 每分钟 <time class="${data.tcp_stale?'bad':''}">${when}</time></span>`;
  if(!isJ(c)){
    const k=c.keys[0],entry=data.tcp[k],v=entry?.latest;
    const text=!k?c.port||c.portEnabled?'等待公网来源':'未开启':data.tcp_stale?'已过期':r?delay(v):'待测量';
    return `<button class="latency" ${title}><span class="tcp-name">${useIcons()?icon('net'):''}${tcpTitle()}</span>
      <span class="tcp-chart">${spark(values(k),'blue',30,0,isPaper()?2:1)}</span>
      <b class="${failure(v)||data.tcp_stale?'bad':''}">${text}</b>
      <span class="tcp-stat">中位 ${delay(entry?.median)} · 失败 ${entry?.total?entry.failures:'—'}</span>
      ${full?source:''}<span class="more" aria-hidden="true">›</span></button>`;
  }
  const vs=c.keys.map(k=>data.tcp[k]?.latest);
  const best=Math.min(...vs.filter(num));
  const scale=Math.max(.01,...c.keys.flatMap(k=>values(k).filter(num)));
  return `<button class="nodes" ${title}>
    <span class="nodeTitle">${tcpTitle()} <span>最近 30 轮 ›</span></span>
    <span class="nodegrid">${nodeNames.map((name,i)=>{
      const k=c.keys[i],v=vs[i];
      return `<span class="node ${failure(v)?'bad':v>=500?'slow':v===best&&!data.tcp_stale&&!tunnel()?'best':''}">
       <span>${name}</span>${spark(values(k),'blue',isPaper()?14:30,scale)}
       <b>${delay(v)}</b></span>`;
    }).join('')}</span>${source}</button>`;
}
const sensors=[['cpu','CPU','blue'],['mem','内存','purple'],['disk','磁盘','orange'],['load','负载','green']];
function resources(c,detail=false){
  const h=data.hosts[c.id], m=c.meta, cores=h.cpu_cores||m.cpu_cores;
  const compact=n=>n>=1024**2&&n<1024**3?Math.round(n/1024**2)+' MiB':bytes(n);
  const meters=sensors.map(([key,name,color])=>{
    const v=h[key], total=h[key+'_total']||m[key+'_total'];
    const used=num(v)&&total?compact(v*total/100):'—',cap=total?compact(total):'—';
    const capacity=used.split(' ')[1]===cap.split(' ')[1]?used.split(' ')[0]:used;
    const info=key==='cpu'?(cores?cores+' 核':'核数未知'):key==='load'?'1 分钟':total?capacity+' / '+cap:'容量未知';
    const ratio=key==='load'?(num(v)&&cores?v/cores*100:null):v;
    return `<div class="meter"><span class="sensor">${useIcons()?icon(key):''}${name}</span>
      <b>${key==='load'?fmt(v):pct(v)}</b>${theme==='activity'&&!detail&&h.trend.some(p=>num(p[key]))?spark(h.trend.map(p=>p[key]),color,30,key==='load'?0:100):bar(ratio,color,isTui()?16:14)}
      <span class="spec">${info}</span></div>`;
  }).join('');
  return `<div class="meters">${meters}</div>`;
}
function netRate(v){
  if(!num(v)||!isTui())return rate(v);
  const unit=v*8>=1e9?3:v*8>=1e6?2:v*8>=1e3?1:0;
  return valueLabel(v*8/1000**unit,['bps','Kbps','Mbps','Gbps'][unit]);
}
function traffic(c){
  const h=data.hosts[c.id];
  const half=(dir,label,color,iconId,total,meta)=>{
    const points=h.trend.map(p=>p[dir]);
    return `<div class="half ${color}"><span class="direction">${useIcons()?icon(iconId):dir==='tx'?'↑':'↓'}${label}</span>
      <strong>${netRate(h[dir])}</strong>${spark(points,color,isPaper()?10:24)}
      <span class="total">${total} ${bytes(h[meta])}</span></div>`;
  };
  return `<div class="traffic">${half('tx','上行','blue','up','出站','totalTx')}${half('rx','下行','green','down','入站','totalRx')}</div>`;
}
function lifetime(c){
  const h=data.hosts[c.id];
  return `<div class="bottom"><span>${useIcons()?icon('date'):''}到期 <b>${c.expires?short(c.expires):'—'}</b></span>
      <span>${useIcons()?icon('time'):''}运行 <b>${duration(h.uptime)}</b></span></div>`;
}
function footer(c){
  return `<div class="sampletime"><span>${sampleLabel(c)}</span>${isJ(c)?'':'<span>'+vantage(data)+'</span>'}</div>`;
}
function cardHTML(c){
  const j=isJ(c),head=identity(c), bill=quota(c), ping=latency(c), end=footer(c);
  if(c.tcpOnly)return head+bill+ping+`<div class="sampletime">${vantage(data)} · 每分钟测量</div>`;
  if(theme==='activity')return `<div class="process">${head}${j?'':lifetime(c)}${end}</div>${bill}${j?'':resources(c)+traffic(c)}${ping}`;
  if(theme==='noc')return `<div class="rackHeading">${head}${end}</div>
    <div class="rackData">${bill}${ping}</div>${j?'':resources(c)+traffic(c)+lifetime(c)}`;
  if(theme==='ink')return `${head}${bill}${j?'':resources(c)}${ping}${j?'':traffic(c)+lifetime(c)}${end}`;
  if(theme==='pixel')return `${head}<div class="cartridge"><div class="screen">${bill}${j?'':ping}</div>
    <div class="readout">${j?ping:resources(c)+traffic(c)}</div></div>${j?'':lifetime(c)}${end}`;
  if(isTui()){
    const parts=j?'':`<div class="rack sensors">${resources(c)}${lifetime(c)}</div>
      <div class="rack io">${traffic(c)}</div>`;
    return `<div class="rail">${head}${end}</div><div class="console-row">${bill}${parts}${ping}</div>`;
  }
  if(isPaper()){
    return `${head}<div class="book">${bill}${j?ping:resources(c)+ping+traffic(c)}</div>
      <div class="print-foot">${j?'':lifetime(c)}${end}</div>`;
  }
  return head+bill+ping+(j?'':resources(c)+traffic(c)+lifetime(c))+end;
}
function historyHTML(c){
  const sub=isJ(c);
  const list=sub?c.keys.map((key,i)=>[key,nodeNames[i],false]):
    data.cards.filter(x=>!isJ(x)).map(x=>[x.keys[0],x.name,x===c]);
  const rows=records(list.map(x=>x[0]));
  const peak=list.reduce((high,[k])=>Math.max(high,...rows.map(r=>r.values[k]).filter(num)),.01);
  const range=rows.length?`${time(rows[0].at)} — ${time(rows.at(-1).at)} · ${rows.length} 轮`:'暂无建连样本';
  const graph=list.map(([key,name,active])=>{
    const entry=data.tcp[key], pts=rows.map(r=>r.values[key]);
    const title=rows.map((x,i)=>time(x.at)+' '+ms(pts[i])).join('&#10;');
    return `<div class="comparison ${active?'focus':''}">
      <b class="series">${esc(name)}</b>
      <div class="plot" title="${title}">${spark(pts,active?'green':'blue',30,peak,4)}</div>
      <b class="${failure(entry?.latest)?'bad':''}"><small>最新 </small>${delay(entry?.latest)}</b>
      <span><small>中位 </small>${delay(entry?.median)}</span>
      <span class="${entry?.failures?'bad':''}"><small>失败 </small>${entry?.total?entry.failures:'—'}</span></div>`;
  }).join('');
  return `<div class="range"><b>${vantage(data)}</b><span>${range}</span>${data.tcp_stale?'<em>已过期</em>':''}</div>
    <div class="comparison labels"><span>${sub?'节点':'主机'}</span><span>由旧到新 →</span><span>最新</span><span>中位数</span><span>失败</span></div>
    <div class="series-list">${graph||'<p>正在等待采集</p>'}</div>
    <p class="legend">每分钟建连，5 秒超时 · ${theme==='ink'?'黑色竖标':isPaper()?'红色 ! ':'红色标记'}表示失败，成功样本计算中位数。${tunnel()?'隧道可能提前应答，无法据此判断远端延迟或可用性。':''}</p>
    ${rows.length?`<details id="raw" ${isTui()?'open':''}><summary>逐轮读数（ms）</summary><div class="scroll"><table><thead><tr><th>时间</th>${list.map(([,n])=>'<th>'+esc(n)+'</th>').join('')}</tr></thead>
    <tbody>${rows.slice().reverse().map(r=>`<tr><th>${time(r.at)}</th>${list.map(([k])=>`<td class="${failure(r.values[k])?'bad':''}">${ms(r.values[k]).replace(' ms','')}</td>`).join('')}</tr>`).join('')}</tbody></table></div></details>`:''}`;
}
function infoHTML(c){
  const h=data.hosts[c.id],m=c.meta;
  const attrs=[['操作系统',m.os],['架构',m.arch],['处理器',m.cpu_name],['虚拟化',m.virtualization],
    ['内核',m.kernel_version],['地区',m.region],['到期',c.expires],['运行时长',duration(h.uptime)]];
  const metrics=[...sensors,['tx','上行','blue'],['rx','下行','green']];
  const facts=`<section class="facts"><div class="line"><h3>实例信息</h3><span>${stamp(h.at)}</span></div>
    <dl>${attrs.map(([k,v])=>`<div><dt>${k}</dt><dd>${esc(v||'—')}</dd></div>`).join('')}</dl></section>`;
  const stats=`<section class="stats"><div class="line"><h3>资源与网络</h3><span>累计值自本次开机起</span></div>
    ${resources(c,true)}${traffic(c)}${h.note?'<p>'+esc(h.note)+'</p>':''}</section>`;
  const charts=`<section class="charts"><div class="line"><h3>采样趋势</h3><span>最近 ${h.trend.length} 次</span></div>
    <div class="trends">${metrics.map(([key,name,color])=>{
      const pts=h.trend.map(x=>x[key]);
      return `<div><div class="line"><span>${name}</span><b>${key==='tx'||key==='rx'?rate(h[key]):key==='load'?fmt(h[key]):pct(h[key])}</b></div>
      ${pts.some(num)?spark(pts,color,30,0,3):'<span class="no-data">暂无数据</span>'}</div>`;
    }).join('')}</div></section>`;
  return isTui()?stats+charts+facts:isPaper()?facts+stats+charts:stats+facts+charts;
}
function detailHTML(c){
  const j=isJ(c);
  const info=`${identity(c)}${presenceInfo(c)}<div class="inspector ${c.kind}">${quota(c,true)}${latency(c,true)}
    ${j?footer(c):c.tcpOnly?'':infoHTML(c)}</div>`;
  const note=tunnel()?'<p class="tunnel-note">TCP 经系统隧道建连，不能据此判断远端延迟或可用性。</p>':'';
  if(data.readOnly)return info+note;
  return info+note+`<div class="actions">${c.push?'<button id="install">复制安装命令</button>':''}
   <button class="bad" id="remove">移除监控</button></div>`;
}
function openDialog(kind,title,html,refresh=false) {
  const content=$('#detail'),top=refresh?content.scrollTop:0;
  const expanded=refresh?$('#raw')?.open:undefined, left=$('.scroll')?.scrollLeft||0;
  const focus=refresh&&document.activeElement?.id;
  view=kind;
  modal.className=kind;
  $('#edit').hidden=kind!=='details'||data.readOnly||cardFor(selected)?.missing;
  $('#title').textContent=title;
  content.innerHTML=html;
  if(!modal.open) modal.showModal();
  if(expanded!==undefined&&$('#raw')){$('#raw').open=expanded;$('.scroll').scrollLeft=left;}
  content.scrollTop=top;
  if(focus) document.getElementById(focus)?.focus({preventScroll:true});
}
function details(id,refresh=false){
  selected=id;
  const c=cardFor(id);
  if(!c)return modal.close();
  openDialog('details',c.name+' · 详情',detailHTML(c),refresh);
}
function historyView(id,refresh=false){
  if(!refresh)fromDetail=view==='details'&&modal.open;
  selected=id;
  const c=cardFor(id);
  if(!c)return modal.close();
  openDialog('history',(isJ(c)?'JMS':'VPS')+' · TCP 建连耗时',historyHTML(c),refresh);
}
const currentView=()=>{
  const h=location.hash;
  if(h==='#settings')return 'settings';
  if(!data?.readOnly&&h==='#nodes')return 'nodes';
  if(!data?.readOnly&&h==='#subs')return 'subs';
  return 'overview';
};
const inSettings=()=>currentView()==='settings';
function navigate(target){
  if(target==='overview'){
    if(location.hash)history.replaceState(null,'',location.pathname+location.search);
    route();
  }else if(location.hash==='#'+target){
    route();
  }else{
    location.hash=target;
  }
}
function goBack(){
  if(currentView()!=='overview')modal.close();
  else if((view==='history'&&fromDetail)||view==='edit'||view==='remove')details(selected);
  else modal.close();
}
function readOnlyHelp(){
  const host=data.source==='本机 Mac'?'Mac':'主机';
  const address='http://127.0.0.1'+(location.port?':'+location.port:'')+'/#settings';
  return `<strong>当前入口仅供查看</strong>
    <p>此入口不能添加、编辑或移除服务。请在运行面板的${host==='Mac'?' Mac ':host}上打开管理地址。</p>
    <code>${address}</code><p>此地址仅限该主机使用，请勿在当前设备打开。</p>`;
}
function manager(){
  const hint=$('#manageHint');
  if(!data||data.readOnly){
    if(hint)hint.hidden=true;
    return;
  }
  const cards=data.cards,canSort=cards.length>1;
  if(hint)hint.hidden=!canSort;
  const rows=cards.map((c,idx)=>{
    const source=c.missing?'来源失效':isJ(c)?'Just My Socks':c.push?'Linux VPS · 只读探针':c.probe?'Linux VPS · 已接入':'VPS · TCP';
    const id=esc(c.id),name=esc(c.name),numStr=String(idx+1).padStart(2,'0');
    const orderControls=canSort?`<span class="svc-order-btns">
      <button type="button" class="sub-icon-btn svc-move-btn" data-service-move="up" data-id="${id}" ${idx===0?'disabled':''} title="上移" aria-label="上移 ${name}">${CHEV_UP}</button>
      <button type="button" class="sub-icon-btn svc-move-btn" data-service-move="down" data-id="${id}" ${idx===cards.length-1?'disabled':''} title="下移" aria-label="下移 ${name}">${CHEV_DN}</button>
    </span>`:'';
    return `<li class="svc-row" data-service-id="${id}"${canSort?' draggable="true"':''}>
      <span class="svc-rank" aria-hidden="true">${canSort?'<span class="svc-drag-handle" title="拖拽调整排序">⋮⋮</span>':''}<span class="svc-index">${numStr}</span></span>
      <div class="svc-info"><strong>${name}</strong><small>${source}</small></div>
      <div class="svc-controls">
        ${orderControls}
        <span class="svc-row-ops">
          ${c.missing?'':`<button type="button" id="edit-${id}" data-edit="${id}" aria-label="编辑 ${name}">编辑</button>`}
          <button type="button" id="remove-${id}" data-remove="${id}" aria-label="移除 ${name}">移除</button>
        </span>
      </div></li>`;
  }).join('');
  $('#manage').innerHTML=rows?`<ul class="services">${rows}</ul>`:'<p>尚未添加服务，选择上方的服务类型即可开始。</p>';
}
function syncCardsDOM(){
  if(!data)return;
  const cardsEl=$('#cards');
  for(const el of [...cardsEl.children]) if(!cardFor(el.id)) el.remove();
  data.cards.forEach((c,idx)=>{
    let el=document.getElementById(c.id);
    if(!el){
      el=document.createElement('article');
      el.id=c.id;
      el.tabIndex=0;
      el.setAttribute('role','button');
      el.setAttribute('aria-haspopup','dialog');
    }
    if(cardsEl.children[idx]!==el) cardsEl.insertBefore(el,cardsEl.children[idx]||null);
    const [label,state]=statusFor(c);
    el.setAttribute('aria-label',c.name+' '+label+' 详情');
    el.className='card '+c.kind+(state.includes('bad')?' alert':'');
    const focused=el.querySelector('button')===document.activeElement;
    el.innerHTML=cardHTML(c);
    if(focused)el.querySelector('button')?.focus({preventScroll:true});
  });
}
function renderOverviewSummary(){
  const box=$('#overviewSummary');
  if(!box)return;
  if(!data||!isFlagship()||!data.cards.length){
    box.hidden=true;
    return;
  }
  const hosts=data.cards.filter(c=>!isJ(c));
  const online=hosts.filter(c=>statusFor(c)[1]==='online').length;
  const offline=hosts.filter(c=>statusFor(c)[1].includes('bad')).length;
  const hostDot=offline?'bad':online?'ok':'warn';
  const hostSub=offline?`${offline} 台离线或异常`:hosts.length?`${hosts.length} 台主机在线`:`${data.cards.length} 项监控服务`;

  if(data.readOnly){
    const latestTcp=latest(data)?time(latest(data).at):'待测量';
    box.innerHTML=`
      <div class="bento-stat"><span class="bento-stat-label"><span>主机状态</span><span class="sub-dot ${hostDot}"></span></span><strong class="bento-stat-val">${hosts.length?`${online} / ${hosts.length}`:data.cards.length}</strong><span class="bento-stat-sub">${esc(hostSub)}</span></div>
      <div class="bento-stat"><span class="bento-stat-label"><span>监控服务</span></span><strong class="bento-stat-val">${data.cards.length}</strong><span class="bento-stat-sub">实时遥测面板</span></div>
      <div class="bento-stat"><span class="bento-stat-label"><span>TCP 探测</span></span><strong class="bento-stat-val">${esc(latestTcp)}</strong><span class="bento-stat-sub">${esc(vantage(data))}</span></div>
      <div class="bento-stat"><span class="bento-stat-label"><span>访问模式</span><span class="sub-dot ok"></span></span><strong class="bento-stat-val">只读</strong><span class="bento-stat-sub">局域网安全视图</span></div>`;
    box.hidden=false;
    return;
  }

  const profiles=getProfiles();
  const cur=activeProfile();
  const s=cur?.stats||subsData?.stats||{};
  const totalNodes=subsData?(s.totalCount??0):'—';
  const nodeSub=subsData?`${s.customCount??0} 自建 · ${s.upstreamCount??0} 上游${s.demotedCount?' · '+s.demotedCount+' 沉底':''}`:'加载节点快照…';
  const subCount=subsData?profiles.length:'—';
  const compileMs=subsData?`${subsData.compileMs??s.compileMs??0} ms`:'—';

  box.innerHTML=`
    <div class="bento-stat"><span class="bento-stat-label"><span>在线主机</span><span class="sub-dot ${hostDot}"></span></span><strong class="bento-stat-val">${hosts.length?`${online} / ${hosts.length}`:data.cards.length}</strong><span class="bento-stat-sub">${esc(hostSub)}</span></div>
    <div class="bento-stat"><span class="bento-stat-label"><span>可用代理节点</span><span class="sub-dot ${subsData&&(s.totalCount||0)>0?'ok':'muted'}"></span></span><strong class="bento-stat-val">${totalNodes}</strong><span class="bento-stat-sub">${esc(nodeSub)}</span></div>
    <div class="bento-stat"><span class="bento-stat-label"><span>多端订阅</span></span><strong class="bento-stat-val">${subCount}</strong><span class="bento-stat-sub">四类客户端直出</span></div>
    <div class="bento-stat"><span class="bento-stat-label"><span>快照导出延迟</span><span class="sub-dot ok"></span></span><strong class="bento-stat-val">${esc(compileMs)}</strong><span class="bento-stat-sub">内存预编译直出</span></div>`;
  box.hidden=false;
}
function route(){
  if(!data)return;
  const v=currentView(), ro=!!data.readOnly;
  $('#viewOverview').hidden=v!=='overview';
  $('#viewNodes').hidden=v!=='nodes'||ro;
  $('#viewSubs').hidden=v!=='subs'||ro;
  $('#looks').hidden=v!=='settings';
  $('#back').hidden=v==='overview';
  $('#add').hidden=v!=='overview'||ro;
  $('#empty').hidden=v!=='overview'||!!data.cards.length;
  $('#subPolicyCard').hidden=ro;
  if($('#authSecurityCard'))$('#authSecurityCard').hidden=ro;
  document.querySelector('[data-nav="nodes"]').hidden=ro;
  document.querySelector('[data-nav="subs"]').hidden=ro;
  for(const btn of document.querySelectorAll('#appNav .nav-item')){
    const active=btn.dataset.nav===v;
    if(active)btn.setAttribute('aria-current','page');
    else btn.removeAttribute('aria-current');
  }
  $('#settings').setAttribute('aria-expanded',String(v==='settings'));
  if(v==='settings'){
    manager();
    if(!ro)loadAuthSettings();
  }
  if(!ro&&(v==='nodes'||v==='subs'||v==='settings'||!subsData))loadSubs();
  if(modal.open)modal.close();
  if(tplDrawer?.open)tplDrawer.close();
  if(clientsDrawer?.open)clientsDrawer.close();
  window.scrollTo(0,0);
}
function removeService(c){
  if(!data||data.readOnly||!c)return;
  selected=c.id;
  revision=data.revision;
  openDialog('remove','移除监控',`<p>确认停止监控「${esc(c.name)}」并清除这项服务的本地记录？不会修改远端主机或订阅。</p>
    <p id="notice" role="alert" hidden></p><div class="actions"><button data-cancel>取消</button><button id="confirm" class="danger">确认移除</button></div>`);
}
function render(body){
  const initial=!data, changed=data?.revision!==body.revision;
  if(!data){
    let saved=theme;
    try{saved=localStorage.getItem('monitor-look');}catch{}
    setTheme(saved);
  }
  data=body;
  $('#loginWrap').hidden=true;
  $('#dashboard').hidden=false;
  $('#manageActions').hidden=$('#firstAdd').hidden=$('#manage').hidden=$('#subPolicyCard').hidden=!!data.readOnly;
  if($('#authSecurityCard'))$('#authSecurityCard').hidden=!!data.readOnly;
  if($('#manageHint'))$('#manageHint').hidden=!!data.readOnly||data.cards.length<2;
  $('#readOnlyNote').hidden=!data.readOnly;
  $('#readOnlyNote').innerHTML=data.readOnly?readOnlyHelp():'';
  $('#emptyNote').textContent=data.readOnly?'当前为只读模式，请打开设置查看管理方式。':'添加 Linux VPS 或 Just My Socks 开始监控。';
  $('#origin').textContent=vantage(data)+' · TCP '+(latest(data)?time(latest(data).at):'待测量')+(data.tcp_stale?' · 已过期':'')+(tunnel()?' · 建连耗时不能代表远端延迟或可用性':'');
  $('#warning').textContent=data.disconnected?'连接中断 · 当前为 '+stamp(data.now)+' 的过期数据':
    data.storage_error?'本地缓存写入失败，重启后可能丢失最近样本。':'';
  $('#warning').hidden=!data.storage_error&&!data.disconnected;
  document.body.classList.toggle('disconnected',!!data.disconnected);
  $('#empty').hidden=currentView()!=='overview'||!!data.cards.length;
  if(initial)route();
  else if(changed){
    if(inSettings())manager();
    if(!data.readOnly)loadSubs();
  }
  renderOverviewSummary();
  syncCardsDOM();
  if(modal.open&&view==='details')details(selected,true);
  else if(modal.open&&view==='history')historyView(selected,true);
}
function login(message=''){
  $('#looks').hidden=true;
  $('#viewNodes').hidden=true;
  $('#viewSubs').hidden=true;
  $('#subPolicyCard').hidden=true;
  if($('#authSecurityCard'))$('#authSecurityCard').hidden=true;
  $('#overviewSummary').hidden=true;
  resetSubsUI();
  resetAuthUI();
  dragServiceId=null;
  if($('#manageHint'))$('#manageHint').hidden=true;
  $('#manage').replaceChildren();
  delete document.documentElement.dataset.theme;
  syncThemeColor('login');
  resetPasswordVisibility();
  if(modal.open)modal.close();
  if(tplDrawer?.open)tplDrawer.close();
  if(clientsDrawer?.open)clientsDrawer.close();
  data=null;
  $('#edit').hidden=true;
  $('#readOnlyNote').replaceChildren();
  selected=null;
  $('#origin').textContent='';
  $('#cards').replaceChildren();
  $('#detail').replaceChildren();
  $('#title').replaceChildren();
  $('#loginWrap').hidden=false;
  $('#login').hidden=false;
  if($('#totpForm'))$('#totpForm').hidden=true;
  $('#dashboard').hidden=true;
  $('#error').textContent=message;
  $('#error').hidden=!message;
  document.body.classList.remove('disconnected');
  loadAuthMeta();
}
function setTheme(value){
  theme=styles.includes(value)?value:'glass';
  document.documentElement.dataset.theme=theme;
  syncThemeColor(theme);
  for(const item of lookItems)item.setAttribute('aria-pressed',String(item.dataset.look===theme));
}
const REQ_TIMEOUT_MS=15000;
const META_TIMEOUT_MS=10000;
const waitMs=ms=>new Promise(resolve=>setTimeout(resolve,ms));
function isTimeoutErr(err){
  return err?.name==='TimeoutError'||err?.name==='AbortError';
}
function describeNetError(err,fallback='网络连接异常，请稍后重试'){
  if(err?.httpStatus){
    const s=err.httpStatus;
    if(s===403)return '请求被网关或服务端拒绝 (HTTP 403)，请刷新页面后重试';
    if(s===429)return '尝试过多，请稍后再试';
    if(s===502||s===503||s===504)return `服务或隧道暂时不可用 (HTTP ${s})，请稍后重试`;
    return `服务端返回异常 (HTTP ${s})，请稍后重试`;
  }
  if(isTimeoutErr(err))return '请求超时（隧道或网络响应较慢），请稍后重试';
  return fallback;
}
function cancelPendingPoll(){
  generation++;
  clearTimeout(timer);
  request?.abort();
  request=null;
}
function finishLoginPoll(){
  cancelPendingPoll();
  return poll({retries:1});
}
function schedule(){
  clearTimeout(timer);
  timer=setTimeout(poll,10000);
}
async function poll({retries=0,initial=false}={}){
  if(request||pending)return false;
  const current=generation;
  let lastErr=null;
  try{
    for(let attempt=0;attempt<=retries;attempt++){
      const controller=request=new AbortController();
      let timedOut=false;
      const abort=setTimeout(()=>{timedOut=true;controller.abort();},REQ_TIMEOUT_MS);
      try{
        const r=await fetch('/gate/status',{cache:'no-store',signal:controller.signal});
        if(current!==generation)return false;
        if(r.status===401){
          if(!initial||$('#loginWrap').hidden||data)login(data?'登录已过期':'');
          return false;
        }
        if(!r.ok){
          const e=Error('HTTP '+r.status);
          e.httpStatus=r.status;
          throw e;
        }
        const d=await r.json();
        if(current===generation){render(d);return true;}
        return false;
      }catch(err){
        if(current!==generation)return false;
        if(timedOut&&err?.name==='AbortError'){
          const te=Error('timeout');te.name='TimeoutError';lastErr=te;
        }else{
          lastErr=err;
        }
        const retryable=!err?.httpStatus||err.httpStatus>=500;
        if(attempt<retries&&retryable){
          clearTimeout(abort);
          if(request===controller)request=null;
          await waitMs(400);
          if(current!==generation)return false;
          continue;
        }
        if(!data){
          // On initial cold-start probe, quietly open login without showing a misleading
          // red error while the user may already be pasting or typing credentials.
          if(initial){
            if($('#loginWrap').hidden)login('');
          }else{
            login(describeNetError(lastErr));
          }
        }else{
          render({...data,disconnected:true});
        }
        return false;
      }finally{
        clearTimeout(abort);
        if(request===controller)request=null;
      }
    }
    return false;
  }finally{
    if(current===generation&&data)schedule();
  }
}
async function api(path,body){
  const options=body?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{};
  let r;
  try{
    r=await fetch('/gate/'+path,{...options,cache:'no-store',signal:AbortSignal.timeout(REQ_TIMEOUT_MS)});
  }catch(err){
    throw Error(describeNetError(err));
  }
  if(r.status===401){login('登录已过期'); throw Error('登录已过期');}
  const result=await r.json().catch(()=>({}));
  if(!r.ok){
    const fallback=r.status===403?'请求被拒绝 (HTTP 403)':r.status>=500?`服务暂时不可用 (HTTP ${r.status})`:'无法保存，请稍后重试';
    throw Error(result.error||fallback);
  }
  return result;
}
function warn(message){
  if($('#notice')){$('#notice').textContent=message;$('#notice').hidden=false;}
}
function settingsHTML(item){
  const track=item.push;
  const zone=item.zone||'Asia/Shanghai';
  const direction=item.direction||'both';
  const mode=item.unlimited?'unlimited':item.limit?'limit':track?'unknown':'unlimited';
  return `<details class="options" ${view==='edit'?'open':''}><summary>${item.mode==='bill'?'到期日期':track?'流量套餐、重置与延迟':'流量套餐与重置'}${view==='add'?'（选填）':''}</summary><div class="pairs">
    ${item.mode!=='bill'&&Object.hasOwn(item,'limit')?`<label>流量套餐<select name="mode" id="mode">
      ${track?'<option value="unknown">暂不设额度</option>':''}
      <option value="unlimited" ${mode==='unlimited'?'selected':''}>不限流量</option>
      <option value="limit" ${mode==='limit'?'selected':''}>限量套餐</option></select></label>
      <label id="allowance" ${mode==='limit'?'':'hidden'}>额度（GiB）<input name="limit" type="number" min="1" max="4000000" value="${item.limit||''}"></label>
      <label>每月重置日<input name="day" type="number" min="1" max="31" value="${item.day||1}"><small class="sub-muted">29–31 日在小月自动按月末结算</small></label>`:''}
    ${track?`<label>流量统计<select name="direction">${[['both','双向合计'],['tx','仅出站'],['rx','仅入站']].map(([v,t])=>`<option value="${v}" ${direction===v?'selected':''}>${t}</option>`).join('')}</select></label>
      <label>时区<input name="zone" list="zones" value="${esc(zone)}"></label><datalist id="zones"><option>Asia/Shanghai</option><option>UTC</option><option>America/Los_Angeles</option></datalist>
      <label>TCP 延迟端口<input name="port" type="number" min="1" max="65535" placeholder="留空关闭测量" value="${item.port||''}"></label>`:''}
    <label>到期日期<input type="date" name="expires" value="${esc(item.expires)}"></label>
  </div>${track?'<p>延迟目标为探针上报的公网 IPv4。填写端口后，每分钟测量一次。</p>':''}</details>`;
}
let choices=[];
function subscriptionFields(item,editing,importing){
  const basic=`<label>每月重置日（洛杉矶时间）<input type="number" name="day" required min="1" max="31" value="${item.day||13}"><small class="sub-muted">29–31 日在小月自动按月末结算</small></label>`;
  if(importing)return basic+'<p>用量、额度和节点从已选来源读取。</p>';
  const secret=(key,label,hint,max)=>`<label>${label}<input name="${key}" type="password" autocomplete="off" spellcheck="false" autocapitalize="none" maxlength="${max}" data-1p-ignore data-bwignore placeholder="${editing?'留空保留原值':hint}" ${editing?'':'required'}></label>`;
  const inputs=`<p>额度和用量从官方接口获取。仅填写已获授权的节点，保存后不显示原值。</p>
    ${secret('counter','官方流量计数链接','HTTPS 计数链接，非订阅链接',768)}
    <div class="pairs">${nodeNames.map(n=>secret(n.toLowerCase(),n,'IPv4:端口',21)).join('')}</div>`;
  return basic+(editing?`<details class="options"><summary>更换计数链接或节点</summary>${inputs}</details>`:inputs);
}
function fields(kind,edit=null){
  const sources=choices.filter(c=>c.kind===kind);
  const direct=kind==='vps'?'安装只读探针':'填写官方计数链接和六节点';
  const select=!edit&&(sources.length||kind==='vps')?`<label>接入方式<select id="source">
    <option value="">${direct}</option>${kind==='vps'?'<option value="tcp">仅测 TCP 延迟</option>':''}${sources.map(s=>`<option value="${s.id}">${esc(s.name)}</option>`).join('')}</select></label>`:'';
  $('#fields').innerHTML=select+`<label>服务名称<input id="serviceName" name="name" maxlength="24" required placeholder="${kind==='vps'?'例如 生产主机':'例如 我的订阅'}" autocomplete="off"></label><div id="optional"></div>`;
  function sync(){
    const source=sources.find(s=>s.id===$('#source')?.value);
    const item=edit||source||{push:true,limit:0};
    if(item.name)$('#serviceName').value=item.name;
    if(item.tcpOnly||$('#source')?.value==='tcp'){
      $('#optional').innerHTML=`<label>授权目标（公网 IPv4:端口）<input type="password" name="tcp" maxlength="21" autocomplete="off" placeholder="${edit?'留空保留原目标':'IPv4:端口'}" ${edit?'':'required'}></label>
        <p>每分钟只测一次建连。资源和流量需要安装只读探针。</p>`;
      return;
    }
    const hint=item.push?(edit?'接入方式为只读探针。需要重新安装时，从服务详情复制安装命令。':'添加后在目标 Linux 主机执行安装命令。首次上报后，卡片由「待接入」变为「在线」。'+(data.localOnly?' 当前仅限本机，远端安装前须配置可达的 HTTPS 上报地址。':'')):'';
    $('#optional').innerHTML=kind==='vps'?(hint?`<p>${hint}</p>`:'')+settingsHTML(item):subscriptionFields(item,!!edit,!!source);
    const mode=$('#mode');
    if(mode){
      mode.onchange=()=>{
        const inactive=mode.value!=='limit';
        $('#allowance').hidden=inactive;
        $('#allowance input').disabled=inactive;
      };
      mode.onchange();
    }
  }
  if($('#source'))$('#source').onchange=sync;
  sync();
  $('#serviceName').focus();
}
async function editor(item,initialKind='vps'){
  if(!data||data.readOnly||pending)return;
  if(item)selected=item.id;
  const kind=item?.kind||initialKind;
  revision=data.revision;
  choices=[];
  openDialog(item?'edit':'add',item?'编辑服务':'添加服务',`<form id="serviceForm" autocomplete="off">
    ${item?'':'<div class="switch"><button type="button" data-kind="vps" aria-pressed="true">Linux VPS</button><button type="button" data-kind="jms" aria-pressed="false">Just My Socks</button></div>'}
    <div id="fields"></div><p id="notice" role="alert" hidden></p>
    <div class="actions"><button type="button" data-cancel>取消</button><button id="save" class="primary">${item?'保存':'添加服务'}</button></div>
    </form>`);
  const form=$('#serviceForm');
  form.dataset.kind=kind;
  for(const button of form.querySelectorAll('[data-kind]'))button.setAttribute('aria-pressed',String(button.dataset.kind===kind));
  fields(kind,item);
  if(item)return;
  try{
    const r=await api('sources');
    if(!modal.open||form!==$('#serviceForm'))return;
    choices=r.sources;
    if(choices.length&&!form.dataset.dirty)fields(form.dataset.kind);
    if(r.invalid)warn('有接入文件未通过校验，请核对服务端配置。');
  }catch(e){warn(e.message);}
}
async function change(payload){
  if(pending||!data||data.readOnly)return;
  const gen=++generation;
  pending=true;request?.abort();request=null;
  try{
    const d=await api('services',{...payload,revision});
    if(gen!==generation||!data)return;
    const active=modal.open&&view===payload.action;
    render(d);selected=d.changed;
    if(!active)return;
    if(payload.action==='add'&&payload.push)installDialog();
    else if(inSettings())modal.close();
    else if(payload.action==='remove')modal.close();
    else if(payload.action==='edit')details(selected);
    else modal.close();
  }catch(e){warn(e.message);}
  finally{pending=false;if(data)schedule();}
}
function submitService(e){
  e.preventDefault();
  if(e.target.id==='subForm')return submitSubForm(e);
  if(e.target.id==='authForm')return submitAuthForm(e);
  if(!data||data.readOnly||pending)return;
  const f=e.target, kind=f.dataset.kind;
  const fd=new FormData(f);
  const id=view==='edit'?selected:fd.has('tcp')?'':$('#source')?.value||'';
  const push=view==='edit'?cardFor(id)?.push:!id&&!fd.has('tcp')&&kind==='vps';
  const payload={action:view,id,name:fd.get('name'),kind};
  if(kind==='vps'){
    if(fd.get('tcp')?.trim())payload.connection={tcp:fd.get('tcp').trim()};
    payload.expires=fd.get('expires')||'';
    if(fd.has('mode')){
      if(fd.get('mode')==='limit'&&!Number(fd.get('limit')))return warn('请填写套餐额度');
      payload.limit=fd.get('mode')==='limit'?Number(fd.get('limit')):0;
      payload.day=Number(fd.get('day'));
    }
    if(push)Object.assign(payload,{push:true,unlimited:fd.get('mode')==='unlimited',
      zone:fd.get('zone'),direction:fd.get('direction'),port:Number(fd.get('port'))});
  }else{
    payload.day=Number(fd.get('day'));
    const connection={};
    for(const key of ['counter',...nodeNames.map(n=>n.toLowerCase())]){
      const value=fd.get(key)?.trim();
      if(value)connection[key]=value;
    }
    if(!id||Object.keys(connection).length)payload.connection=connection;
  }
  change(payload);
}
function installDialog(){
  openDialog('install','安装只读探针',`<p>${esc(cardFor(selected).name)} 已添加。在这台 Linux 主机上执行一次安装命令，首次上报后卡片会自动更新。</p>
    ${data.localOnly?'<p class="bad">当前接收地址仅限本机。远端安装前请按部署说明设置可达的 HTTPS 上报地址（MONITOR_INGEST_URL），重启面板后再从详情复制命令。</p>':''}
    <p>首份上报后显示「在线」和采样时间，第二份样本到达后开始计算速率。</p>
    <p>一次性命令 10 分钟内有效，请勿分享。</p>
    <p id="notice" role="status" hidden></p>
    <div class="actions"><button data-done>完成</button><button id="copy" class="primary">复制安装命令</button></div>`);
}
async function copyCommand(){
  const button=$('#copy');
  button.disabled=true;
  try{
    const {command}=await api('install',{id:selected});
    if(!command || !navigator.clipboard)throw Error();
    await navigator.clipboard.writeText(command);
    button.textContent='已复制';
  }catch{warn('未能复制，请允许浏览器写入剪贴板后重试。');}
  finally{button.disabled=false;}
}
$('#lan-note').hidden=location.protocol!=='http:'||['localhost','127.0.0.1'].includes(location.hostname);
function resetPasswordVisibility(){
  const inp=$('#password'),tog=$('#passwordToggle');
  if(inp)inp.type='password';
  if(tog){
    tog.setAttribute('aria-pressed','false');
    tog.setAttribute('aria-label','显示密码');
    const openIco=tog.querySelector('.eye-open'),closedIco=tog.querySelector('.eye-closed');
    if(openIco)openIco.hidden=false;
    if(closedIco)closedIco.hidden=true;
  }
}
if($('#passwordToggle'))$('#passwordToggle').onclick=()=>{
  const inp=$('#password'),tog=$('#passwordToggle');
  if(!inp||!tog)return;
  const show=inp.type==='password';
  inp.type=show?'text':'password';
  tog.setAttribute('aria-pressed',String(show));
  tog.setAttribute('aria-label',show?'隐藏密码':'显示密码');
  const openIco=tog.querySelector('.eye-open'),closedIco=tog.querySelector('.eye-closed');
  if(openIco)openIco.hidden=show;
  if(closedIco)closedIco.hidden=!show;
  inp.focus();
};
if($('#password'))$('#password').addEventListener('input',()=>{$('#error').hidden=true;});
if($('#totpCode'))$('#totpCode').addEventListener('input',()=>{$('#totpError').hidden=true;});
$('#login').onsubmit=async e=>{
  e.preventDefault();
  const button=$('#loginSubmit')||$('#login button[type="submit"]');
  if(button.disabled)return;
  const pw=$('#password').value;
  const lbl=button.querySelector('.login-btn-label');
  cancelPendingPoll();
  button.disabled=true;button.classList.add('is-loading');
  if(lbl)lbl.textContent='正在验证…';
  $('#error').hidden=true;
  try{
    let response=null;
    for(let attempt=0;attempt<2;attempt++){
      try{
        response=await fetch('/gate/login',{method:'POST',headers:{'Content-Type':'text/plain'},body:pw,cache:'no-store',signal:AbortSignal.timeout(REQ_TIMEOUT_MS)});
        if(attempt===0&&(response.status===502||response.status===503||response.status===504)){
          await waitMs(400);
          continue;
        }
        break;
      }catch(err){
        if(attempt===0&&!isTimeoutErr(err)){
          await waitMs(400);
          continue;
        }
        throw err;
      }
    }
    let body={};
    try{body=await response.json();}catch{}
    if(!response.ok){
      if(response.status===401||response.status===403||response.status===429){$('#password').value='';resetPasswordVisibility();}
      const msg=body?.error||(
        response.status===429?'尝试过多，请稍后再试':
        response.status===401?'密码错误':
        response.status===403?'请求被网关或服务端拒绝 (HTTP 403)，请刷新页面后重试':
        response.status>=500?`服务或隧道暂时不可用 (HTTP ${response.status})，请稍后重试`:
        `登录失败 (HTTP ${response.status})`
      );
      return login(msg);
    }
    $('#password').value='';
    resetPasswordVisibility();
    if(body?.requiresTotp&&body?.challenge){
      showTotpStep(body.challenge);
      return;
    }
    await finishLoginPoll();
  }catch(err){login(describeNetError(err));}
  finally{button.disabled=false;button.classList.remove('is-loading');if(lbl)lbl.textContent='进入控制台';}
};
$('#logout').innerHTML=icon('logout');
$('#logout').onclick=async()=>{
  generation++;clearTimeout(timer);request?.abort();request=null;
  login();
  try{
    const result=await fetch('/gate/logout',{method:'POST',cache:'no-store',signal:AbortSignal.timeout(REQ_TIMEOUT_MS)});
    if(!result.ok)throw Error();
  }catch{login('连接失败，登录可能仍有效，请在恢复后重新退出');}
};
const settings=$('#settings'), looks=$('#looks');
const lookItems=[...looks.querySelectorAll('[data-look]')];
$('#appNav').onclick=e=>{
  const btn=e.target.closest('.nav-item[data-nav]');
  if(!btn||!data)return;
  navigate(btn.dataset.nav);
};
function dashboard(){
  navigate('overview');
  settings.focus({preventScroll:true});
}
$('#back').onclick=dashboard;
window.addEventListener('hashchange',route);
document.addEventListener('keydown',e=>{
  if(e.key==='Escape'&&data&&currentView()!=='overview'&&!modal.open&&!tplDrawer?.open)dashboard();
});
for(const item of lookItems)item.onclick=()=>{
  if(!data)return;
  setTheme(item.dataset.look);
  try{localStorage.setItem('monitor-look',theme);}catch{}
  dashboard();
  render(data);
};
$('#close').onclick=goBack;
function clearServiceDrag(){
  dragServiceId=null;
  document.querySelectorAll('.services .svc-row.dragging,.services .svc-row.drag-over-top,.services .svc-row.drag-over-bottom')
    .forEach(el=>el.classList.remove('dragging','drag-over-top','drag-over-bottom'));
}
function restoreServiceMoveFocus(hint){
  if(!hint)return;
  const selector=(dir)=>`#manage button[data-service-move="${dir}"][data-id="${CSS.escape(hint.id)}"]`;
  const primary=$(selector(hint.dir));
  const fallback=$(selector(hint.dir==='up'?'down':'up'));
  const target=primary&&!primary.disabled?primary:fallback&&!fallback.disabled?fallback:null;
  target?.focus({preventScroll:true});
}
async function reorderServices(newOrder,focusHint=null){
  if(pending||!data||data.readOnly)return;
  const prevCards=data.cards;
  const currentIds=prevCards.map(c=>c.id);
  if(newOrder.length!==currentIds.length||newOrder.every((id,i)=>id===currentIds[i]))return;
  const byId=new Map(prevCards.map(c=>[c.id,c]));
  const optimistic=newOrder.map(id=>byId.get(id)).filter(Boolean);
  if(optimistic.length!==prevCards.length)return;
  const gen=++generation,rev=data.revision;
  pending=true;request?.abort();request=null;
  data={...data,cards:optimistic};
  manager();
  syncCardsDOM();
  restoreServiceMoveFocus(focusHint);
  try{
    const d=await api('services',{action:'reorder',order:newOrder,revision:rev});
    if(gen!==generation||!data)return;
    render(d);
    if(inSettings()){
      manager();
      restoreServiceMoveFocus(focusHint);
    }
    toast('已保存服务排序');
  }catch(e){
    if(gen!==generation||!data)return;
    data={...data,cards:prevCards};
    manager();
    syncCardsDOM();
    toast(e.message||'排序保存失败，已恢复原顺序');
    setTimeout(()=>{if(data&&!pending)poll();},120);
  }finally{
    pending=false;
    if(data)schedule();
  }
}
$('#manageAdd').onclick=()=>editor();
$('#manageJms').onclick=()=>editor(null,'jms');
$('#manage').onclick=e=>{
  const b=e.target.closest('button');
  if(!b||!data)return;
  if(b.dataset.edit)editor(cardFor(b.dataset.edit));
  else if(b.dataset.remove)removeService(cardFor(b.dataset.remove));
  else if(b.dataset.serviceMove){
    const ids=data.cards.map(c=>c.id);
    const i=ids.indexOf(b.dataset.id);
    const j=b.dataset.serviceMove==='up'?i-1:i+1;
    if(i>=0&&j>=0&&j<ids.length){
      [ids[i],ids[j]]=[ids[j],ids[i]];
      reorderServices(ids,{id:b.dataset.id,dir:b.dataset.serviceMove});
    }
  }
};
$('#manage').addEventListener('dragstart',e=>{
  if(pending||!data||data.readOnly||data.cards.length<2||e.target.closest('button')){e.preventDefault();return;}
  const row=e.target.closest('.svc-row');
  if(!row)return;
  dragServiceId=row.dataset.serviceId;
  row.classList.add('dragging');
  e.dataTransfer.effectAllowed='move';
  try{e.dataTransfer.setData('text/plain',dragServiceId);}catch{}
});
$('#manage').addEventListener('dragover',e=>{
  const row=e.target.closest('.svc-row');
  if(!row||!dragServiceId||!data||row.dataset.serviceId===dragServiceId)return;
  e.preventDefault();
  e.dataTransfer.dropEffect='move';
  for(const el of $('#manage').querySelectorAll('.svc-row.drag-over-top,.svc-row.drag-over-bottom')){
    if(el!==row)el.classList.remove('drag-over-top','drag-over-bottom');
  }
  const rect=row.getBoundingClientRect(),mid=rect.top+rect.height/2;
  const ids=data.cards.map(c=>c.id);
  const from=ids.indexOf(dragServiceId),origTo=ids.indexOf(row.dataset.serviceId);
  const after=e.clientY>mid||(Math.abs(e.clientY-mid)<1&&from<origTo);
  row.classList.toggle('drag-over-bottom',after);
  row.classList.toggle('drag-over-top',!after);
});
$('#manage').addEventListener('dragleave',e=>{
  const row=e.target.closest('.svc-row');
  if(row&&!row.contains(e.relatedTarget))row.classList.remove('drag-over-top','drag-over-bottom');
});
$('#manage').addEventListener('drop',e=>{
  const row=e.target.closest('.svc-row');
  if(!row||!dragServiceId||!data){clearServiceDrag();return;}
  e.preventDefault();
  const targetId=row.dataset.serviceId;
  const rect=row.getBoundingClientRect(),mid=rect.top+rect.height/2;
  const ids=data.cards.map(c=>c.id);
  const from=ids.indexOf(dragServiceId),origTo=ids.indexOf(targetId);
  const after=e.clientY>mid||(Math.abs(e.clientY-mid)<1&&from<origTo);
  const sourceId=dragServiceId;
  clearServiceDrag();
  if(from<0||origTo<0||targetId===sourceId)return;
  ids.splice(from,1);
  let to=ids.indexOf(targetId);
  if(after)to+=1;
  ids.splice(to,0,sourceId);
  reorderServices(ids);
});
$('#manage').addEventListener('dragend',clearServiceDrag);
$('#edit').onclick=()=>editor(cardFor(selected));
$('#add').onclick=$('#firstAdd').onclick=()=>editor();
$('#cards').onclick=e=>{
  const button=e.target.closest('[data-history]'),card=e.target.closest('article');
  if(button)historyView(button.dataset.history);
  else if(card)details(card.id);
};
$('#cards').onkeydown=e=>{
  if(e.target.matches('article')&&['Enter',' '].includes(e.key)){e.preventDefault();details(e.target.id);}
};
$('#detail').onsubmit=submitService;
$('#detail').oninput=e=>{if(e.target.form){e.target.form.dataset.dirty='true';$('#notice').hidden=true;}};
$('#detail').onclick=e=>{
  const b=e.target.closest('button');
  if(!b)return;
  if(b.dataset.history)historyView(b.dataset.history);
  else if(b.hasAttribute('data-cancel'))goBack();
  else if(b.hasAttribute('data-done'))modal.close();
  else if(b.dataset.kind){
    $('#serviceForm').dataset.kind=b.dataset.kind;
    document.querySelectorAll('.switch button').forEach(x=>x.setAttribute('aria-pressed',String(x===b)));
    $('#notice').hidden=true;
    fields(b.dataset.kind);
  }else if(b.id==='install')installDialog();
  else if(b.id==='copy')copyCommand();
  else if(b.id==='remove')removeService(cardFor(selected));
  else if(b.id==='confirm')change({action:'remove',id:selected,confirm:true});
  else if(b.id==='subConfirmAction')runSubConfirm();
  else if(b.id==='authCopyTotpSecret')copyAuthText(b.dataset.copyVal,'已复制验证器 Base32 密钥');
  else if(b.id==='authCopyRecovery')copyAuthText(b.dataset.copyVal,'已复制全部一次性恢复码');
  else if(b.id==='subUriParseBtn')parseUriIntoForm();
  else if(b.id==='subModalDelete'){
    const mode=b.dataset.delMode,id=b.dataset.delId;
    if(mode==='node'){
      const n=subsData?.nodes.find(x=>x.id===id);
      if(n)openSubConfirm('删除自建节点',`确认删除节点「${esc(n.name)}」？将立即从导出订阅中移除。`,'确认删除',async()=>{
        subsData=await subApi('nodes',{action:'remove',id:n.id,confirm:true});
        renderSubs();toast('节点已删除');
      });
    }else if(mode==='up'){
      const u=subsData?.upstreams.find(x=>x.id===id);
      if(u)openSubConfirm('删除上游订阅',`确认删除上游订阅「${esc(u.name)}」及其缓存节点？`,'确认删除',async()=>{
        subsData=await subApi('upstreams',{action:'remove',id:u.id,confirm:true});
        renderSubs();toast('上游订阅已删除');
      });
    }else if(mode==='profile'){
      const p=(subsData?.subscriptions||[]).find(x=>x.id===id);
      if(p)openSubConfirm('删除订阅配置',`确认删除订阅「${esc(p.name)}」？该订阅的导出链接将立即失效，不影响其他订阅。`,'确认删除',async()=>{
        subsData=await subApi('profiles',{action:'remove',id:p.id,confirm:true});
        if(activeSubId===p.id)activeSubId=null;
        tplDirty=false;renderSubs();toast('订阅配置已删除');
      });
    }
  }
  else if(b.dataset.segKey){
    const key=b.dataset.segKey,val=b.dataset.segVal;
    const f=$('#subForm');
    if(!f)return;
    f.querySelectorAll(`[data-seg-key="${key}"]`).forEach(x=>x.setAttribute('aria-pressed',String(x===b)));
    const hiddenInput=f.querySelector(`input[name="${key}"]`);
    if(hiddenInput)hiddenInput.value=val;
    syncProfileModalSections();
  }
  else if(b.dataset.miniMove){
    const row=b.closest('.sub-order-mini-row');
    const list=row?.parentElement;
    if(!row||!list)return;
    if(b.dataset.miniMove==='up'&&row.previousElementSibling)list.insertBefore(row,row.previousElementSibling);
    else if(b.dataset.miniMove==='down'&&row.nextElementSibling)list.insertBefore(row.nextElementSibling,row);
    refreshMiniOrderNumbers();
  }
};
modal.oncancel=e=>{e.preventDefault();goBack();};
modal.onclose=()=>{if(!modal.open){$('#detail').replaceChildren();selected=null;view='';}};
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&data)poll();});

/* ==========================================================================
   Subscription & Node Management UI
   ========================================================================== */
let subsData=null,activeSubId=null,clientsSubId=null,subBusy=false,tplTimer=null,toastTimer=null,tplDirty=false;
let subConfirmFn=null,dragNodeId=null;
let clientsViewMode='grouped',clientsShowAddForm=false,clientsCreatedBanner=null;
const clientsExpandedDevices=new Set(),clientsExpandedGroups=new Set();
const SS_CIPHERS=['aes-256-gcm','aes-128-gcm','chacha20-ietf-poly1305','2022-blake3-aes-128-gcm','2022-blake3-aes-256-gcm','2022-blake3-chacha20-poly1305','aes-192-gcm','xchacha20-ietf-poly1305'];
const POLICY_LABELS={inherit:'跟随全局',demote:'异常沉底',keep:'保持顺序',exclude:'异常排除'};
const POLICY_SHORT={demote:'沉底',keep:'保持',exclude:'排除'};
const PROTO_LABELS={vless:'VLESS',hysteria2:'Hysteria2',ss:'SS'};
const FORMAT_LABELS={auto:'自适应',shadowrocket:'Shadowrocket',clash:'Clash / Mihomo',surge:'Surge',singbox:'Sing-box'};
const DEVICE_HINT_OPTIONS=[
  ['auto','自适应 (按 UA 自动识别)'],
  ['clash','Clash / Mihomo'],
  ['shadowrocket','Shadowrocket / V2Ray'],
  ['surge','Surge'],
  ['singbox','Sing-box'],
];
const CLIENT_META=[
  ['shadowrocket','Shadowrocket / V2Ray','Base64 URI'],
  ['clash','Clash / Mihomo','Mihomo YAML'],
  ['surge','Surge','.conf 配置'],
  ['singbox','Sing-box','1.11+ JSON'],
];

function relTime(ts){
  if(!ts)return '尚未拉取';
  const diff=Math.max(0,Math.floor(Date.now()/1000)-Number(ts));
  if(diff<60)return '刚刚';
  if(diff<3600)return `${Math.floor(diff/60)} 分钟前`;
  if(diff<86400)return `${Math.floor(diff/3600)} 小时前`;
  if(diff<30*86400)return `${Math.floor(diff/86400)} 天前`;
  return stamp(ts);
}

function exitBadgeHTML(label,kind,ip,isNew=false){
  if(!label||kind==='none')return '<span class="exit-badge is-none">暂无出口</span>';
  const safeKind=['known_vps','known_node','lan','public','unknown'].includes(kind)?kind:'public';
  const title=ip?`原始出口 IP：${ip}`:label;
  const newTag=isNew?'<span class="exit-new-tag">新出口</span>':'';
  return `<span class="exit-badge is-${safeKind}" title="${esc(title)}"><span class="exit-badge-dot" aria-hidden="true"></span>${esc(label)}</span>${newTag}`;
}

function namedDeviceStatusHTML(dev){
  if(!dev.enabled)return '<span class="sub-status bad"><span class="sub-dot bad"></span>已停用</span>';
  if(dev.status==='active')return '<span class="sub-status ok"><span class="sub-dot ok"></span>活跃中</span>';
  if(dev.status==='today')return '<span class="sub-status today"><span class="sub-dot today"></span>今日活跃</span>';
  if(!dev.lastSeenAt)return '<span class="sub-status"><span class="sub-dot muted"></span>尚未拉取</span>';
  return '<span class="sub-status"><span class="sub-dot muted"></span>较久未拉取</span>';
}

function uaGroupIdentity(c){
  const alias=String(c.alias||'').trim();
  if(alias)return {key:`alias:${alias.toLowerCase()}`,title:alias,isAlias:true};
  const normUa=String(c.normalizedUa||c.uaSummary||'').replace(/\/v(?=\d)/gi,'/').trim();
  const firstTok=(normUa.split(/\s+/)[0]||'').toLowerCase();
  const product=(firstTok.split('/')[0]||'').trim();
  const fam=String(c.clientFamily||'other').toLowerCase();
  if(fam!=='other'){
    const key=product?`${fam}:${product}`:`fam:${fam}`;
    const prettyProduct=product==='clash-verge'?'Clash Verge':product==='openclash'?'OpenClash':product==='stash'?'Stash':product==='flclash'?'FlClash':c.clientLabel;
    return {key,title:prettyProduct||c.clientLabel,isAlias:false};
  }
  return {key:`other:${product||firstTok||'unknown'}`,title:c.clientLabel||'Browser / Other',isAlias:false};
}

function groupSharedClients(clients){
  const map=new Map();
  for(const c of clients){
    const id=uaGroupIdentity(c);
    let g=map.get(id.key);
    if(!g){
      g={
        key:id.key,title:id.title,isAlias:id.isAlias,clientFamily:c.clientFamily,
        clientLabel:c.clientLabel,format:c.format,items:[],totalPulls:0,
        lastSeenAt:0,blockedCount:0,active24h:false,allBlocked:true,anyBlocked:false,
        latestItem:c,
      };
      map.set(id.key,g);
    }
    g.items.push(c);
    g.totalPulls+=(c.pullCount||0);
    g.blockedCount+=(c.blockedCount||0);
    if((c.lastSeenAt||0)>=g.lastSeenAt){g.lastSeenAt=c.lastSeenAt||0;g.latestItem=c;}
    if(c.active24h)g.active24h=true;
    if(c.blocked)g.anyBlocked=true;else g.allBlocked=false;
  }
  return [...map.values()].sort((a,b)=>(b.lastSeenAt-a.lastSeenAt)||(b.totalPulls-a.totalPulls));
}

function getProfiles(){
  if(!subsData)return [];
  if(Array.isArray(subsData.subscriptions)&&subsData.subscriptions.length)return subsData.subscriptions;
  return [{
    id:'default',name:'我的VPS',enabled:true,allowSharedLink:true,devices:[],tokenMask:subsData.tokenMask||'••••••••••••',
    tokenRotatedAt:subsData.tokenRotatedAt,scope:'all',nodeIds:[],upstreamIds:[],
    autoIncludeNew:true,orderMode:'global',customOrder:[],policy:subsData.policy||'demote',
    useGlobalTemplate:true,template:'',maxDevices:0,limitAction:'warn',
    telemetry:{active24h:0,active7d:0,namedCount:0,namedActive24h:0,disabledNamed:0,sharedActive24h:0,sharedClientsCount:0,totalPulls:0,pulls24h:0,blockedDevices:0,limitBlocked24h:0,overLimit:false,lastPullAt:null,activeDevices:[],clients:[]},
    preview:subsData.preview||[],stats:subsData.stats||{},
  }];
}

function activeProfile(){
  const list=getProfiles();
  if(!list.length)return null;
  const found=list.find(x=>x.id===activeSubId);
  if(found)return found;
  activeSubId=list[0].id;
  return list[0];
}

function toast(msg){
  const el=$('#toast');
  if(!el)return;
  el.textContent=msg;
  el.hidden=false;
  clearTimeout(toastTimer);
  toastTimer=setTimeout(()=>{el.hidden=true;},2600);
}

function resetSubsUI(){
  subsData=null;activeSubId=null;clientsSubId=null;tplDirty=false;subConfirmFn=null;dragNodeId=null;
  clientsShowAddForm=false;clientsCreatedBanner=null;clientsExpandedDevices.clear();clientsExpandedGroups.clear();
  clearTimeout(tplTimer);
  if(clientsDrawer?.open)clientsDrawer.close();
  if($('#subNodesList'))$('#subNodesList').replaceChildren();
  if($('#subUpstreamsList'))$('#subUpstreamsList').replaceChildren();
  if($('#subProfileBar'))$('#subProfileBar').replaceChildren();
  if($('#subExportBox'))$('#subExportBox').replaceChildren();
  if($('#subPreviewBox'))$('#subPreviewBox').replaceChildren();
  if($('#subTemplateInput'))$('#subTemplateInput').value='';
  if($('#subBanner'))$('#subBanner').hidden=true;
  if($('#subBannerNodes'))$('#subBannerNodes').hidden=true;
  if($('#navBadgeNodes'))$('#navBadgeNodes').textContent='0';
  if($('#navBadgeSubs'))$('#navBadgeSubs').textContent='0';
}

function setSubBanner(msg='',isError=false){
  for(const id of ['#subBanner','#subBannerNodes']){
    const el=$(id);
    if(!el)continue;
    el.textContent=msg;
    el.className='sub-banner'+(isError?' error':'');
    el.hidden=!msg;
  }
}

async function subApi(path,body){
  const opts=body!==undefined?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{};
  let r;
  try{
    r=await fetch('/gate/subs'+(path?'/'+path:''),{...opts,cache:'no-store',signal:AbortSignal.timeout(20000)});
  }catch(err){
    throw Error(describeNetError(err));
  }
  if(r.status===401){login('登录已过期');throw Error('登录已过期');}
  const json=await r.json().catch(()=>({}));
  if(!r.ok)throw Error(json.error||(r.status>=500?`服务暂时不可用 (HTTP ${r.status})`:'操作失败，请稍后重试'));
  return json;
}

async function loadSubs(){
  if(!data||data.readOnly)return;
  try{
    const res=await subApi('');
    if(!data||data.readOnly)return;
    subsData=res;
    setSubBanner('');
    renderSubs();
  }catch(e){
    if(data&&!data.readOnly)setSubBanner('节点与订阅模块暂未就绪：'+e.message,true);
  }
}

function protoSubtitle(n){
  if(n.protocol==='vless'){
    const parts=['VLESS'];
    if(n.security==='reality')parts.push('Reality');
    else if(n.security==='tls')parts.push('TLS');
    if(n.flow)parts.push(n.flow.replace('xtls-rprx-',''));
    return parts.join(' · ');
  }
  if(n.protocol==='hysteria2'){
    const parts=['Hysteria2'];
    if(n.obfs)parts.push(n.obfs);
    if(n.skipCertVerify)parts.push('跳过校验');
    return parts.join(' · ');
  }
  return n.cipher?`SS · ${n.cipher}`:'SS';
}

function vpsStatusInline(node,previewItem){
  const act=node.enabled&&previewItem?previewItem.action:'normal';
  if(!node.vpsId)return '<span class="sub-status"><span class="sub-dot"></span>独立节点</span>';
  const name=node.vpsName||node.vpsId;
  let dot='muted',cls='',txt='';
  if(node.vpsStatus==='online'){
    if(node.quotaExhausted){dot='bad';cls='bad';txt=`${name} 流量耗尽`;}
    else{dot='ok';cls='ok';txt=`${name} 在线`;}
  }else if(node.vpsStatus==='offline'){
    dot='bad';cls='bad';txt=`${name} 离线`;
  }else if(node.vpsStatus==='pending'){
    dot='warn';cls='warn';txt=`${name} 待接入`;
  }else{
    dot='warn';cls='';txt=`${name} 状态未知`;
  }
  if(act==='demoted')txt+=' · 已沉底';
  else if(act==='excluded')txt+=' · 已排除';
  else if(act==='fallback')txt+=' · 兜底保留';
  return `<span class="sub-status ${cls}"><span class="sub-dot ${dot}"></span>${esc(txt)}</span>`;
}

function previewStatusHTML(action,reason){
  if(action==='demoted')return `<span class="sub-status warn"><span class="sub-dot warn"></span>已沉底</span>`;
  if(action==='excluded')return `<span class="sub-status bad"><span class="sub-dot bad"></span>已排除</span>`;
  if(action==='fallback')return `<span class="sub-status warn"><span class="sub-dot warn"></span>兜底保留</span>`;
  if(action==='kept')return `<span class="sub-status"><span class="sub-dot warn"></span>${esc(reason||'保持顺序')}</span>`;
  const shortLabel=reason==='上游缓存节点'?'上游缓存':reason==='监控在线'?'在线':reason==='独立节点'?'独立':'正常';
  const dot=reason==='监控在线'||reason==='上游缓存节点'?'ok':'muted';
  return `<span class="sub-status"><span class="sub-dot ${dot}"></span>${esc(shortLabel)}</span>`;
}

function renderSubs(){
  if(!subsData)return;
  const profiles=getProfiles();
  const cur=activeProfile();
  const s=cur?.stats||subsData.stats||{};
  const pol=cur?.policy||subsData.policy||'demote';
  for(const btn of document.querySelectorAll('#subGlobalPolicy [data-policy]')){
    btn.setAttribute('aria-checked',String(btn.dataset.policy===pol));
  }
  const nodeCnt=subsData.nodes.length;
  const upCnt=subsData.upstreams.length;
  const upNodes=subsData.upstreams.reduce((acc,u)=>acc+(u.enabled?(u.nodeCount||0):0),0);
  if($('#subCountNodes'))$('#subCountNodes').textContent=String(nodeCnt);
  if($('#subCountUpstreams'))$('#subCountUpstreams').textContent=String(upCnt);
  if($('#navBadgeNodes'))$('#navBadgeNodes').textContent=String(nodeCnt+upNodes);
  if($('#navBadgeSubs'))$('#navBadgeSubs').textContent=String(profiles.length);

  const compileMs=subsData.compileMs??s.compileMs??0;
  const nodeTelemetry=[
    `<span><strong>${nodeCnt}</strong> 自建节点</span>`,
    `<span><strong>${upCnt}</strong> 上游源（${upNodes} 缓存）</span>`,
    s.demotedCount?`<span class="warn-txt">${s.demotedCount} 沉底</span>`:'',
    s.excludedCount?`<span class="warn-txt">${s.excludedCount} 排除</span>`:'',
  ].filter(Boolean).join('<span class="sep" aria-hidden="true">·</span>');
  if($('#nodesTelemetry'))$('#nodesTelemetry').innerHTML=nodeTelemetry;

  const subTelemetry=[
    `<span><strong>${profiles.length}</strong> 个订阅</span>`,
    `<span><strong>${s.totalCount??0}</strong> 可用节点</span>`,
    s.demotedCount?`<span class="warn-txt">${s.demotedCount} 沉底</span>`:'',
    s.excludedCount?`<span class="warn-txt">${s.excludedCount} 排除</span>`:'',
    `<span>快照 ${compileMs} ms</span>`,
  ].filter(Boolean).join('<span class="sep" aria-hidden="true">·</span>');
  if($('#subsTelemetry'))$('#subsTelemetry').innerHTML=subTelemetry;
  if($('#subSettingsSummary'))$('#subSettingsSummary').innerHTML=subTelemetry;

  if(s.fallbackActive){
    setSubBanner('防空兜底已激活：'+(s.fallbackReason||'已保留原节点列表'),false);
  }else{
    setSubBanner('');
  }

  renderSubNodes();
  renderSubUpstreams();
  renderSubExport();
  renderOverviewSummary();
}

function renderSubNodes(){
  const list=$('#subNodesList');
  const nodes=subsData.nodes||[];
  const previewById=new Map((subsData.preview||[]).filter(p=>p.id).map(p=>[p.id,p]));
  if(!nodes.length){
    list.innerHTML=`<div class="sub-empty">
      <strong>尚未添加自建节点</strong>
      <p>支持 VLESS（TLS / Vision / Reality）、Hysteria2 与 Shadowsocks，自动与监控状态联动。</p>
      <div class="sub-empty-actions">
        <button type="button" class="sub-btn-primary" data-sub-empty-add>添加首个节点</button>
        <button type="button" class="sub-btn-ghost" data-sub-empty-import>粘贴链接导入</button>
      </div></div>`;
    return;
  }
  list.innerHTML=`<div class="sub-rows">${nodes.map((n,idx)=>{
    const p=previewById.get(n.id);
    const numStr=String(idx+1).padStart(2,'0');
    const sniDiff=n.sni&&n.sni!==n.server;
    const hostPort=(n.server.includes(':')?`[${n.server}]`:n.server)+':'+n.port;
    const polNote=n.policy&&n.policy!=='inherit'?`<span class="sub-meta-sep">·</span><span class="sub-muted-tag">${esc(POLICY_LABELS[n.policy]||n.policy)}</span>`:'';
    const metaParts=[
      `<span class="sub-mono">${esc(hostPort)}</span>`,
      n.sni?`<span class="sub-sni-text">SNI ${esc(n.sni)}${sniDiff?'<em>独立</em>':''}</span>`:'',
      vpsStatusInline(n,p),
    ].filter(Boolean).join('<span class="sub-meta-sep" aria-hidden="true">·</span>');

    return `<div class="sub-row${n.enabled?'':' disabled'}" draggable="true" data-node-id="${esc(n.id)}">
      <div class="sub-rank">
        <span class="sub-drag-handle" title="拖拽调整顺序" aria-hidden="true">⋮⋮</span>
        <span class="sub-index">${numStr}</span>
      </div>
      <div class="sub-row-head">
        <span class="sub-node-name">${esc(n.name)}</span>
        <span class="sub-proto-sub">${esc(protoSubtitle(n))}</span>
        ${n.enabled?'':'<span class="sub-muted-tag">已停用</span>'}
      </div>
      <div class="sub-row-meta">${metaParts}${polNote}</div>
      <div class="sub-row-toggle">
        <button type="button" class="sub-toggle" role="switch" aria-checked="${n.enabled?'true':'false'}" aria-label="${n.enabled?'停用':'启用'} ${esc(n.name)}" data-node-toggle="${esc(n.id)}"></button>
      </div>
      <div class="sub-row-actions">
        <span class="sub-order-btns">
          <button type="button" class="sub-icon-btn" data-node-move="up" data-id="${esc(n.id)}" ${idx===0?'disabled':''} aria-label="上移 ${esc(n.name)}">${CHEV_UP}</button>
          <button type="button" class="sub-icon-btn" data-node-move="down" data-id="${esc(n.id)}" ${idx===nodes.length-1?'disabled':''} aria-label="下移 ${esc(n.name)}">${CHEV_DN}</button>
        </span>
        <button type="button" class="sub-edit-btn" data-node-edit="${esc(n.id)}" aria-label="编辑 ${esc(n.name)}">编辑 <span class="chev" aria-hidden="true">›</span></button>
      </div>
    </div>`;
  }).join('')}</div>`;
}

function renderSubUpstreams(){
  const list=$('#subUpstreamsList');
  const ups=subsData.upstreams||[];
  if(!ups.length){
    list.innerHTML=`<div class="sub-empty">
      <strong>尚未配置上游订阅源</strong>
      <p>可添加如 Just My Socks 等上游订阅地址，支持自动定时拉取与失败缓存兜底。</p>
      <div class="sub-empty-actions">
        <button type="button" class="sub-btn-primary" data-sub-empty-up>添加上游订阅</button>
      </div></div>`;
    return;
  }
  list.innerHTML=`<div class="sub-rows">${ups.map(u=>{
    const intervalText=u.intervalMinutes>0?`每 ${u.intervalMinutes} 分钟`:'手动同步';
    const lastOk=u.lastSuccessAt?`上次成功 ${stamp(u.lastSuccessAt)}`:'尚未同步';
    const dot=u.lastError?'warn':u.nodeCount?'ok':'muted';
    const cleanErr=u.lastError?u.lastError.replace(/[，,]?已保留上次缓存$/,''):'';
    const alertHtml=u.lastError?`<div class="sub-callout">${esc(cleanErr||u.lastError)}${u.usingCache?` · 已保留上一版 ${u.nodeCount} 个有效缓存节点，导出不受影响`:''}</div>`:'';
    return `<div class="sub-up-row${u.enabled?'':' disabled'}" data-up-id="${esc(u.id)}">
      <div class="sub-up-head">
        <div class="sub-up-title">
          <strong>${esc(u.name)}</strong>
          <span class="sub-status"><span class="sub-dot ${dot}"></span>${u.nodeCount} 节点 · ${intervalText}</span>
          ${u.enabled?'':'<span class="sub-muted-tag">已停用</span>'}
        </div>
        <button type="button" class="sub-toggle" role="switch" aria-checked="${u.enabled?'true':'false'}" aria-label="${u.enabled?'停用':'启用'} ${esc(u.name)}" data-up-toggle="${esc(u.id)}"></button>
      </div>
      <div class="sub-up-foot">
        <div class="sub-row-meta">
          <span class="sub-mono">${esc(u.urlMask)}</span>
          <span class="sub-meta-sep" aria-hidden="true">·</span>
          <span>${lastOk}</span>
        </div>
        <div class="sub-up-ops">
          <button type="button" class="sub-edit-btn" data-up-sync="${esc(u.id)}">立即同步</button>
          <button type="button" class="sub-edit-btn" data-up-edit="${esc(u.id)}">编辑 <span class="chev" aria-hidden="true">›</span></button>
        </div>
      </div>
      ${alertHtml}
    </div>`;
  }).join('')}</div>`;
}

function renderSubExport(){
  const origin=location.origin;
  const profiles=getProfiles();
  const cur=activeProfile();
  if(!cur)return;

  $('#subProfileBar').innerHTML=`<div class="sub-profile-list" role="tablist" aria-label="订阅配置切换">${profiles.map(p=>{
    const sel=p.id===cur.id;
    const pTel=p.telemetry||{};
    const dot=!p.enabled?'muted':(pTel.overLimit||(pTel.limitBlocked24h||0)>0)?'warn':'ok';
    return `<button type="button" role="tab" class="sub-profile-chip${p.enabled?'':' off'}" data-prof-select="${esc(p.id)}" aria-selected="${sel?'true':'false'}">
      <span class="sub-dot ${dot}"></span><span>${esc(p.name)}</span><span class="chip-cnt">${p.stats?.totalCount??0}</span></button>`;
  }).join('')}</div>`;

  const mask=cur.tokenMask||'••••••••••••';
  const rotated=cur.tokenRotatedAt?stamp(cur.tokenRotatedAt):'—';
  const scopeText=cur.scope==='all'?'全部节点':`已选 ${cur.nodeIds.length} 节点 / ${cur.upstreamIds.length} 上游`;
  const orderText=cur.orderMode==='custom'?'独立排序':'全局排序';
  const polText=POLICY_SHORT[cur.policy]||'沉底';
  const tplText=cur.useGlobalTemplate?'全局模板':'专属模板';
  const tel=cur.telemetry||{};
  const active24h=tel.active24h??0;
  const totalPulls=tel.totalPulls??0;
  const maxDev=cur.maxDevices||0;
  const limitAct=cur.limitAction==='block'?'block':'warn';
  const overLimit=!!tel.overLimit;
  const blockedDevs=tel.blockedDevices||0;
  const limitBlocked24h=tel.limitBlocked24h||0;
  const allowShared=cur.allowSharedLink!==false;
  const activeDevices=Array.isArray(tel.activeDevices)?tel.activeDevices:(cur.devices||[]);
  const devMetric=maxDev>0?`<strong>${active24h} / ${maxDev}</strong> 设备`:`<strong>${active24h}</strong> 设备`;
  const badges=[];
  if(!allowShared){
    badges.push('<span class="sub-client-badge"><span class="sub-dot ok"></span>仅限专属设备</span>');
  }
  if(overLimit&&limitAct==='warn'){
    badges.push('<span class="sub-client-badge warn"><span class="sub-dot warn"></span>超出上限 · 仅预警</span>');
  }else if(maxDev>0&&limitAct==='block'){
    badges.push(`<span class="sub-client-badge${limitBlocked24h>0?' bad':''}"><span class="sub-dot ${limitBlocked24h>0?'bad':'ok'}"></span>${limitBlocked24h>0?`已启用超限拦截 · 已拦 ${limitBlocked24h} 次`:'已启用超限拦截'}</span>`);
  }
  if(blockedDevs>0){
    badges.push(`<span class="sub-client-badge bad"><span class="sub-dot bad"></span>已拦截 ${blockedDevs} 台</span>`);
  }
  const maxPills=5;
  const devicePillsHtml=activeDevices.length?`<div class="sub-device-pills" aria-label="已命名设备状态">${activeDevices.slice(0,maxPills).map(d=>{
    const dotCls=!d.enabled?'bad':d.status==='active'?'ok':d.status==='today'?'today':'muted';
    const tip=d.exitLabel?`${d.name} · ${d.exitLabel}`:d.name;
    return `<button type="button" class="sub-device-pill${d.enabled?'':' is-off'}" data-open-clients="${esc(cur.id)}" title="${esc(tip)}"><span class="sub-dot ${dotCls}"></span><span>${esc(d.name)}</span></button>`;
  }).join('')}${activeDevices.length>maxPills?`<button type="button" class="sub-device-pill is-more" data-open-clients="${esc(cur.id)}">+${activeDevices.length-maxPills}</button>`:''}</div>`:'';

  $('#subExportBox').innerHTML=`<div class="sub-block">
    <div class="sub-block-head">
      <div>
        <h3>${esc(cur.name)}</h3>
        <p class="sub-muted">${scopeText} · ${orderText} · 异常${polText} · ${tplText}</p>
      </div>
      <div class="sub-profile-ops">
        <button type="button" class="sub-toggle" role="switch" aria-checked="${cur.enabled?'true':'false'}" aria-label="${cur.enabled?'停用':'启用'} ${esc(cur.name)}" data-prof-toggle="${esc(cur.id)}"></button>
        <button type="button" class="sub-edit-btn" data-prof-edit="${esc(cur.id)}">编辑 <span class="chev" aria-hidden="true">›</span></button>
      </div>
    </div>
    ${cur.enabled?'':'<div class="sub-callout">该订阅已停用，客户端拉取将返回 403；重新开启后立即恢复导出。</div>'}
    <div class="sub-client-strip${overLimit?' is-warn':''}">
      <div class="sub-client-strip-top">
        <div class="sub-client-metrics">
          <span class="sub-client-stat">24h ${devMetric}</span>
          <span class="sub-meta-sep" aria-hidden="true">·</span>
          <span class="sub-client-stat">累计拉取 <strong>${totalPulls}</strong> 次</span>
          ${badges.join('')}
        </div>
        <button type="button" class="sub-edit-btn sub-clients-trigger" data-open-clients="${esc(cur.id)}">下游设备 <span class="chev" aria-hidden="true">›</span></button>
      </div>
      ${devicePillsHtml}
    </div>
    ${allowShared?'':'<div class="sub-callout">共享总链接已关闭（拉取将返回 403），请在「下游设备」中为每台设备复制专属链接。</div>'}
    <div class="sub-export-list${allowShared?'':' is-muted'}">${CLIENT_META.map(([key,title,desc])=>`<div class="sub-export-item">
      <div class="sub-export-label"><strong>${esc(title)}</strong><small>${esc(desc)}</small></div>
      <div class="sub-copybar">
        <span class="sub-url-masked" title="点击右侧按钮复制完整订阅链接">${esc(origin)}/sub/${esc(mask)}?client=${esc(key)}</span>
        <button type="button" class="sub-copy-btn" data-copy-sub="${esc(key)}" data-sub-id="${esc(cur.id)}">复制</button>
      </div>
    </div>`).join('')}</div>
    <div class="sub-token-bar">
      <span>共享 Token · ${rotated}</span>
      <div class="sub-token-actions">
        <button type="button" data-open-tpl class="sub-btn-text">YAML 模板</button>
        <button type="button" id="subRotateToken" data-sub-id="${esc(cur.id)}" class="sub-btn-text danger">刷新共享 Token</button>
      </div>
    </div>
  </div>`;

  const preview=cur.preview||[];
  const rows=preview.map(p=>{
    const surgeHint=!p.surgeSupported?' · Surge 跳过':p.surgeNote?` · ${p.surgeNote}`:'';
    return `<div class="sub-preview-row ${esc(p.action)}">
      <span class="sub-index">${p.order?String(p.order).padStart(2,'0'):'—'}</span>
      <span class="sub-preview-name" title="${esc(p.exportedName||p.name)}">${esc(p.exportedName||p.name)}</span>
      <span class="sub-preview-src">${esc(p.sourceLabel)} · ${PROTO_LABELS[p.protocol]||esc(p.protocol)}${esc(surgeHint)}</span>
      <span class="sub-preview-act">${previewStatusHTML(p.action,p.reason)}</span>
    </div>`;
  }).join('');

  const surgeSkipped=cur.stats?.surgeSkippedCount||0;
  $('#subPreviewBox').innerHTML=`<div class="sub-block">
    <div class="sub-block-head">
      <div><h3>导出顺序 · ${esc(cur.name)}</h3></div>
      <span class="sub-status"><strong>${cur.stats?.totalCount??0}</strong> 节点</span>
    </div>
    ${rows?`<div class="sub-preview-list">${rows}</div>`:'<p class="sub-muted">当前订阅暂无可导出节点，请检查节点范围或同步上游订阅。</p>'}
    ${surgeSkipped?`<div class="sub-compat-note">Surge 已自动跳过 ${surgeSkipped} 个不兼容节点，其余三类格式完整包含。</div>`:''}
  </div>`;

  syncTplDrawerContent();
  if(clientsDrawer?.open)renderClientsDrawer();
}

function clientStatusHTML(c){
  if(c.blocked)return '<span class="sub-status bad"><span class="sub-dot bad"></span>已拦截</span>';
  if(c.blockedReason==='limit_exceeded')return '<span class="sub-status warn"><span class="sub-dot warn"></span>超限拦截</span>';
  if(c.active24h)return '<span class="sub-status ok"><span class="sub-dot ok"></span>24h 活跃</span>';
  return '<span class="sub-status"><span class="sub-dot muted"></span>历史设备</span>';
}

function renderRawClientRow(c,profileId,{nested=false}={}){
  const displayTitle=c.alias?`${esc(c.alias)} <span class="sub-client-subname">${esc(c.clientLabel)}</span>`:esc(c.clientLabel);
  return `<div class="sub-client-row${c.blocked?' is-blocked':''}${nested?' is-nested':''}">
    <div class="sub-client-main">
      <div class="sub-client-head">
        <strong class="sub-client-label">${displayTitle}</strong>
        <span class="sub-proto-sub">${esc(FORMAT_LABELS[c.format]||c.format)}</span>
        ${clientStatusHTML(c)}
      </div>
      <div class="sub-client-meta">
        ${exitBadgeHTML(c.exitLabel,c.exitKind,c.ip)}
        <span class="sub-mono">${esc(c.ip)}</span>
        <span class="sub-meta-sep" aria-hidden="true">·</span>
        <span>拉取 ${c.pullCount} 次</span>
        ${c.blockedCount?`<span class="sub-meta-sep" aria-hidden="true">·</span><span class="warn-txt">被拦 ${c.blockedCount} 次</span>`:''}
        <span class="sub-meta-sep" aria-hidden="true">·</span>
        <span title="${esc(stamp(c.lastSeenAt))}">${esc(relTime(c.lastSeenAt))}</span>
      </div>
      <div class="sub-client-ua" title="${esc(c.uaSummary)}">${esc(c.uaSummary)}</div>
    </div>
    <div class="sub-client-ops">
      <button type="button" class="sub-btn-text sub-client-alias-btn" data-client-alias="${esc(c.deviceKey)}" data-alias-cur="${esc(c.alias||'')}" data-sub-id="${esc(profileId)}">${c.alias?'改别名':'设别名'}</button>
      ${c.blocked
        ?`<button type="button" class="sub-btn-ghost sub-client-act-btn" data-client-unblock="${esc(c.deviceKey)}" data-sub-id="${esc(profileId)}">解除拦截</button>`
        :`<button type="button" class="sub-btn-ghost sub-client-act-btn danger" data-client-block="${esc(c.deviceKey)}" data-sub-id="${esc(profileId)}">拦截</button>`}
    </div>
  </div>`;
}

function renderClientsDrawer(){
  if(!clientsDrawer||!subsData)return;
  const profiles=getProfiles();
  const profile=profiles.find(p=>p.id===clientsSubId)||activeProfile();
  if(!profile){closeClientsDrawer();return;}
  clientsSubId=profile.id;
  const tel=profile.telemetry||{};
  const namedDevices=Array.isArray(profile.devices)?profile.devices:[];
  const clients=tel.clients||[];
  const maxDev=profile.maxDevices||0;
  const limitAct=profile.limitAction==='block'?'block':'warn';
  const allowShared=profile.allowSharedLink!==false;
  const active24h=tel.active24h??0;
  const active7d=tel.active7d??0;
  const namedActive24h=tel.namedActive24h??0;
  const totalPulls=tel.totalPulls??0;
  const pulls24h=tel.pulls24h??0;
  const blockedDevs=tel.blockedDevices??0;
  const disabledNamed=tel.disabledNamed??0;
  const limitBlocked24h=tel.limitBlocked24h??0;

  $('#clientsDrawerTitle').textContent=`下游设备 · ${profile.name}`;
  $('#clientsDrawerMeta').textContent=(maxDev>0?`24h 上限 ${maxDev} 台`:'不限设备数')+` · ${limitAct==='block'?'自动拦截 (Block)':'仅预警'}`;

  const kpiHtml=`<div class="clients-kpi-grid">
    <div class="clients-kpi"><span>24h 活跃设备</span><strong class="${tel.overLimit?'warn-txt':''}">${active24h}${maxDev>0?` / ${maxDev}`:''}</strong><small>7d ${active7d} 台</small></div>
    <div class="clients-kpi"><span>已命名设备</span><strong>${namedDevices.length}</strong><small>24h 活跃 ${namedActive24h} 台</small></div>
    <div class="clients-kpi"><span>累计拉取</span><strong>${totalPulls}</strong><small>24h ${pulls24h} 次</small></div>
    <div class="clients-kpi"><span>拦截 / 停用</span><strong class="${blockedDevs||disabledNamed||limitBlocked24h?'bad-txt':''}">${blockedDevs+disabledNamed} 台</strong><small>24h 超限拦 ${limitBlocked24h} 次</small></div>
  </div>`;

  // Post-create highlight banner for immediate one-click copy
  const createdBannerHtml=(clientsCreatedBanner&&clientsCreatedBanner.subId===profile.id)?`<div class="dev-created-banner">
    <div class="dev-created-head">
      <div><strong>「${esc(clientsCreatedBanner.name)}」专属链接已生成</strong><p class="sub-muted">点击下方格式切换或直接一键复制导入客户端</p></div>
      <button type="button" class="sub-btn-text" data-dismiss-created>收起</button>
    </div>
    <div class="dev-fmt-chips" role="group" aria-label="选择客户端格式">${DEVICE_HINT_OPTIONS.map(([k])=>`<button type="button" class="dev-fmt-chip" data-created-fmt="${esc(k)}" aria-pressed="${clientsCreatedBanner.client===k}">${esc(FORMAT_LABELS[k]||k)}</button>`).join('')}</div>
    <div class="sub-copybar">
      <span class="sub-url-masked" title="点击右侧按钮复制专属订阅链接">${esc(clientsCreatedBanner.url)}</span>
      <button type="button" class="sub-copy-btn" data-copy-created-url>复制专属链接</button>
    </div>
  </div>`:'';

  // Inline Add Device Form
  const addFormHtml=clientsShowAddForm?`<form id="clientsAddDeviceForm" class="dev-add-panel" autocomplete="off">
    <div class="dev-add-grid">
      <label>设备名称<input name="name" required maxlength="48" placeholder="例如：软路由 OpenClash / Mac Shadowrocket"></label>
      <label>默认客户端格式<select name="clientHint">${DEVICE_HINT_OPTIONS.map(([k,lbl])=>`<option value="${esc(k)}">${esc(lbl)}</option>`).join('')}</select></label>
    </div>
    <label class="dev-add-note">备注（可选）<input name="note" maxlength="80" placeholder="例如：客厅主路由 / 随身手机"></label>
    <div class="dev-add-actions">
      <button type="button" class="sub-btn-ghost" data-cancel-add-dev>取消</button>
      <button type="submit" id="clientsAddDeviceSubmit" class="sub-btn-primary">创建并生成专属链接</button>
    </div>
  </form>`:'';

  // Section 1: Named Devices (Primary)
  const namedCardsHtml=namedDevices.length?`<div class="named-devices-list">${namedDevices.map(dev=>{
    const expanded=clientsExpandedDevices.has(dev.id);
    const exits=Array.isArray(dev.recentExits)?dev.recentExits:[];
    const hintFmt=dev.clientHint||'auto';
    const clientBadge=dev.lastClientLabel?`<span class="sub-proto-sub">${esc(dev.lastClientLabel)}</span>`:`<span class="sub-proto-sub">${esc(FORMAT_LABELS[hintFmt]||hintFmt)}</span>`;
    const exitsHtml=(expanded&&exits.length)?`<div class="dev-exits-tray">
      <div class="dev-exits-title">最近出口 IP 轨迹（按出口去重，最多保留 8 条）</div>
      ${exits.map(ex=>`<div class="dev-exit-row">
        <div class="dev-exit-left">${exitBadgeHTML(ex.exitLabel,ex.exitKind,ex.ip,ex.isNewExit)}<span class="sub-mono">${esc(ex.ip)}</span></div>
        <div class="dev-exit-right"><span>${ex.pullCount} 次</span><span class="sub-meta-sep" aria-hidden="true">·</span><span title="${esc(stamp(ex.lastSeenAt))}">${esc(relTime(ex.lastSeenAt))}</span></div>
      </div>`).join('')}
    </div>`:'';
    return `<div class="named-dev-card${dev.enabled?'':' is-disabled'}" data-dev-id="${esc(dev.id)}">
      <div class="named-dev-top">
        <div class="named-dev-ident">
          <div class="named-dev-title-line">
            <strong class="named-dev-name">${esc(dev.name)}</strong>
            ${namedDeviceStatusHTML(dev)}
            ${dev.note?`<span class="named-dev-note">${esc(dev.note)}</span>`:''}
          </div>
          <div class="named-dev-meta">
            ${clientBadge}
            ${exitBadgeHTML(dev.exitLabel,dev.exitKind,dev.lastIp,dev.isNewExit)}
            <span class="sub-meta-sep" aria-hidden="true">·</span>
            <span>拉取 <strong>${dev.pullCount}</strong> 次</span>
            ${dev.blockedCount?`<span class="sub-meta-sep" aria-hidden="true">·</span><span class="warn-txt">被拦 ${dev.blockedCount} 次</span>`:''}
            <span class="sub-meta-sep" aria-hidden="true">·</span>
            <span title="${dev.lastSeenAt?esc(stamp(dev.lastSeenAt)):''}">${esc(relTime(dev.lastSeenAt))}</span>
          </div>
        </div>
        <button type="button" class="sub-toggle" role="switch" aria-checked="${dev.enabled?'true':'false'}" aria-label="${dev.enabled?'停用':'启用'} ${esc(dev.name)}" data-dev-toggle="${esc(dev.id)}" data-sub-id="${esc(profile.id)}"></button>
      </div>
      <div class="named-dev-actions">
        <div class="named-dev-copy-group">
          <select class="dev-fmt-select" data-dev-fmt="${esc(dev.id)}" aria-label="选择 ${esc(dev.name)} 的复制格式">
            ${DEVICE_HINT_OPTIONS.map(([k])=>`<option value="${esc(k)}" ${hintFmt===k?'selected':''}>${esc(FORMAT_LABELS[k]||k)}</option>`).join('')}
          </select>
          <button type="button" class="sub-btn-ghost dev-act-btn is-copy" data-dev-copy="${esc(dev.id)}" data-sub-id="${esc(profile.id)}">复制链接</button>
        </div>
        <div class="named-dev-ops">
          ${exits.length?`<button type="button" class="sub-btn-text dev-act-btn" data-dev-exits="${esc(dev.id)}">${expanded?'收起轨迹':`出口轨迹 (${exits.length})`}</button>`:''}
          <button type="button" class="sub-btn-text dev-act-btn" data-dev-edit="${esc(dev.id)}" data-sub-id="${esc(profile.id)}">编辑</button>
          <button type="button" class="sub-btn-text dev-act-btn" data-dev-rotate="${esc(dev.id)}" data-sub-id="${esc(profile.id)}">轮换</button>
          <button type="button" class="sub-btn-text danger dev-act-btn" data-dev-del="${esc(dev.id)}" data-sub-id="${esc(profile.id)}">删除</button>
        </div>
      </div>
      ${exitsHtml}
    </div>`;
  }).join('')}</div>`:`<div class="sub-empty named-dev-empty">
    <strong>尚未创建设备专属链接</strong>
    <p>为每台常用设备（如软路由 OpenClash、Mac Shadowrocket、手机）分配独立链接，切换 IPv4/IPv6 或代理出口也不再分裂成多行，一眼看清谁在用。</p>
  </div>`;

  const namedSectionHtml=`<section class="clients-section">
    <div class="clients-sec-head">
      <div class="clients-sec-title">
        <h3>已命名设备</h3>
        <span class="surface-count">${namedDevices.length}</span>
      </div>
      <button type="button" id="clientsAddDeviceBtn" class="sub-btn-primary">${clientsShowAddForm?'收起表单':'＋ 添加设备'}</button>
    </div>
    ${createdBannerHtml}
    ${addFormHtml}
    ${namedCardsHtml}
  </section>`;

  // Section 2: Shared Total Link Records (Compatible Transition Area)
  let sharedListHtml='';
  if(!clients.length){
    sharedListHtml=`<div class="sub-empty">
      <strong>暂无共享总链接拉取记录</strong>
      <p>通过共享总链接拉取的未命名客户端将显示在此；全部设备迁移到专属链接后可关闭上方开关。</p>
    </div>`;
  }else if(clientsViewMode==='raw'){
    sharedListHtml=`<div class="clients-list">${clients.map(c=>renderRawClientRow(c,profile.id)).join('')}</div>`;
  }else{
    const groups=groupSharedClients(clients);
    sharedListHtml=`<div class="clients-list">${groups.map(g=>{
      if(g.items.length===1)return renderRawClientRow(g.items[0],profile.id);
      const isOpen=clientsExpandedGroups.has(g.key);
      const latest=g.latestItem||g.items[0];
      const statusHtml=g.allBlocked
        ?'<span class="sub-status bad"><span class="sub-dot bad"></span>已拦截</span>'
        :g.anyBlocked
        ?'<span class="sub-status warn"><span class="sub-dot warn"></span>部分拦截</span>'
        :g.active24h
        ?'<span class="sub-status ok"><span class="sub-dot ok"></span>24h 活跃</span>'
        :'<span class="sub-status"><span class="sub-dot muted"></span>历史设备</span>';
      const groupKeys=g.items.map(x=>x.deviceKey).join(',');
      return `<div class="sub-client-group">
        <div class="sub-client-row is-grouped">
          <div class="sub-client-main">
            <div class="sub-client-head">
              <strong class="sub-client-label">${esc(g.title)}${g.isAlias?` <span class="sub-client-subname">${esc(g.clientLabel)}</span>`:''}</strong>
              <span class="sub-proto-sub">${esc(FORMAT_LABELS[g.format]||g.format)}</span>
              ${statusHtml}
            </div>
            <div class="sub-client-meta">
              <span class="client-merge-pill">已合并 ${g.items.length} 个出口</span>
              ${exitBadgeHTML(latest.exitLabel,latest.exitKind,latest.ip)}
              <span class="sub-meta-sep" aria-hidden="true">·</span>
              <span>累计 ${g.totalPulls} 次</span>
              <span class="sub-meta-sep" aria-hidden="true">·</span>
              <span>最近于 ${esc(relTime(g.lastSeenAt))}</span>
            </div>
          </div>
          <div class="sub-client-ops">
            <button type="button" class="sub-btn-text sub-client-alias-btn" data-group-alias="${esc(groupKeys)}" data-alias-cur="${esc(g.isAlias?g.title:'')}" data-sub-id="${esc(profile.id)}">${g.isAlias?'改别名':'设别名'}</button>
            <button type="button" class="sub-btn-ghost sub-client-act-btn" data-toggle-group="${esc(g.key)}">${isOpen?'收起明细':`展开 (${g.items.length})`}</button>
          </div>
        </div>
        ${isOpen?`<div class="client-group-details">${g.items.map(item=>renderRawClientRow(item,profile.id,{nested:true})).join('')}</div>`:''}
      </div>`;
    }).join('')}</div>`;
  }

  const sharedSectionHtml=`<section class="clients-section is-shared">
    <div class="clients-sec-head">
      <div class="clients-sec-title">
        <h3>共享总链接访问记录</h3>
        <span class="surface-count">${clients.length}</span>
      </div>
      <div class="clients-view-seg" role="group" aria-label="共享记录视图切换">
        <button type="button" data-clients-view="grouped" aria-pressed="${clientsViewMode==='grouped'}">按客户端聚合</button>
        <button type="button" data-clients-view="raw" aria-pressed="${clientsViewMode==='raw'}">全部原始明细</button>
      </div>
    </div>
    <div class="clients-shared-bar">
      <div class="clients-shared-copy">
        <strong>允许共享总链接</strong>
        <p class="sub-muted">全部设备迁移到专属链接后可关闭此开关，关闭后共享总链接将立即返回 403。</p>
      </div>
      <button type="button" class="sub-toggle" role="switch" aria-checked="${allowShared?'true':'false'}" aria-label="允许共享总链接" data-toggle-shared="${esc(profile.id)}"></button>
    </div>
    ${sharedListHtml}
  </section>`;

  $('#clientsDrawerBody').innerHTML=kpiHtml+namedSectionHtml+sharedSectionHtml;
}

function openClientsDrawer(subId){
  if(!subsData||!clientsDrawer)return;
  const target=subId||activeProfile()?.id||null;
  if(clientsSubId!==target){
    clientsShowAddForm=false;
    clientsCreatedBanner=null;
    clientsExpandedDevices.clear();
    clientsExpandedGroups.clear();
  }
  clientsSubId=target;
  renderClientsDrawer();
  if(!clientsDrawer.open)clientsDrawer.showModal();
  const body=$('#clientsDrawerBody');
  if(body)body.scrollTop=0;
}

function closeClientsDrawer(){
  if(clientsDrawer?.open)clientsDrawer.close();
}

function openDeviceEditModal(subId,dev){
  if(!dev)return;
  closeClientsDrawer();
  openDialog('sub-modal',`编辑命名设备 · ${dev.name}`,`<form id="subForm" data-sub-mode="edit-device" data-sub-id="${esc(subId)}" data-edit-id="${esc(dev.id)}" autocomplete="off">
    <div class="sub-fields">
      <label>设备名称<input name="name" required maxlength="48" value="${esc(dev.name)}" placeholder="例如：软路由 OpenClash"></label>
      <label>默认客户端格式<select name="clientHint">${DEVICE_HINT_OPTIONS.map(([k,lbl])=>`<option value="${esc(k)}" ${(dev.clientHint||'auto')===k?'selected':''}>${esc(lbl)}</option>`).join('')}</select></label>
      <label>备注（可选）<input name="note" maxlength="80" value="${esc(dev.note||'')}" placeholder="例如：客厅主路由"></label>
      <label class="sub-check"><input type="checkbox" name="enabled" ${dev.enabled?'checked':''}>启用该设备专属链接（关闭后拉取立即返回 403）</label>
    </div>
    <p id="notice" role="alert" hidden></p>
    <div class="sub-modal-actions">
      <div class="sub-modal-right">
        <button type="button" class="sub-btn-ghost" data-cancel>取消</button>
        <button type="submit" id="subSaveBtn" class="sub-btn-primary">保存设备</button>
      </div>
    </div>
  </form>`);
}

function openAliasModal(subId,deviceKeys,currentAlias=''){
  closeClientsDrawer();
  openDialog('sub-modal','设置设备别名',`<form id="subForm" data-sub-mode="set-alias" data-sub-id="${esc(subId)}" data-device-keys="${esc(deviceKeys.join(','))}" autocomplete="off">
    <div class="sub-fields">
      <label>自定义别名（留空则清除）<input name="alias" maxlength="48" value="${esc(currentAlias)}" placeholder="例如：卧室 iPad / 公司笔记本"></label>
      <span class="sub-field-note">拥有相同别名的未命名共享记录将自动合并显示并统一计入活跃设备数。</span>
    </div>
    <p id="notice" role="alert" hidden></p>
    <div class="sub-modal-actions">
      <div class="sub-modal-right">
        <button type="button" class="sub-btn-ghost" data-cancel>取消</button>
        <button type="submit" id="subSaveBtn" class="sub-btn-primary">保存别名</button>
      </div>
    </div>
  </form>`);
}

function promptRotateToken(subId){
  const cur=getProfiles().find(x=>x.id===subId)||activeProfile();
  const sid=subId||cur?.id;
  const sname=cur?.name||'当前订阅';
  openSubConfirm('刷新订阅 Token',`刷新后立即为「${esc(sname)}」生成新的高熵随机 Token，<strong>该订阅旧链接将立刻失效</strong>并自动重置下游设备统计与拦截记录（不影响其他订阅）。确认继续？`,'确认刷新 Token',async()=>{
    subsData=await subApi('rotate-token',{confirm:true,subId:sid==='default'?undefined:sid});
    renderSubs();toast(`「${sname}」Token 已刷新，旧链接已吊销`);
  });
}

function syncTplDrawerContent(){
  const cur=activeProfile();
  if(!cur||!subsData)return;
  const tplInput=$('#subTemplateInput');
  const tplTitle=$('#tplDrawerTitle');
  const tplReset=$('#subTplReset');
  if(tplTitle)tplTitle.textContent=cur.useGlobalTemplate?'Clash / Mihomo 全局模板':`Clash / Mihomo 专属模板 · ${cur.name}`;
  if(tplReset)tplReset.textContent=cur.useGlobalTemplate?'恢复默认模板':'切回全局模板';
  if(tplInput&&!tplDirty){
    tplInput.value=cur.useGlobalTemplate?(subsData.template||''):(cur.template||subsData.template||'');
    $('#subTplStatus').innerHTML='<span class="sub-dot ok"></span>语法有效';
    $('#subTplStatus').className='sub-status ok';
    $('#subTplWarnings').hidden=true;
  }
}

function openTplDrawer(){
  if(!subsData||!tplDrawer)return;
  syncTplDrawerContent();
  if(!tplDrawer.open)tplDrawer.showModal();
  const inp=$('#subTemplateInput');
  if(inp){inp.setSelectionRange(0,0);inp.scrollTop=0;}
}

function closeTplDrawer(){
  if(tplDrawer?.open)tplDrawer.close();
}

function refreshMiniOrderNumbers(){
  document.querySelectorAll('#subMiniOrderList .sub-order-mini-row .sub-index').forEach((el,i)=>{
    el.textContent=String(i+1).padStart(2,'0');
  });
}

function syncProfileModalSections(){
  const f=$('#subForm');
  if(!f||!['add-profile','edit-profile'].includes(f.dataset.subMode))return;
  const scope=f.querySelector('input[name=scope]')?.value||'all';
  const orderMode=f.querySelector('input[name=orderMode]')?.value||'global';
  const tplMode=f.querySelector('input[name=tplMode]')?.value||'global';
  if($('#subProfScopeBox'))$('#subProfScopeBox').hidden=scope!=='selected';
  if($('#subProfOrderBox'))$('#subProfOrderBox').hidden=orderMode!=='custom';
  if($('#subProfTplBox'))$('#subProfTplBox').hidden=tplMode!=='custom';
}

function openProfileModal(profile=null){
  const isEdit=!!profile;
  const profiles=getProfiles();
  const canDelete=isEdit&&profiles.length>1;
  const scope=profile?.scope||'all';
  const orderMode=profile?.orderMode||'global';
  const tplMode=profile&&!profile.useGlobalTemplate?'custom':'global';
  const pol=profile?.policy||'demote';
  const maxDevices=profile?.maxDevices??0;
  const limitAction=profile?.limitAction==='block'?'block':'warn';
  const selNodes=new Set(profile?.nodeIds||[]);
  const selUps=new Set(profile?.upstreamIds||[]);
  const allNodes=subsData?.nodes||[];
  const allUps=subsData?.upstreams||[];

  // Build ordered node list for custom ordering
  const orderRank=new Map((profile?.customOrder||[]).map((id,i)=>[id,i]));
  const orderedNodes=[...allNodes].sort((a,b)=>(orderRank.has(a.id)?orderRank.get(a.id):9999)-(orderRank.has(b.id)?orderRank.get(b.id):9999));

  const nodeChecks=allNodes.length?`<div class="sub-checklist">${allNodes.map(n=>`<label class="sub-check-item">
    <span class="sub-check-left"><input type="checkbox" name="nodeIds" value="${esc(n.id)}" ${scope==='all'||selNodes.has(n.id)?'checked':''}><span class="sub-check-name">${esc(n.name)}</span></span>
    <span class="sub-check-meta">${esc(PROTO_LABELS[n.protocol]||n.protocol)}</span></label>`).join('')}</div>`:'<p class="sub-field-note">尚未添加自建节点</p>';

  const upChecks=allUps.length?`<div class="sub-checklist">${allUps.map(u=>`<label class="sub-check-item">
    <span class="sub-check-left"><input type="checkbox" name="upstreamIds" value="${esc(u.id)}" ${scope==='all'||selUps.has(u.id)?'checked':''}><span class="sub-check-name">${esc(u.name)}</span></span>
    <span class="sub-check-meta">${u.nodeCount} 节点</span></label>`).join('')}</div>`:'<p class="sub-field-note">尚未配置上游订阅源</p>';

  const miniOrderRows=orderedNodes.length?`<div id="subMiniOrderList" class="sub-order-mini">${orderedNodes.map((n,i)=>`<div class="sub-order-mini-row" data-mini-id="${esc(n.id)}">
    <span class="sub-order-mini-name"><span class="sub-index">${String(i+1).padStart(2,'0')}</span><span>${esc(n.name)}</span></span>
    <span class="sub-order-btns"><button type="button" class="sub-icon-btn" data-mini-move="up" aria-label="上移">${CHEV_UP}</button><button type="button" class="sub-icon-btn" data-mini-move="down" aria-label="下移">${CHEV_DN}</button></span>
  </div>`).join('')}</div>`:'<p class="sub-field-note">暂无可排序的自建节点</p>';

  openDialog('sub-modal',isEdit?'编辑订阅配置':'新建订阅配置',`<form id="subForm" data-sub-mode="${isEdit?'edit-profile':'add-profile'}" data-edit-id="${esc(profile?.id||'')}" autocomplete="off">
    <div class="sub-fields">
      <div class="sub-grid">
        <label>订阅名称<input name="name" required maxlength="40" value="${esc(profile?.name||'')}" placeholder="例如 手机专用 / 软路由专用"></label>
        <label>VPS 异常联动<select name="policy">
          <option value="demote" ${pol==='demote'?'selected':''}>自动沉底备用</option>
          <option value="keep" ${pol==='keep'?'selected':''}>保持原顺序</option>
          <option value="exclude" ${pol==='exclude'?'selected':''}>异常暂不导出</option>
        </select></label>
      </div>
      <label class="sub-check"><input type="checkbox" name="enabled" ${profile?.enabled!==false?'checked':''}>启用该订阅（停用后对应导出链接立即返回 403）</label>

      <input type="hidden" name="limitAction" value="${limitAction}">
      <div class="sub-limit-box">
        <span class="sub-sec-title">下游设备限制与拦截</span>
        <div class="sub-grid">
          <label>设备数上限（24h）<input name="maxDevices" type="number" min="0" max="1000" value="${esc(maxDevices)}" placeholder="0 表示不限制"></label>
          <div>
            <span class="sub-sec-sub first">超限策略</span>
            <div class="sub-modal-seg" role="group" aria-label="超限策略">
              <button type="button" data-seg-key="limitAction" data-seg-val="warn" aria-pressed="${limitAction==='warn'}">仅预警</button>
              <button type="button" data-seg-key="limitAction" data-seg-val="block" aria-pressed="${limitAction==='block'}">自动拦截 (Block)</button>
            </div>
          </div>
        </div>
        <span class="sub-field-note">填 0 表示不限制；开启自动拦截后，24 小时内已放行的活跃设备正常拉取，超出上限的新设备返回 HTTP 403。</span>
      </div>

      <input type="hidden" name="scope" value="${scope}">
      <div>
        <span class="sub-sec-title">节点纳入范围</span>
        <div class="sub-modal-seg">
          <button type="button" data-seg-key="scope" data-seg-val="all" aria-pressed="${scope==='all'}">全部节点与上游</button>
          <button type="button" data-seg-key="scope" data-seg-val="selected" aria-pressed="${scope==='selected'}">自定义勾选</button>
        </div>
      </div>
      <div id="subProfScopeBox" ${scope==='selected'?'':'hidden'}>
        <span class="sub-sec-sub first">自建节点</span>
        ${nodeChecks}
        <span class="sub-sec-sub">上游订阅源</span>
        ${upChecks}
        <label class="sub-check mt"><input type="checkbox" name="autoIncludeNew" ${profile?.autoIncludeNew!==false?'checked':''}>新增自建节点时自动纳入此订阅</label>
      </div>

      <input type="hidden" name="orderMode" value="${orderMode}">
      <div>
        <span class="sub-sec-title">自建节点排序</span>
        <div class="sub-modal-seg">
          <button type="button" data-seg-key="orderMode" data-seg-val="global" aria-pressed="${orderMode==='global'}">沿用全局顺序</button>
          <button type="button" data-seg-key="orderMode" data-seg-val="custom" aria-pressed="${orderMode==='custom'}">当前订阅独立排序</button>
        </div>
      </div>
      <div id="subProfOrderBox" ${orderMode==='custom'?'':'hidden'}>
        ${miniOrderRows}
      </div>

      <input type="hidden" name="tplMode" value="${tplMode}">
      <div>
        <span class="sub-sec-title">Clash / Mihomo YAML 模板</span>
        <div class="sub-modal-seg">
          <button type="button" data-seg-key="tplMode" data-seg-val="global" aria-pressed="${tplMode==='global'}">使用全局默认模板</button>
          <button type="button" data-seg-key="tplMode" data-seg-val="custom" aria-pressed="${tplMode==='custom'}">专属自定义模板</button>
        </div>
      </div>
      <div id="subProfTplBox" ${tplMode==='custom'?'':'hidden'}>
        <textarea name="template" rows="7" spellcheck="false" placeholder="留空则复制全局默认模板作为起点">${esc(profile?.template||subsData?.template||'')}</textarea>
      </div>
    </div>
    <p id="notice" role="alert" hidden></p>
    <div class="sub-modal-actions">
      ${canDelete?`<button type="button" id="subModalDelete" class="sub-btn-text danger" data-del-mode="profile" data-del-id="${esc(profile.id)}">删除订阅</button>`:''}
      <div class="sub-modal-right">
        <button type="button" class="sub-btn-ghost" data-cancel>取消</button>
        <button type="submit" id="subSaveBtn" class="sub-btn-primary">${isEdit?'保存订阅':'创建订阅'}</button>
      </div>
    </div>
  </form>`);
}

function vpsOptionsHTML(selectedId=''){
  const opts=(subsData?.vpsOptions||[]);
  return '<option value="">不关联（独立节点）</option>'+opts.map(v=>{
    const st=v.status==='online'?(v.quotaExhausted?'流量耗尽':'在线'):v.status==='offline'?'离线':'状态未知';
    return `<option value="${esc(v.id)}" ${v.id===selectedId?'selected':''}>${esc(v.name)} (${st})</option>`;
  }).join('');
}

function openNodeModal(node=null){
  const isEdit=!!node;
  const proto=node?.protocol||'vless';
  openDialog('sub-modal',isEdit?'编辑自建节点':'添加自建节点',`<form id="subForm" data-sub-mode="${isEdit?'edit-node':'add-node'}" data-edit-id="${esc(node?.id||'')}" autocomplete="off">
    <div class="sub-fields">
      <div class="sub-parse-box">
        <span class="sub-field-note">可选：粘贴单条 <code>vless://</code>、<code>hy2://</code>、<code>hysteria2://</code> 或 <code>ss://</code> 链接快速填入表单</span>
        <div class="sub-parse-row">
          <input type="text" id="subUriParseInput" placeholder="vless://... 或 hy2://... 或 ss://..." autocomplete="off" spellcheck="false">
          <button type="button" id="subUriParseBtn" class="sub-btn-ghost">解析填入</button>
        </div>
      </div>
      <div class="sub-grid">
        <label>节点名称<input name="name" required maxlength="80" value="${esc(node?.name||'')}" placeholder="例如 Edge-IPv6-Hysteria2"></label>
        <label>代理协议<select name="protocol" id="subProtoSelect">
          <option value="vless" ${proto==='vless'?'selected':''}>VLESS (TLS / Reality)</option>
          <option value="hysteria2" ${proto==='hysteria2'?'selected':''}>Hysteria2</option>
          <option value="ss" ${proto==='ss'?'selected':''}>Shadowsocks</option>
        </select></label>
      </div>
      <div class="sub-grid-3">
        <label>连接地址 (Server)<input name="server" required maxlength="253" value="${esc(node?.server||'')}" placeholder="域名、IPv4 或 IPv6 地址" spellcheck="false"></label>
        <label>端口<input name="port" type="number" required min="1" max="65535" value="${esc(node?.port||'443')}"></label>
      </div>
      <div id="subProtoFields"></div>
      <div class="sub-grid">
        <label>关联监控 VPS<select name="vpsId">${vpsOptionsHTML(node?.vpsId||'')}</select></label>
        <label>异常联动策略<select name="policy">
          ${Object.entries(POLICY_LABELS).map(([k,v])=>`<option value="${k}" ${(node?.policy||'inherit')===k?'selected':''}>${v}</option>`).join('')}
        </select></label>
      </div>
      <div class="sub-grid">
        <label class="sub-check"><input type="checkbox" name="enabled" ${node?.enabled!==false?'checked':''}>启用该节点</label>
        <label class="sub-check"><input type="checkbox" name="udp" ${node?.udp!==false?'checked':''}>启用 UDP 转发</label>
      </div>
    </div>
    <p id="notice" role="alert" hidden></p>
    <div class="sub-modal-actions">
      ${isEdit?`<button type="button" id="subModalDelete" class="sub-btn-text danger" data-del-mode="node" data-del-id="${esc(node.id)}">删除节点</button>`:''}
      <div class="sub-modal-right">
        <button type="button" class="sub-btn-ghost" data-cancel>取消</button>
        <button type="submit" id="subSaveBtn" class="sub-btn-primary">${isEdit?'保存节点':'添加节点'}</button>
      </div>
    </div>
  </form>`);
  renderProtoFields(proto,node||{});
  $('#subProtoSelect').onchange=e=>renderProtoFields(e.target.value,node&&node.protocol===e.target.value?node:{});
}

function renderProtoFields(proto,d={}){
  const isEdit=!!$('#subForm')?.dataset.editId;
  const host=$('#subProtoFields');
  if(!host)return;
  if(proto==='vless'){
    const sec=d.security||'tls',net=d.network||'tcp';
    host.innerHTML=`
      <label>UUID<input type="password" name="uuid" maxlength="128" autocomplete="off" data-1p-ignore placeholder="${isEdit?'留空保留已存储的 UUID':'必填：VLESS UUID'}" ${isEdit?'':'required'}></label>
      <div class="sub-grid">
        <label>安全模式<select name="security" id="subVlessSec">
          <option value="tls" ${sec==='tls'?'selected':''}>TLS</option>
          <option value="reality" ${sec==='reality'?'selected':''}>Reality</option>
          <option value="none" ${sec==='none'?'selected':''}>无 (none)</option>
        </select></label>
        <label>传输协议<select name="network" id="subVlessNet">
          <option value="tcp" ${net==='tcp'?'selected':''}>TCP</option>
          <option value="ws" ${net==='ws'?'selected':''}>WebSocket (ws)</option>
          <option value="grpc" ${net==='grpc'?'selected':''}>gRPC</option>
        </select></label>
      </div>
      <label>TLS SNI（独立字段，绝不用连接地址覆盖）<input name="sni" maxlength="253" value="${esc(d.sni||'')}" placeholder="如与 Server 不同请单独填写，留空不输出" spellcheck="false"></label>
      <div class="sub-grid">
        <label>Flow（流控）<input name="flow" maxlength="40" value="${esc(d.flow||'')}" placeholder="如 xtls-rprx-vision" spellcheck="false"></label>
        <label>客户端指纹 (fp)<input name="fp" maxlength="32" value="${esc(d.fp||'')}" placeholder="如 chrome / safari / ios" spellcheck="false"></label>
      </div>
      <div id="subRealityBox" class="sub-grid" ${sec==='reality'?'':'hidden'}>
        <label>Reality 公钥 (pbk)<input name="pbk" maxlength="128" value="${esc(d.pbk||'')}" placeholder="Reality Public Key" spellcheck="false"></label>
        <label>Reality ShortId (sid)<input name="sid" maxlength="32" value="${esc(d.sid||'')}" placeholder="十六进制 ShortId（选填）" spellcheck="false"></label>
      </div>
      <div id="subWsBox" class="sub-grid" ${net==='ws'?'':'hidden'}>
        <label>WS 路径<input name="path" maxlength="200" value="${esc(d.path||'')}" placeholder="/ws" spellcheck="false"></label>
        <label>WS Host<input name="host" maxlength="253" value="${esc(d.host||'')}" placeholder="选填" spellcheck="false"></label>
      </div>
      <div id="subGrpcBox" ${net==='grpc'?'':'hidden'}>
        <label>gRPC ServiceName<input name="serviceName" maxlength="128" value="${esc(d.serviceName||'')}" placeholder="选填" spellcheck="false"></label>
      </div>
      <label class="sub-check"><input type="checkbox" name="skipCertVerify" ${d.skipCertVerify?'checked':''}>跳过 TLS 证书校验（建议保持关闭）</label>`;
    $('#subVlessSec').onchange=e=>{$('#subRealityBox').hidden=e.target.value!=='reality';};
    $('#subVlessNet').onchange=e=>{
      $('#subWsBox').hidden=e.target.value!=='ws';
      $('#subGrpcBox').hidden=e.target.value!=='grpc';
    };
  }else if(proto==='hysteria2'){
    const obfs=d.obfs||'';
    host.innerHTML=`
      <label>Hysteria2 密码<input type="password" name="password" maxlength="256" autocomplete="off" data-1p-ignore placeholder="${isEdit?'留空保留已存储的密码':'必填：认证密码'}" ${isEdit?'':'required'}></label>
      <label>TLS SNI（独立字段，绝不用连接地址覆盖）<input name="sni" maxlength="253" value="${esc(d.sni||'')}" placeholder="如连接 IPv6 域名但证书为另一域名，请在此填写证书域名" spellcheck="false"></label>
      <div class="sub-grid">
        <label>混淆模式 (obfs)<select name="obfs" id="subHyObfs">
          <option value="" ${!obfs?'selected':''}>无</option>
          <option value="salamander" ${obfs==='salamander'?'selected':''}>salamander</option>
        </select></label>
        <label id="subHyObfsPwWrap" ${obfs?'':'hidden'}>混淆密码<input type="password" name="obfsPassword" maxlength="256" autocomplete="off" placeholder="${d.hasObfsPassword?'留空保留原混淆密码':'混淆密码'}"></label>
      </div>
      <div class="sub-grid">
        <label>上行带宽（选填）<input name="up" maxlength="32" value="${esc(d.up||'')}" placeholder="例如 100 Mbps"></label>
        <label>下行带宽（选填）<input name="down" maxlength="32" value="${esc(d.down||'')}" placeholder="例如 500 Mbps"></label>
      </div>
      <label class="sub-check"><input type="checkbox" name="skipCertVerify" ${d.skipCertVerify?'checked':''}>跳过 TLS 证书校验（默认关闭，推荐开启严格校验并填对 SNI）</label>`;
    $('#subHyObfs').onchange=e=>{$('#subHyObfsPwWrap').hidden=!e.target.value;};
  }else{
    const cur=d.cipher||'aes-256-gcm';
    const ciphers=SS_CIPHERS.includes(cur)?SS_CIPHERS:[cur,...SS_CIPHERS];
    host.innerHTML=`
      <label>加密方式 (Cipher)<select name="cipher">${ciphers.map(c=>`<option value="${esc(c)}" ${c===cur?'selected':''}>${esc(c)}</option>`).join('')}</select></label>
      <label>Shadowsocks 密码<input type="password" name="password" maxlength="256" autocomplete="off" data-1p-ignore placeholder="${isEdit?'留空保留已存储的密码':'必填：节点密码'}" ${isEdit?'':'required'}></label>`;
  }
}

function decodeB64Client(str){
  const clean=str.replace(/\s+/g,'').replace(/-/g,'+').replace(/_/g,'/');
  const pad=clean+'='.repeat((4-clean.length%4)%4);
  const bin=atob(pad);
  const bytes=Uint8Array.from(bin,c=>c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

function splitHostPortClient(hp){
  if(hp.startsWith('[')){
    const idx=hp.indexOf(']:');
    if(idx<0)throw Error('IPv6 地址与端口格式无效');
    return [hp.slice(1,idx),hp.slice(idx+2)];
  }
  const idx=hp.lastIndexOf(':');
  if(idx<0)throw Error('缺少端口');
  return [hp.slice(0,idx),hp.slice(idx+1)];
}

function parseUriClient(raw){
  const uri=raw.trim();
  const low=uri.toLowerCase();
  if(low.startsWith('vless://')){
    const u=new URL('https://'+uri.slice(8));
    const q=u.searchParams;
    return {
      protocol:'vless',name:decodeURIComponent(u.hash.slice(1))||`VLESS-${u.hostname}`,
      server:u.hostname.replace(/^\[|\]$/g,''),port:u.port||'443',uuid:decodeURIComponent(u.username),
      security:(q.get('security')||'none').toLowerCase(),network:(q.get('type')||q.get('network')||'tcp').toLowerCase(),
      sni:q.get('sni')||q.get('peer')||'',flow:q.get('flow')||'',fp:q.get('fp')||'',
      pbk:q.get('pbk')||'',sid:q.get('sid')||'',path:q.get('path')||'',host:q.get('host')||'',
      serviceName:q.get('serviceName')||'',skipCertVerify:['1','true'].includes(q.get('allowInsecure')||q.get('insecure')||'')
    };
  }
  if(low.startsWith('hy2://')||low.startsWith('hysteria2://')){
    const u=new URL('https://'+uri.split('://')[1]);
    const q=u.searchParams;
    return {
      protocol:'hysteria2',name:decodeURIComponent(u.hash.slice(1))||`HY2-${u.hostname}`,
      server:u.hostname.replace(/^\[|\]$/g,''),port:u.port||'443',password:decodeURIComponent(u.username),
      sni:q.get('sni')||q.get('peer')||'',obfs:q.get('obfs')||'',obfsPassword:q.get('obfs-password')||'',
      up:q.get('up')||'',down:q.get('down')||'',skipCertVerify:['1','true'].includes(q.get('insecure')||q.get('allowInsecure')||'')
    };
  }
  if(low.startsWith('ss://')){
    let body=uri.slice(5),name='';
    const hash=body.indexOf('#');
    if(hash>=0){name=decodeURIComponent(body.slice(hash+1));body=body.slice(0,hash);}
    const qm=body.indexOf('?');
    if(qm>=0)body=body.slice(0,qm);
    let cipher='',password='',host='',port='';
    if(body.includes('@')){
      const at=body.lastIndexOf('@');
      const user=decodeURIComponent(body.slice(0,at));
      [host,port]=splitHostPortClient(body.slice(at+1));
      const creds=user.includes(':')?user:decodeB64Client(user);
      const col=creds.indexOf(':');
      cipher=creds.slice(0,col);password=creds.slice(col+1);
    }else{
      const dec=decodeB64Client(body);
      const at=dec.lastIndexOf('@');
      const creds=dec.slice(0,at);
      [host,port]=splitHostPortClient(dec.slice(at+1));
      const col=creds.indexOf(':');
      cipher=creds.slice(0,col);password=creds.slice(col+1);
    }
    return {protocol:'ss',name:name||`SS-${host}`,server:host,port,cipher,password};
  }
  throw Error('仅支持 vless://、hy2://、hysteria2:// 或 ss:// 链接');
}

function parseUriIntoForm(){
  const raw=$('#subUriParseInput')?.value||'';
  if(!raw.trim())return warn('请先粘贴节点链接');
  try{
    const p=parseUriClient(raw);
    const f=$('#subForm');
    f.elements.name.value=p.name;
    f.elements.protocol.value=p.protocol;
    f.elements.server.value=p.server;
    f.elements.port.value=p.port;
    renderProtoFields(p.protocol,p);
    if(p.uuid&&f.elements.uuid)f.elements.uuid.value=p.uuid;
    if(p.password&&f.elements.password)f.elements.password.value=p.password;
    if(p.obfsPassword&&f.elements.obfsPassword)f.elements.obfsPassword.value=p.obfsPassword;
    $('#notice').hidden=true;
    toast('已解析链接并填入表单，请核对后保存');
  }catch(e){warn(e.message||'链接格式无效');}
}

function openQuickImportModal(){
  openDialog('sub-modal','单条链接快速导入',`<form id="subForm" data-sub-mode="import-uri" autocomplete="off">
    <div class="sub-fields">
      <label>节点分享链接<textarea name="uri" required placeholder="粘贴单条 vless://、hy2://、hysteria2:// 或 ss:// 链接"></textarea>
        <span class="sub-field-note">服务端将严格分离连接地址 (Server) 与 TLS SNI，密钥加密写入独立私有存储。</span></label>
      <div class="sub-grid">
        <label>关联监控 VPS<select name="vpsId">${vpsOptionsHTML('')}</select></label>
        <label>异常联动策略<select name="policy">
          ${Object.entries(POLICY_LABELS).map(([k,v])=>`<option value="${k}">${v}</option>`).join('')}
        </select></label>
      </div>
    </div>
    <p id="notice" role="alert" hidden></p>
    <div class="sub-modal-actions"><div class="sub-modal-right"><button type="button" class="sub-btn-ghost" data-cancel>取消</button><button type="submit" id="subSaveBtn" class="sub-btn-primary">解析并导入</button></div></div>
  </form>`);
}

function openUpstreamModal(up=null){
  const isEdit=!!up;
  openDialog('sub-modal',isEdit?'编辑上游订阅源':'添加上游订阅源',`<form id="subForm" data-sub-mode="${isEdit?'edit-up':'add-up'}" data-edit-id="${esc(up?.id||'')}" autocomplete="off">
    <div class="sub-fields">
      <label>上游名称<input name="name" required maxlength="40" value="${esc(up?.name||'')}" placeholder="例如 JMS"></label>
      <label>订阅链接 (HTTPS)<input type="password" name="url" maxlength="1024" autocomplete="off" data-1p-ignore placeholder="${isEdit?'留空保留原有上游链接':'https://...'}" ${isEdit?'':'required'}>
        <span class="sub-field-note">支持 Base64 编码或纯文本 URI 列表（SS / VLESS / Hysteria2），默认禁止内网地址防 SSRF。</span></label>
      <label>自动同步间隔（分钟）<input name="intervalMinutes" type="number" min="0" max="1440" required value="${esc(up?.intervalMinutes??60)}">
        <span class="sub-field-note">填 0 表示仅手动同步，否则范围 5–1440 分钟。</span></label>
      <label class="sub-check"><input type="checkbox" name="enabled" ${up?.enabled!==false?'checked':''}>启用该上游源并合并到导出订阅</label>
    </div>
    <p id="notice" role="alert" hidden></p>
    <div class="sub-modal-actions">
      ${isEdit?`<button type="button" id="subModalDelete" class="sub-btn-text danger" data-del-mode="up" data-del-id="${esc(up.id)}">删除订阅源</button>`:''}
      <div class="sub-modal-right">
        <button type="button" class="sub-btn-ghost" data-cancel>取消</button>
        <button type="submit" id="subSaveBtn" class="sub-btn-primary">${isEdit?'保存上游源':'添加并保存'}</button>
      </div>
    </div>
  </form>`);
}

function openSubConfirm(title,message,dangerLabel,fn,extraHtml=''){
  subConfirmFn=fn;
  openDialog('remove',title,`<p>${message}</p>${extraHtml}<p id="notice" role="alert" hidden></p>
    <div class="actions"><button type="button" data-cancel>取消</button><button type="button" id="subConfirmAction" class="danger">${esc(dangerLabel)}</button></div>`);
}

async function runSubConfirm(){
  if(!subConfirmFn||subBusy)return;
  subBusy=true;
  try{
    await subConfirmFn();
    modal.close();
  }catch(e){warn(e.message);}
  finally{subBusy=false;}
}

async function submitSubForm(e){
  if(subBusy)return;
  const f=e.target,mode=f.dataset.subMode,fd=new FormData(f);
  subBusy=true;
  const btn=$('#subSaveBtn');
  if(btn)btn.disabled=true;
  try{
    if(mode==='import-uri'){
      subsData=await subApi('nodes',{action:'import_uri',uri:fd.get('uri')||'',vpsId:fd.get('vpsId')||'',policy:fd.get('policy')||'inherit'});
      modal.close();renderSubs();toast('已解析并导入自建节点');
    }else if(mode==='add-node'||mode==='edit-node'){
      const proto=fd.get('protocol');
      const node={
        name:fd.get('name'),protocol:proto,server:fd.get('server'),port:Number(fd.get('port')),
        vpsId:fd.get('vpsId')||'',policy:fd.get('policy')||'inherit',
        enabled:fd.has('enabled'),udp:fd.has('udp'),
      };
      if(proto==='vless'){
        Object.assign(node,{
          uuid:fd.get('uuid')||'',security:fd.get('security'),network:fd.get('network'),
          sni:fd.get('sni')||'',flow:fd.get('flow')||'',fp:fd.get('fp')||'',
          pbk:fd.get('pbk')||'',sid:fd.get('sid')||'',path:fd.get('path')||'',
          host:fd.get('host')||'',serviceName:fd.get('serviceName')||'',
          skipCertVerify:fd.has('skipCertVerify'),
        });
      }else if(proto==='hysteria2'){
        Object.assign(node,{
          password:fd.get('password')||'',sni:fd.get('sni')||'',obfs:fd.get('obfs')||'',
          obfsPassword:fd.get('obfsPassword')||'',up:fd.get('up')||'',down:fd.get('down')||'',
          skipCertVerify:fd.has('skipCertVerify'),
        });
      }else{
        Object.assign(node,{cipher:fd.get('cipher'),password:fd.get('password')||''});
      }
      const payload=mode==='add-node'?{action:'add',node}:{action:'edit',id:f.dataset.editId,node};
      subsData=await subApi('nodes',payload);
      modal.close();renderSubs();toast(mode==='add-node'?'节点已添加并重建快照':'节点已保存并更新快照');
    }else if(mode==='add-up'||mode==='edit-up'){
      const payload={
        action:mode==='add-up'?'add':'edit',
        name:fd.get('name'),url:fd.get('url')||'',
        intervalMinutes:Number(fd.get('intervalMinutes')),enabled:fd.has('enabled'),
      };
      if(mode==='edit-up')payload.id=f.dataset.editId;
      subsData=await subApi('upstreams',payload);
      modal.close();renderSubs();toast(mode==='add-up'?'上游订阅源已添加':'上游订阅源已保存');
    }else if(mode==='add-profile'||mode==='edit-profile'){
      const scope=fd.get('scope')||'all';
      const orderMode=fd.get('orderMode')||'global';
      const useGlobalTemplate=(fd.get('tplMode')||'global')==='global';
      const customOrder=[...f.querySelectorAll('#subMiniOrderList .sub-order-mini-row')].map(r=>r.dataset.miniId).filter(Boolean);
      const payload={
        action:mode==='add-profile'?'add':'edit',
        name:fd.get('name'),
        enabled:fd.has('enabled'),
        policy:fd.get('policy')||'demote',
        scope,
        nodeIds:fd.getAll('nodeIds'),
        upstreamIds:fd.getAll('upstreamIds'),
        autoIncludeNew:fd.has('autoIncludeNew'),
        orderMode,
        customOrder,
        useGlobalTemplate,
        template:useGlobalTemplate?'':(fd.get('template')||''),
        maxDevices:Math.max(0,Number(fd.get('maxDevices')||0)),
        limitAction:fd.get('limitAction')||'warn',
      };
      if(mode==='edit-profile')payload.id=f.dataset.editId;
      subsData=await subApi('profiles',payload);
      if(subsData.changed)activeSubId=subsData.changed;
      tplDirty=false;
      modal.close();renderSubs();toast(mode==='add-profile'?'新订阅已创建并生成独立 Token':'订阅配置已更新');
    }else if(mode==='edit-device'){
      const sid=f.dataset.subId;
      subsData=await subApi('devices',{
        action:'edit',
        subId:sid==='default'?undefined:sid,
        deviceId:f.dataset.editId,
        name:fd.get('name')||'',
        clientHint:fd.get('clientHint')||'auto',
        note:fd.get('note')||'',
        enabled:fd.has('enabled'),
      });
      modal.close();renderSubs();openClientsDrawer(sid);toast('设备信息已更新');
    }else if(mode==='set-alias'){
      const sid=f.dataset.subId;
      const keys=String(f.dataset.deviceKeys||'').split(',').filter(Boolean);
      const alias=String(fd.get('alias')||'').trim();
      subsData=await subApi('clients',{
        action:'alias',
        subId:sid==='default'?undefined:sid,
        deviceKeys:keys,
        alias,
      });
      modal.close();renderSubs();openClientsDrawer(sid);toast(alias?`已设置别名「${alias}」`:'已清除设备别名');
    }
  }catch(err){warn(err.message);}
  finally{subBusy=false;if(btn)btn.disabled=false;}
}

async function copyRawTextWithFallback(url,title){
  if(navigator.clipboard?.writeText){
    try{
      await navigator.clipboard.writeText(url);
      toast(`已复制 ${title}`);
      return;
    }catch{}
  }
  closeClientsDrawer();
  openDialog('sub-modal',`复制 ${title}`,`<p>浏览器未授予剪贴板权限，请手动全选下方链接复制（关闭弹窗后立即清除）：</p>
    <div class="sub-copy-box">${esc(url)}</div>
    <div class="sub-modal-actions"><div class="sub-modal-right"><button type="button" data-done class="sub-btn-primary">完成</button></div></div>`);
}

async function copyExportUrl(client,subId,deviceId=null,deviceName=''){
  try{
    const cur=activeProfile();
    const targetId=subId||cur?.id||null;
    const payload={client,subId:targetId==='default'?undefined:targetId};
    if(deviceId)payload.deviceId=deviceId;
    const {url}=await subApi('export-url',payload);
    const labelMap={auto:'自适应',shadowrocket:'Shadowrocket / V2Ray',clash:'Clash / Mihomo',surge:'Surge',singbox:'Sing-box'};
    const label=labelMap[client]||client;
    const title=deviceName?`「${deviceName}」${label} 专属链接`:`${label} 订阅链接`;
    await copyRawTextWithFallback(url,title);
  }catch(e){toast('获取链接失败：'+e.message);}
}

async function reorderNodes(newOrder){
  if(subBusy)return;
  subBusy=true;
  try{
    subsData=await subApi('nodes',{action:'reorder',order:newOrder});
    renderSubs();toast('已更新节点导出优先级');
  }catch(e){toast(e.message);}
  finally{subBusy=false;}
}

async function validateTemplateNow(){
  const input=$('#subTemplateInput');
  const badge=$('#subTplStatus'),warnBox=$('#subTplWarnings');
  if(!input||!badge)return true;
  try{
    const res=await subApi('validate-template',{template:input.value});
    if(res.ok){
      badge.innerHTML='<span class="sub-dot ok"></span>语法有效';badge.className='sub-status ok';
      if(res.warnings?.length){
        warnBox.textContent=res.warnings.join('；');
        warnBox.hidden=false;
      }else warnBox.hidden=true;
      return true;
    }
    badge.innerHTML=`<span class="sub-dot bad"></span>${esc(res.error)}`;badge.className='sub-status bad';
    warnBox.hidden=true;
    return false;
  }catch(e){
    badge.innerHTML='<span class="sub-dot bad"></span>校验失败';badge.className='sub-status bad';
    return false;
  }
}

// Event Wiring for Unified Console & Subscription Views
$('#subGlobalPolicy').onclick=async e=>{
  const btn=e.target.closest('[data-policy]');
  const cur=activeProfile();
  if(!btn||subBusy||!subsData||!cur||btn.dataset.policy===cur.policy)return;
  subBusy=true;
  try{
    subsData=await subApi('settings',{subId:cur.id==='default'?undefined:cur.id,policy:btn.dataset.policy});
    renderSubs();toast(`已更新「${cur.name}」异常联动策略`);
  }catch(err){toast(err.message);renderSubs();}
  finally{subBusy=false;}
};
$('#subAddNode').onclick=()=>openNodeModal();
$('#subQuickImport').onclick=()=>openQuickImportModal();
$('#subAddUpstream').onclick=()=>openUpstreamModal();
$('#subAddProfile').onclick=()=>openProfileModal();
$('#subOpenTplDrawer').onclick=openTplDrawer;
$('#settingsOpenTpl').onclick=openTplDrawer;
$('#tplDrawerClose').onclick=closeTplDrawer;
tplDrawer.onclick=e=>{if(e.target===tplDrawer)closeTplDrawer();};
$('#clientsDrawerClose').onclick=closeClientsDrawer;
clientsDrawer.onclick=e=>{if(e.target===clientsDrawer)closeClientsDrawer();};
$('#clientsDrawerBody').addEventListener('submit',async e=>{
  const f=e.target.closest('#clientsAddDeviceForm');
  if(!f)return;
  e.preventDefault();
  if(subBusy)return;
  const fd=new FormData(f);
  const name=String(fd.get('name')||'').trim();
  const clientHint=String(fd.get('clientHint')||'auto');
  const note=String(fd.get('note')||'').trim();
  if(!name)return;
  const sid=clientsSubId||activeProfile()?.id;
  const btn=$('#clientsAddDeviceSubmit');
  subBusy=true;
  if(btn)btn.disabled=true;
  try{
    subsData=await subApi('devices',{
      action:'add',
      subId:sid==='default'?undefined:sid,
      name,
      clientHint,
      note,
    });
    const newId=subsData.changed;
    clientsShowAddForm=false;
    if(newId){
      const {url,client}=await subApi('export-url',{
        subId:sid==='default'?undefined:sid,
        deviceId:newId,
        client:clientHint,
      });
      clientsCreatedBanner={subId:sid,deviceId:newId,name,client:client||clientHint,url};
    }
    renderSubs();
    toast(`已创建「${name}」专属链接`);
  }catch(err){toast(err.message);}
  finally{subBusy=false;if(btn)btn.disabled=false;}
});

$('#clientsDrawerBody').onclick=async e=>{
  const b=e.target.closest('button');
  if(!b)return;
  const subId=b.dataset.subId||clientsSubId||activeProfile()?.id;
  const curProfile=getProfiles().find(p=>p.id===subId)||activeProfile();
  if(b.id==='clientsAddDeviceBtn'){
    clientsShowAddForm=!clientsShowAddForm;
    renderClientsDrawer();
    if(clientsShowAddForm)$('#clientsAddDeviceForm input[name="name"]')?.focus();
    return;
  }
  if(b.hasAttribute('data-cancel-add-dev')){
    clientsShowAddForm=false;
    renderClientsDrawer();
    return;
  }
  if(b.hasAttribute('data-dismiss-created')){
    clientsCreatedBanner=null;
    renderClientsDrawer();
    return;
  }
  if(b.dataset.createdFmt&&clientsCreatedBanner){
    try{
      const fmt=b.dataset.createdFmt;
      const {url}=await subApi('export-url',{
        subId:clientsCreatedBanner.subId==='default'?undefined:clientsCreatedBanner.subId,
        deviceId:clientsCreatedBanner.deviceId,
        client:fmt,
      });
      clientsCreatedBanner={...clientsCreatedBanner,client:fmt,url};
      renderClientsDrawer();
    }catch(err){toast(err.message);}
    return;
  }
  if(b.hasAttribute('data-copy-created-url')&&clientsCreatedBanner){
    const label=FORMAT_LABELS[clientsCreatedBanner.client]||clientsCreatedBanner.client;
    await copyRawTextWithFallback(clientsCreatedBanner.url,`「${clientsCreatedBanner.name}」${label} 专属链接`);
    return;
  }
  if(b.dataset.clientsView){
    clientsViewMode=b.dataset.clientsView==='raw'?'raw':'grouped';
    renderClientsDrawer();
    return;
  }
  if(b.dataset.devExits){
    const did=b.dataset.devExits;
    if(clientsExpandedDevices.has(did))clientsExpandedDevices.delete(did);
    else clientsExpandedDevices.add(did);
    renderClientsDrawer();
    return;
  }
  if(b.dataset.toggleGroup){
    const gk=b.dataset.toggleGroup;
    if(clientsExpandedGroups.has(gk))clientsExpandedGroups.delete(gk);
    else clientsExpandedGroups.add(gk);
    renderClientsDrawer();
    return;
  }
  if(b.dataset.devCopy){
    const did=b.dataset.devCopy;
    const dev=(curProfile?.devices||[]).find(d=>d.id===did);
    const sel=$(`#clientsDrawerBody select[data-dev-fmt="${CSS.escape(did)}"]`);
    const fmt=sel?.value||dev?.clientHint||'auto';
    await copyExportUrl(fmt,subId,did,dev?.name||'');
    return;
  }
  if(b.dataset.devEdit){
    const dev=(curProfile?.devices||[]).find(d=>d.id===b.dataset.devEdit);
    if(dev)openDeviceEditModal(subId,dev);
    return;
  }
  if(b.dataset.devRotate){
    const dev=(curProfile?.devices||[]).find(d=>d.id===b.dataset.devRotate);
    if(!dev)return;
    closeClientsDrawer();
    openSubConfirm(
      '轮换设备专属链接',
      `确认为「${esc(dev.name)}」生成新的专属链接？<strong>该设备旧链接将立即失效</strong>，不影响其他设备或共享总链接。`,
      '确认轮换',
      async()=>{
        subsData=await subApi('devices',{action:'rotate',subId:subId==='default'?undefined:subId,deviceId:dev.id,confirm:true});
        const {url,client}=await subApi('export-url',{subId:subId==='default'?undefined:subId,deviceId:dev.id,client:dev.clientHint||'auto'});
        clientsCreatedBanner={subId,deviceId:dev.id,name:dev.name,client:client||dev.clientHint||'auto',url};
        renderSubs();
        openClientsDrawer(subId);
        toast(`「${dev.name}」专属链接已轮换`);
      }
    );
    return;
  }
  if(b.dataset.devDel){
    const dev=(curProfile?.devices||[]).find(d=>d.id===b.dataset.devDel);
    if(!dev)return;
    closeClientsDrawer();
    openSubConfirm(
      '删除命名设备',
      `确认删除设备「${esc(dev.name)}」？删除后该设备的专属链接将立即返回 403 且不可恢复。`,
      '确认删除',
      async()=>{
        subsData=await subApi('devices',{action:'remove',subId:subId==='default'?undefined:subId,deviceId:dev.id,confirm:true});
        if(clientsCreatedBanner?.deviceId===dev.id)clientsCreatedBanner=null;
        renderSubs();
        openClientsDrawer(subId);
        toast(`已删除设备「${dev.name}」`);
      }
    );
    return;
  }
  if(b.dataset.clientAlias){
    openAliasModal(subId,[b.dataset.clientAlias],b.dataset.aliasCur||'');
    return;
  }
  if(b.dataset.groupAlias){
    const keys=b.dataset.groupAlias.split(',').filter(Boolean);
    if(keys.length)openAliasModal(subId,keys,b.dataset.aliasCur||'');
    return;
  }
  if(subBusy)return;
  if(b.dataset.devToggle){
    const did=b.dataset.devToggle;
    subBusy=true;b.disabled=true;
    try{
      subsData=await subApi('devices',{action:'toggle',subId:subId==='default'?undefined:subId,deviceId:did});
      renderSubs();
      const updated=(getProfiles().find(p=>p.id===subId)?.devices||[]).find(d=>d.id===did);
      toast(updated?.enabled?`已启用「${updated.name}」`:`已停用「${updated?.name||'设备'}」（拉取将返回 403）`);
    }catch(err){toast(err.message);}
    finally{subBusy=false;}
    return;
  }
  if(b.dataset.toggleShared){
    const nextVal=b.getAttribute('aria-checked')!=='true';
    subBusy=true;b.disabled=true;
    try{
      subsData=await subApi('clients',{action:'set_shared',subId:subId==='default'?undefined:subId,allowSharedLink:nextVal});
      renderSubs();
      toast(nextVal?'已重新开启共享总链接':'已关闭共享总链接（仅命名设备专属链接可用）');
    }catch(err){toast(err.message);}
    finally{subBusy=false;}
    return;
  }
  if(b.dataset.clientBlock||b.dataset.clientUnblock){
    const action=b.dataset.clientBlock?'block':'unblock';
    const deviceKey=b.dataset.clientBlock||b.dataset.clientUnblock;
    subBusy=true;
    b.disabled=true;
    try{
      subsData=await subApi('clients',{action,subId:subId==='default'?undefined:subId,deviceKey});
      renderSubs();
      toast(action==='block'?'已拦截该下游设备（拉取将返回 403）':'已解除该下游设备拦截');
    }catch(err){toast(err.message);}
    finally{subBusy=false;}
  }
};
$('#clientsClearBtn').onclick=()=>{
  const cur=getProfiles().find(x=>x.id===clientsSubId)||activeProfile();
  if(!cur)return;
  const sid=cur.id;
  const sname=cur.name;
  closeClientsDrawer();
  openSubConfirm(
    '清空下游设备记录',
    `确认清空「${esc(sname)}」的下游设备统计与拉取记录？`,
    '确认清空',
    async()=>{
      const keepBlocked=!!$('#subClearKeepBlocked')?.checked;
      subsData=await subApi('clients',{action:'clear',subId:sid==='default'?undefined:sid,keepBlocked});
      renderSubs();toast(keepBlocked?'已清空拉取记录（保留手动拦截名单）':'已清空全部下游设备记录');
    },
    '<label class="sub-confirm-check"><input type="checkbox" id="subClearKeepBlocked">保留手动拦截黑名单</label>'
  );
};
$('#clientsRotateBtn').onclick=()=>{
  const sid=clientsSubId||activeProfile()?.id;
  closeClientsDrawer();
  promptRotateToken(sid);
};
$('#subSyncAll').onclick=async()=>{
  if(subBusy)return;
  const btn=$('#subSyncAll');btn.disabled=true;btn.textContent='同步中…';subBusy=true;
  try{
    const res=await subApi('upstreams',{action:'sync'});
    subsData=res;renderSubs();
    const okCount=(res.sync||[]).filter(x=>x.ok).length;
    const total=(res.sync||[]).length;
    toast(total?`同步完成：${okCount}/${total} 个上游源成功`:'暂无已启用的上游订阅源');
  }catch(e){toast('同步失败：'+e.message);}
  finally{subBusy=false;btn.disabled=false;btn.textContent='全部同步';}
};

$('#subNodesList').onclick=async e=>{
  const b=e.target.closest('button');
  if(!b||!subsData)return;
  if(b.hasAttribute('data-sub-empty-add'))return openNodeModal();
  if(b.hasAttribute('data-sub-empty-import'))return openQuickImportModal();
  if(b.dataset.nodeEdit){
    const n=subsData.nodes.find(x=>x.id===b.dataset.nodeEdit);
    if(n)openNodeModal(n);
  }else if(b.dataset.nodeDel){
    const n=subsData.nodes.find(x=>x.id===b.dataset.nodeDel);
    if(n)openSubConfirm('删除自建节点',`确认删除节点「${esc(n.name)}」？将立即从导出订阅中移除。`,'确认删除',async()=>{
      subsData=await subApi('nodes',{action:'remove',id:n.id,confirm:true});
      renderSubs();toast('节点已删除');
    });
  }else if(b.dataset.nodeToggle){
    if(subBusy)return;
    subBusy=true;
    try{
      subsData=await subApi('nodes',{action:'toggle',id:b.dataset.nodeToggle});
      renderSubs();
    }catch(err){toast(err.message);}
    finally{subBusy=false;}
  }else if(b.dataset.nodeMove){
    const ids=subsData.nodes.map(x=>x.id);
    const i=ids.indexOf(b.dataset.id);
    const j=b.dataset.nodeMove==='up'?i-1:i+1;
    if(i>=0&&j>=0&&j<ids.length){
      [ids[i],ids[j]]=[ids[j],ids[i]];
      reorderNodes(ids);
    }
  }
};

// HTML5 Drag & Drop Reorder
$('#subNodesList').addEventListener('dragstart',e=>{
  const card=e.target.closest('.sub-row');
  if(!card)return;
  dragNodeId=card.dataset.nodeId;
  card.classList.add('dragging');
  e.dataTransfer.effectAllowed='move';
});
$('#subNodesList').addEventListener('dragover',e=>{
  const card=e.target.closest('.sub-row');
  if(!card||!dragNodeId||card.dataset.nodeId===dragNodeId)return;
  e.preventDefault();
  card.classList.add('drag-over');
});
$('#subNodesList').addEventListener('dragleave',e=>{
  e.target.closest('.sub-row')?.classList.remove('drag-over');
});
$('#subNodesList').addEventListener('drop',e=>{
  const card=e.target.closest('.sub-row');
  if(!card||!dragNodeId||!subsData)return;
  e.preventDefault();
  card.classList.remove('drag-over');
  const targetId=card.dataset.nodeId;
  if(targetId===dragNodeId)return;
  const ids=subsData.nodes.map(x=>x.id);
  const from=ids.indexOf(dragNodeId),to=ids.indexOf(targetId);
  if(from<0||to<0)return;
  ids.splice(from,1);
  ids.splice(to,0,dragNodeId);
  dragNodeId=null;
  reorderNodes(ids);
});
$('#subNodesList').addEventListener('dragend',()=>{
  dragNodeId=null;
  document.querySelectorAll('.sub-row.dragging,.sub-row.drag-over').forEach(el=>el.classList.remove('dragging','drag-over'));
});

$('#subUpstreamsList').onclick=async e=>{
  const b=e.target.closest('button');
  if(!b||!subsData)return;
  if(b.hasAttribute('data-sub-empty-up'))return openUpstreamModal();
  if(b.dataset.upEdit){
    const u=subsData.upstreams.find(x=>x.id===b.dataset.upEdit);
    if(u)openUpstreamModal(u);
  }else if(b.dataset.upDel){
    const u=subsData.upstreams.find(x=>x.id===b.dataset.upDel);
    if(u)openSubConfirm('删除上游订阅',`确认删除上游订阅「${esc(u.name)}」及其缓存节点？`,'确认删除',async()=>{
      subsData=await subApi('upstreams',{action:'remove',id:u.id,confirm:true});
      renderSubs();toast('上游订阅已删除');
    });
  }else if(b.dataset.upToggle){
    if(subBusy)return;
    subBusy=true;
    try{
      subsData=await subApi('upstreams',{action:'toggle',id:b.dataset.upToggle});
      renderSubs();
    }catch(err){toast(err.message);}
    finally{subBusy=false;}
  }else if(b.dataset.upSync){
    if(subBusy)return;
    subBusy=true;b.disabled=true;b.textContent='同步中…';
    try{
      const res=await subApi('upstreams',{action:'sync',id:b.dataset.upSync});
      subsData=res;renderSubs();
      const item=(res.sync||[])[0];
      toast(item?.ok?`同步成功：获取 ${item.nodeCount} 个节点`:(item?.error||'同步失败，已保留缓存'));
    }catch(err){toast('同步失败：'+err.message);}
    finally{subBusy=false;b.disabled=false;b.textContent='立即同步';}
  }
};

$('#subProfileBar').onclick=e=>{
  const b=e.target.closest('button');
  if(!b||!subsData)return;
  if(b.dataset.profSelect){
    activeSubId=b.dataset.profSelect;
    tplDirty=false;
    renderSubs();
  }
};

$('#subExportBox').onclick=async e=>{
  const b=e.target.closest('button');
  if(!b)return;
  if(b.dataset.copySub)copyExportUrl(b.dataset.copySub,b.dataset.subId);
  else if(b.dataset.openClients)openClientsDrawer(b.dataset.openClients);
  else if(b.hasAttribute('data-open-tpl'))openTplDrawer();
  else if(b.dataset.profEdit){
    const p=getProfiles().find(x=>x.id===b.dataset.profEdit);
    if(p)openProfileModal(p);
  }else if(b.dataset.profToggle){
    if(subBusy)return;
    subBusy=true;
    try{
      subsData=await subApi('profiles',{action:'toggle',id:b.dataset.profToggle});
      renderSubs();
    }catch(err){toast(err.message);}
    finally{subBusy=false;}
  }else if(b.id==='subRotateToken'){
    promptRotateToken(b.dataset.subId);
  }
};

$('#subTemplateInput').addEventListener('input',()=>{
  tplDirty=true;
  clearTimeout(tplTimer);
  tplTimer=setTimeout(validateTemplateNow,400);
});
$('#subTplValidate').onclick=async()=>{
  const ok=await validateTemplateNow();
  toast(ok?'YAML 模板语法校验通过':'YAML 模板存在语法错误，请检查');
};
$('#subTplSave').onclick=async()=>{
  if(subBusy)return;
  const ok=await validateTemplateNow();
  if(!ok)return toast('请先修复 YAML 模板语法错误');
  const cur=activeProfile();
  const payload={template:$('#subTemplateInput').value};
  if(cur&&!cur.useGlobalTemplate)payload.subId=cur.id;
  subBusy=true;
  try{
    subsData=await subApi('settings',payload);
    tplDirty=false;renderSubs();toast('YAML 模板已保存并重建导出快照');
  }catch(e){toast('保存失败：'+e.message);}
  finally{subBusy=false;}
};
$('#subTplReset').onclick=()=>{
  const cur=activeProfile();
  const isCustom=cur&&!cur.useGlobalTemplate;
  closeTplDrawer();
  openSubConfirm(
    isCustom?'切回全局默认模板':'恢复默认 YAML 模板',
    isCustom?`确认让「${esc(cur.name)}」改用全局默认 Clash / Mihomo 模板？`:'确认将 Clash / Mihomo 全局模板恢复为内置默认模板（含 ipv6、DNS、Auto-Failover 与内网直连规则）？',
    isCustom?'切回全局模板':'恢复默认',
    async()=>{
      const payload=isCustom?{resetTemplate:true,subId:cur.id}:{resetTemplate:true};
      subsData=await subApi('settings',payload);
      tplDirty=false;renderSubs();toast(isCustom?'已切回全局默认模板':'已恢复默认 YAML 模板');
    }
  );
};
/* ==========================================================================
   Passkey (WebAuthn) + TOTP 2FA + Pure Local Offline SVG QR Code Generator
   ========================================================================== */
let authMeta={passkeyEnabled:false,passwordEnabled:true,totpEnabled:false};
let authData=null,authBusy=false,pendingTotpChallenge='',totpRecoveryMode=false,pendingRecoveryNotice=null;

function b64uToBytes(str){
  const s=String(str||'').replace(/-/g,'+').replace(/_/g,'/');
  const pad=s.length%4?'='.repeat(4-s.length%4):'';
  const bin=atob(s+pad);
  const out=new Uint8Array(bin.length);
  for(let i=0;i<bin.length;i++)out[i]=bin.charCodeAt(i);
  return out;
}

function bytesToB64u(buf){
  const bytes=buf instanceof Uint8Array?buf:new Uint8Array(buf);
  let bin='';
  for(let i=0;i<bytes.length;i++)bin+=String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}

// Pure local ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level M, Versions 1..10)
const QR_SPEC=[
  null,
  [10,1,16,0,0,[]],
  [16,1,28,0,0,[6,18]],
  [26,1,44,0,0,[6,22]],
  [18,2,32,0,0,[6,26]],
  [24,2,43,0,0,[6,30]],
  [16,4,27,0,0,[6,34]],
  [18,4,31,0,0,[6,22,38]],
  [22,2,38,2,39,[6,24,42]],
  [22,3,36,2,37,[6,26,46]],
  [26,4,43,1,44,[6,28,50]],
];

function qrGfMul(a,b){
  let r=0;
  for(let i=0;i<8;i++){
    if(b&1)r^=a;
    const hi=a&0x80;
    a=(a<<1)&0xff;
    if(hi)a^=0x1d;
    b>>>=1;
  }
  return r;
}

function qrRsGenPoly(deg){
  let poly=[1];
  let root=1;
  for(let i=0;i<deg;i++){
    const next=new Array(poly.length+1).fill(0);
    for(let j=0;j<poly.length;j++){
      next[j]^=poly[j];
      next[j+1]^=qrGfMul(poly[j],root);
    }
    poly=next;
    root=qrGfMul(root,2);
  }
  return poly;
}

function qrRsEcBytes(data,ecLen){
  const gen=qrRsGenPoly(ecLen);
  const rem=new Array(ecLen).fill(0);
  for(const b of data){
    const factor=b^rem[0];
    rem.shift();
    rem.push(0);
    for(let j=0;j<ecLen;j++)rem[j]^=qrGfMul(gen[j+1],factor);
  }
  return rem;
}

function qrEncodeMatrix(text){
  const payload=new TextEncoder().encode(text);
  let ver=0;
  for(let v=1;v<QR_SPEC.length;v++){
    const [,g1b,g1d,g2b,g2d]=QR_SPEC[v];
    const totalData=g1b*g1d+g2b*g2d;
    const countBits=v<=9?8:16;
    if(4+countBits+payload.length*8<=totalData*8){ver=v;break;}
  }
  if(!ver)return null;
  const [ecLen,g1b,g1d,g2b,g2d,alignPos]=QR_SPEC[ver];
  const totalData=g1b*g1d+g2b*g2d;
  const bits=[];
  const pushBits=(val,len)=>{for(let i=len-1;i>=0;i--)bits.push((val>>>i)&1);};
  pushBits(0b0100,4);
  pushBits(payload.length,ver<=9?8:16);
  for(const b of payload)pushBits(b,8);
  const capBits=totalData*8;
  pushBits(0,Math.min(4,capBits-bits.length));
  while(bits.length%8)bits.push(0);
  const dataCW=[];
  for(let i=0;i<bits.length;i+=8){
    let b=0;
    for(let j=0;j<8;j++)b=(b<<1)|bits[i+j];
    dataCW.push(b);
  }
  let padToggle=0;
  while(dataCW.length<totalData){
    dataCW.push(padToggle?0x11:0xec);
    padToggle^=1;
  }
  const blocks=[];
  let off=0;
  for(let i=0;i<g1b;i++){const d=dataCW.slice(off,off+g1d);off+=g1d;blocks.push([d,qrRsEcBytes(d,ecLen)]);}
  for(let i=0;i<g2b;i++){const d=dataCW.slice(off,off+g2d);off+=g2d;blocks.push([d,qrRsEcBytes(d,ecLen)]);}
  const codewords=[];
  const maxD=Math.max(g1d,g2d);
  for(let i=0;i<maxD;i++)for(const [d] of blocks)if(i<d.length)codewords.push(d[i]);
  for(let i=0;i<ecLen;i++)for(const [,e] of blocks)codewords.push(e[i]);

  const size=ver*4+17;
  const mod=Array.from({length:size},()=>new Int8Array(size));
  const fn=Array.from({length:size},()=>new Uint8Array(size));
  const setFn=(r,c,v)=>{if(r>=0&&r<size&&c>=0&&c<size){mod[r][c]=v?1:0;fn[r][c]=1;}};
  const drawFinder=(tr,tc)=>{
    for(let dr=-1;dr<=7;dr++)for(let dc=-1;dc<=7;dc++){
      const r=tr+dr,c=tc+dc;
      if(r<0||r>=size||c<0||c>=size)continue;
      const on=(dr>=0&&dr<=6&&dc>=0&&dc<=6)&&(dr===0||dr===6||dc===0||dc===6||(dr>=2&&dr<=4&&dc>=2&&dc<=4));
      setFn(r,c,on);
    }
  };
  drawFinder(0,0);drawFinder(0,size-7);drawFinder(size-7,0);
  for(let i=8;i<size-8;i++){setFn(6,i,i%2===0);setFn(i,6,i%2===0);}
  for(const r of alignPos)for(const c of alignPos){
    if((r===6&&c===6)||(r===6&&c===size-7)||(r===size-7&&c===6))continue;
    for(let dr=-2;dr<=2;dr++)for(let dc=-2;dc<=2;dc++){
      setFn(r+dr,c+dc,Math.max(Math.abs(dr),Math.abs(dc))!==1);
    }
  }
  // Reserve format info areas & dark module
  for(let i=0;i<=8;i++){
    if(i!==6){setFn(8,i,0);setFn(i,8,0);}
    if(i<8){setFn(8,size-1-i,0);setFn(size-1-i,8,0);}
  }
  setFn(size-8,8,1);
  // Version info for v >= 7 (BCH 18,6)
  if(ver>=7){
    let rem=ver;
    for(let i=0;i<12;i++)rem=(rem<<1)^((rem>>>11)*0x1f25);
    const vbits=(ver<<12)|rem;
    for(let i=0;i<18;i++){
      const bit=(vbits>>>i)&1;
      const a=size-11+(i%3),b=Math.floor(i/3);
      setFn(a,b,bit);setFn(b,a,bit);
    }
  }
  // Place data bits in zigzag columns
  let bitIdx=0;
  const totalBits=codewords.length*8;
  for(let right=size-1;right>=1;right-=2){
    if(right===6)right=5;
    const upward=((right+1)&2)===0;
    for(let step=0;step<size;step++){
      const r=upward?(size-1-step):step;
      for(let j=0;j<2;j++){
        const c=right-j;
        if(!fn[r][c]){
          const dark=bitIdx<totalBits?((codewords[bitIdx>>>3]>>>(7-(bitIdx&7)))&1):0;
          mod[r][c]=dark;
          bitIdx++;
        }
      }
    }
  }
  const maskCond=(m,r,c)=>{
    switch(m){
      case 0:return (r+c)%2===0;
      case 1:return r%2===0;
      case 2:return c%3===0;
      case 3:return (r+c)%3===0;
      case 4:return (Math.floor(r/2)+Math.floor(c/3))%2===0;
      case 5:return ((r*c)%2+(r*c)%3)===0;
      case 6:return (((r*c)%2+(r*c)%3)%2)===0;
      default:return (((r+c)%2+(r*c)%3)%2)===0;
    }
  };
  const writeFormat=(grid,mask)=>{
    const data=(0b00<<3)|mask; // ECC-M = 00
    let rem=data;
    for(let i=0;i<10;i++)rem=(rem<<1)^((rem>>>9)*0x537);
    const fbits=((data<<10)|rem)^0x5412;
    for(let i=0;i<=5;i++)grid[8][i]=(fbits>>>(14-i))&1;
    grid[8][7]=(fbits>>>8)&1;
    grid[8][8]=(fbits>>>7)&1;
    grid[7][8]=(fbits>>>6)&1;
    for(let i=9;i<15;i++)grid[14-i][8]=(fbits>>>(14-i))&1;
    for(let i=0;i<8;i++)grid[8][size-1-i]=(fbits>>>i)&1;
    for(let i=8;i<15;i++)grid[size-15+i][8]=(fbits>>>i)&1;
    grid[size-8][8]=1;
  };
  const scoreGrid=grid=>{
    let pen=0,dark=0;
    for(let r=0;r<size;r++){
      let run=1;
      for(let c=0;c<size;c++){
        if(grid[r][c])dark++;
        if(c>0){
          if(grid[r][c]===grid[r][c-1])run++;
          else{if(run>=5)pen+=run-2;run=1;}
        }
      }
      if(run>=5)pen+=run-2;
    }
    for(let c=0;c<size;c++){
      let run=1;
      for(let r=1;r<size;r++){
        if(grid[r][c]===grid[r-1][c])run++;
        else{if(run>=5)pen+=run-2;run=1;}
      }
      if(run>=5)pen+=run-2;
    }
    for(let r=0;r<size-1;r++)for(let c=0;c<size-1;c++){
      const v=grid[r][c];
      if(v===grid[r][c+1]&&v===grid[r+1][c]&&v===grid[r+1][c+1])pen+=3;
    }
    const bal=Math.abs(dark*20-size*size*10);
    pen+=Math.floor(bal/(size*size))*10;
    return pen;
  };
  let best=null,bestScore=1e9;
  for(let m=0;m<8;m++){
    const g=mod.map((row,r)=>row.map((v,c)=>fn[r][c]?v:(maskCond(m,r,c)?v^1:v)));
    writeFormat(g,m);
    const sc=scoreGrid(g);
    if(sc<bestScore){bestScore=sc;best=g;}
  }
  return best;
}

function qrSvgHTML(text){
  const grid=qrEncodeMatrix(text);
  if(!grid)return '<div class="auth-qr-fallback">无法生成二维码，请直接复制下方密钥</div>';
  const q=4,n=grid.length,dim=n+q*2;
  let path='';
  for(let r=0;r<n;r++){
    for(let c=0;c<n;c++){
      if(grid[r][c])path+=`M${c+q} ${r+q}h1v1h-1z`;
    }
  }
  return `<svg class="auth-qr-svg" viewBox="0 0 ${dim} ${dim}" role="img" aria-label="TOTP 验证器二维码" shape-rendering="crispEdges"><rect width="${dim}" height="${dim}" fill="#ffffff"/><path d="${path}" fill="#111111"/></svg>`;
}

function resetAuthUI(){
  authData=null;pendingTotpChallenge='';totpRecoveryMode=false;
  if($('#authSecurityBody'))$('#authSecurityBody').replaceChildren();
  if($('#authSummaryBadges'))$('#authSummaryBadges').replaceChildren();
  if($('#totpCode'))$('#totpCode').value='';
  if($('#totpError')){$('#totpError').textContent='';$('#totpError').hidden=true;}
}

function applyLoginAuthMeta(){
  const loginForm=$('#login');
  const pwGroup=$('#loginPasswordGroup'),pkBox=$('#loginPasskeyBox');
  const pkDiv=$('#loginPasskeyDivider'),pkBtn=$('#passkeyLoginBtn'),pkNote=$('#loginPasskeyOnlyNote');
  const pkProviders=$('#loginPasskeyProviders'),pill=$('#loginStatusPill'),pillText=$('#loginStatusPillText');
  if(!pwGroup||!pkBox)return;
  const showPk=!!authMeta.passkeyEnabled;
  const showPw=authMeta.passwordEnabled!==false||!showPk;
  const pkOnly=showPk&&!showPw;
  pwGroup.hidden=!showPw;
  pkBox.hidden=!showPk;
  if(pkDiv)pkDiv.hidden=!showPw;
  if(pkNote)pkNote.hidden=showPw;
  if(pkProviders)pkProviders.hidden=!pkOnly;
  if(loginForm)loginForm.classList.toggle('is-passkey-only',pkOnly);
  if(pkBtn){
    pkBtn.classList.toggle('is-primary',pkOnly);
    const lbl=pkBtn.querySelector('.login-pk-label');
    if(lbl&&!pkBtn.classList.contains('is-loading')){
      lbl.textContent=pkOnly?'使用通行密钥登录':'使用通行密钥免密登录';
    }
  }
  if(pill)pill.classList.toggle('is-passkey',showPk);
  if(pillText)pillText.textContent=showPk?'PASSKEY PROTECTED':'ENCRYPTED VAULT';
}

async function loadAuthMeta(){
  try{
    const r=await fetch('/gate/auth/meta',{cache:'no-store',signal:AbortSignal.timeout(META_TIMEOUT_MS)});
    if(r.ok){
      const m=await r.json();
      if(m&&typeof m==='object'){
        authMeta={
          passkeyEnabled:!!m.passkeyEnabled,
          passwordEnabled:m.passwordEnabled!==false,
          totpEnabled:!!m.totpEnabled,
        };
      }
    }
  }catch{}
  applyLoginAuthMeta();
}

function syncTotpFormMode(){
  const input=$('#totpCode'),prompt=$('#totpPrompt'),toggle=$('#totpToggleMode');
  if(!input)return;
  if(totpRecoveryMode){
    input.value='';
    input.inputMode='text';
    input.autocomplete='off';
    input.placeholder='例如 ABCDE-FGHIJ';
    if(prompt)prompt.textContent='请输入 10 位一次性恢复码（使用后立即失效）';
    if(toggle)toggle.textContent='改用 6 位动态码';
  }else{
    input.value='';
    input.inputMode='numeric';
    input.autocomplete='one-time-code';
    input.placeholder='输入 6 位动态码';
    if(prompt)prompt.textContent='请输入验证器中的 6 位动态码';
    if(toggle)toggle.textContent='改用一次性恢复码';
  }
  input.focus();
}

function showTotpStep(challenge){
  pendingTotpChallenge=challenge;
  totpRecoveryMode=false;
  $('#login').hidden=true;
  $('#totpForm').hidden=false;
  $('#totpError').hidden=true;
  syncTotpFormMode();
}

async function startPasskeyLogin(){
  const btn=$('#passkeyLoginBtn');
  if(!btn||btn.disabled)return;
  const lbl=btn.querySelector('.login-pk-label');
  const origLabel=lbl?.textContent||'使用通行密钥登录';
  $('#error').hidden=true;
  if(!window.PublicKeyCredential||!navigator.credentials?.get){
    $('#error').textContent='当前浏览器或连接环境不支持通行密钥（需 HTTPS 或 localhost）';
    $('#error').hidden=false;
    return;
  }
  cancelPendingPoll();
  btn.disabled=true;btn.classList.add('is-loading');
  if(lbl)lbl.textContent='正在验证通行密钥…';
  try{
    const optRes=await fetch('/gate/auth/passkey/login/options',{method:'POST',cache:'no-store',signal:AbortSignal.timeout(REQ_TIMEOUT_MS)});
    const opts=await optRes.json().catch(()=>({}));
    if(!optRes.ok){
      const msg=opts.error||(optRes.status===403?'请求被网关或服务端拒绝 (HTTP 403)，请刷新页面后重试':optRes.status>=500?`服务或隧道暂时不可用 (HTTP ${optRes.status})，请稍后重试`:'无法获取通行密钥登录挑战');
      throw Error(msg);
    }
    const pubKey={
      challenge:b64uToBytes(opts.challenge),
      rpId:opts.rpId,
      timeout:opts.timeout||120000,
      userVerification:opts.userVerification||'preferred',
      allowCredentials:(opts.allowCredentials||[]).map(c=>({
        type:c.type||'public-key',
        id:b64uToBytes(c.id),
        ...(c.transports?.length?{transports:c.transports}:{}),
      })),
    };
    let cred;
    try{
      cred=await navigator.credentials.get({publicKey:pubKey});
    }catch(werr){
      if(werr?.name==='AbortError'||werr?.name==='NotAllowedError')throw Error('已取消通行密钥验证');
      throw Error(werr?.message||'通行密钥验证失败');
    }
    if(!cred)throw Error('未返回通行密钥凭据');
    const payload={
      id:cred.id,
      rawId:bytesToB64u(cred.rawId),
      type:cred.type,
      response:{
        clientDataJSON:bytesToB64u(cred.response.clientDataJSON),
        authenticatorData:bytesToB64u(cred.response.authenticatorData),
        signature:bytesToB64u(cred.response.signature),
        userHandle:cred.response.userHandle?bytesToB64u(cred.response.userHandle):null,
      },
    };
    const verRes=await fetch('/gate/auth/passkey/login/verify',{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify(payload),
      cache:'no-store',
      signal:AbortSignal.timeout(REQ_TIMEOUT_MS),
    });
    const verBody=await verRes.json().catch(()=>({}));
    if(!verRes.ok){
      const msg=verRes.status===429?'尝试过多，请稍后再试':(verBody.error||(verRes.status===403?'请求被网关或服务端拒绝 (HTTP 403)，请刷新页面后重试':verRes.status>=500?`服务或隧道暂时不可用 (HTTP ${verRes.status})，请稍后重试`:'通行密钥验证失败'));
      throw Error(msg);
    }
    await finishLoginPoll();
  }catch(err){
    $('#error').textContent=isTimeoutErr(err)||err instanceof TypeError?describeNetError(err):(err?.message||'通行密钥登录失败');
    $('#error').hidden=false;
  }finally{
    btn.disabled=false;btn.classList.remove('is-loading');
    if(lbl)lbl.textContent=origLabel;
    applyLoginAuthMeta();
  }
}

async function authApi(path,body){
  const opts=body!==undefined
    ?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}
    :{};
  let r;
  try{
    r=await fetch('/gate/auth'+(path?'/'+path:''),{...opts,cache:'no-store',signal:AbortSignal.timeout(REQ_TIMEOUT_MS)});
  }catch(err){
    throw Error(describeNetError(err));
  }
  if(r.status===401){login('登录已过期');throw Error('登录已过期');}
  const json=await r.json().catch(()=>({}));
  if(!r.ok)throw Error(json.error||(r.status===429?'尝试过多，请稍后再试':r.status>=500?`服务暂时不可用 (HTTP ${r.status})`:'操作失败，请稍后重试'));
  return json;
}

async function loadAuthSettings(){
  if(!data||data.readOnly)return;
  try{
    const res=await authApi('');
    if(!data||data.readOnly)return;
    authData=res;
    renderAuthSecurity();
    if(pendingRecoveryNotice!=null){
      toast(`已使用一次性恢复码登录，剩余 ${pendingRecoveryNotice} 个恢复码`);
      pendingRecoveryNotice=null;
    }
  }catch(e){
    const box=$('#authSecurityBody');
    if(box&&data&&!data.readOnly){
      box.innerHTML=`<p class="sub-muted">无法读取认证配置：${esc(e.message)}</p>`;
    }
  }
}

function fmtAuthDate(ts){
  if(!ts)return '尚未使用';
  const d=new Date(ts*1000);
  const pad=n=>String(n).padStart(2,'0');
  return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function renderAuthSecurity(){
  const card=$('#authSecurityCard'),body=$('#authSecurityBody'),badges=$('#authSummaryBadges');
  if(!card||!body||!data||data.readOnly)return;
  card.hidden=false;
  if(!authData){
    body.innerHTML='<p class="sub-muted">正在加载安全认证状态…</p>';
    return;
  }
  const pks=authData.passkeys||[];
  const totp=authData.totp||{enabled:false,enabledAt:null,recoveryRemaining:0};
  const policy=authData.policy||{passwordDisabled:false,canDisablePassword:false};
  if(badges){
    badges.innerHTML=`
      <span class="sub-status ${pks.length?'ok':''}"><span class="sub-dot ${pks.length?'ok':'muted'}"></span>${pks.length?`Passkey · ${pks.length} 把`:'Passkey 未启用'}</span>
      <span class="sub-status ${totp.enabled?'ok':''}"><span class="sub-dot ${totp.enabled?'ok':'muted'}"></span>${totp.enabled?'TOTP 2FA 已开启':'TOTP 2FA 未开启'}</span>`;
  }
  const pkRows=pks.length
    ?`<ul class="auth-pk-list">${pks.map(pk=>`
      <li class="auth-pk-row">
        <div class="auth-pk-info">
          <div class="auth-pk-name-line">
            <strong>${esc(pk.name)}</strong>
            <span class="auth-alg-badge">${esc(pk.algLabel||'ES256')}</span>
          </div>
          <div class="auth-pk-meta">创建于 ${esc(fmtAuthDate(pk.createdAt))} · 最近使用 ${esc(fmtAuthDate(pk.lastUsedAt))}</div>
        </div>
        <button type="button" class="sub-btn-text danger auth-pk-del" data-pk-remove="${esc(pk.id)}">删除</button>
      </li>`).join('')}</ul>`
    :'<div class="auth-empty">暂未注册通行密钥。注册后可在登录页直接拉起 Bitwarden / 钥匙串一键免密登录。</div>';

  const totpBody=totp.enabled
    ?`<div class="auth-totp-active">
        <div class="auth-kv"><span>开启时间</span><strong>${esc(fmtAuthDate(totp.enabledAt))}</strong></div>
        <div class="auth-kv"><span>剩余一次性恢复码</span><strong>${totp.recoveryRemaining} / 8</strong></div>
      </div>
      <div class="auth-panel-actions">
        <button type="button" id="authDisableTotp" class="sub-btn-ghost danger">关闭验证器 2FA</button>
      </div>`
    :`<div class="auth-empty">密码登录时追加 6 位动态验证码（RFC 6238），本地离线生成二维码，兼容 Bitwarden 内置验证器与各类 TOTP 应用。</div>
      <div class="auth-panel-actions">
        <button type="button" id="authEnableTotp" class="sub-btn-primary">开启验证器 2FA</button>
      </div>`;

  body.innerHTML=`
    <div class="auth-panel">
      <div class="auth-panel-head">
        <div>
          <h3>通行密钥 (Passkey)</h3>
          <p class="sub-muted">Bitwarden Passkey · Apple 钥匙串 · 1Password · YubiKey</p>
        </div>
        <button type="button" id="authAddPasskey" class="sub-btn-primary">＋ 注册通行密钥</button>
      </div>
      ${pkRows}
      <div class="auth-policy-row">
        <div class="auth-policy-copy">
          <strong>仅允许通行密钥登录</strong>
          <p class="sub-muted">${policy.canDisablePassword?'关闭密码入口，仅通过已注册通行密钥进入控制台':'请先至少注册 1 把通行密钥后再启用'}</p>
        </div>
        <div id="authPasswordPolicy" class="sub-seg" role="radiogroup" aria-label="密码登录策略">
          <button type="button" role="radio" data-pw-disabled="false" aria-checked="${String(!policy.passwordDisabled)}">允许密码</button>
          <button type="button" role="radio" data-pw-disabled="true" aria-checked="${String(policy.passwordDisabled)}" ${policy.canDisablePassword?'':'disabled'}>仅 Passkey</button>
        </div>
      </div>
    </div>
    <div class="auth-panel">
      <div class="auth-panel-head">
        <div>
          <h3>验证器 2FA (TOTP)</h3>
          <p class="sub-muted">6 位动态码 · SHA-1 · 30 秒周期 · 一次性恢复码</p>
        </div>
        <span class="sub-status ${totp.enabled?'ok':''}"><span class="sub-dot ${totp.enabled?'ok':'muted'}"></span>${totp.enabled?'已保护':'未开启'}</span>
      </div>
      ${totpBody}
    </div>`;
}

function openPasskeyRegisterModal(){
  const count=(authData?.passkeys||[]).length;
  openDialog('sub-modal','注册通行密钥 (Passkey)',`<form id="authForm" data-auth-mode="pk-register" autocomplete="off">
    <div class="sub-fields">
      <label>密钥备注名称
        <input name="name" maxlength="48" placeholder="例如 Bitwarden · MacBook / iCloud 钥匙串" value="${esc('通行密钥 #'+(count+1))}">
        <span class="sub-field-note">点击「开始注册」后将拉起浏览器或 Bitwarden 通行密钥保存弹窗，服务端仅保存公钥。</span>
      </label>
    </div>
    <p id="notice" role="alert" hidden></p>
    <div class="sub-modal-actions">
      <div class="sub-modal-right">
        <button type="button" class="sub-btn-ghost" data-cancel>取消</button>
        <button type="submit" id="authSaveBtn" class="sub-btn-primary">开始注册</button>
      </div>
    </div>
  </form>`);
}

async function openTotpSetupModal(){
  if(authBusy)return;
  authBusy=true;
  try{
    const setup=await authApi('totp/setup',{});
    const grouped=String(setup.secret||'').replace(/(.{4})/g,'$1 ').trim();
    openDialog('sub-modal','开启验证器 2FA (TOTP)',`<form id="authForm" data-auth-mode="totp-confirm" autocomplete="off">
      <div class="sub-fields">
        <div class="auth-qr-stage">
          <div class="auth-qr-box">${qrSvgHTML(setup.otpauthUri)}</div>
          <div class="auth-qr-meta">
            <p class="sub-muted">使用 Bitwarden 内置验证器或其他 TOTP 应用扫描左侧离线二维码，或直接复制下方 Base32 密钥粘贴到「验证器密钥」字段。</p>
            <div class="auth-secret-row">
              <code class="auth-secret-code">${esc(grouped)}</code>
              <button type="button" id="authCopyTotpSecret" class="sub-btn-ghost" data-copy-val="${esc(setup.secret)}">复制密钥</button>
            </div>
          </div>
        </div>
        <label>输入验证器显示的 6 位动态码以激活
          <input name="code" inputmode="numeric" autocomplete="one-time-code" required maxlength="10" placeholder="000000">
        </label>
      </div>
      <p id="notice" role="alert" hidden></p>
      <div class="sub-modal-actions">
        <div class="sub-modal-right">
          <button type="button" class="sub-btn-ghost" data-cancel>取消</button>
          <button type="submit" id="authSaveBtn" class="sub-btn-primary">验证并激活</button>
        </div>
      </div>
    </form>`);
  }catch(e){toast(e.message);}
  finally{authBusy=false;}
}

function openRecoveryCodesModal(codes){
  const text=(codes||[]).join('\n');
  openDialog('sub-modal','保存一次性恢复码',`<div class="sub-fields">
    <p>验证器 2FA 已激活。以下 <strong>${codes.length} 个一次性恢复码</strong> 仅展示这一次，服务端仅保留加盐哈希，请立即妥善保存至 Bitwarden 或离线介质：</p>
    <div class="auth-recovery-grid">${codes.map(c=>`<code>${esc(c)}</code>`).join('')}</div>
    <p class="sub-field-note">若遗失验证器设备，可使用任意一个恢复码完成登录（每个仅有效一次）。</p>
  </div>
  <div class="sub-modal-actions">
    <button type="button" id="authCopyRecovery" class="sub-btn-ghost" data-copy-val="${esc(text)}">复制全部恢复码</button>
    <div class="sub-modal-right">
      <button type="button" data-done class="sub-btn-primary">我已妥善保存</button>
    </div>
  </div>`);
}

function openTotpDisableModal(){
  openDialog('sub-modal','关闭验证器 2FA',`<form id="authForm" data-auth-mode="totp-disable" autocomplete="off">
    <div class="sub-fields">
      <p class="sub-muted">为防止误操作，请验证当前访问密码 <strong>或</strong> 输入当前 6 位动态码 / 恢复码（二选一即可）：</p>
      <label>当前访问密码（可选）
        <input type="password" name="password" autocomplete="current-password" maxlength="128" placeholder="输入访问密码">
      </label>
      <label>或 6 位动态码 / 恢复码（可选）
        <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="16" placeholder="000000">
      </label>
    </div>
    <p id="notice" role="alert" hidden></p>
    <div class="sub-modal-actions">
      <div class="sub-modal-right">
        <button type="button" class="sub-btn-ghost" data-cancel>取消</button>
        <button type="submit" id="authSaveBtn" class="danger">确认关闭 2FA</button>
      </div>
    </div>
  </form>`);
}

async function copyAuthText(text,okMsg){
  if(!text)return;
  if(navigator.clipboard?.writeText){
    try{
      await navigator.clipboard.writeText(text);
      toast(okMsg);
      return;
    }catch{}
  }
  toast('浏览器未授予剪贴板权限，请手动选中复制');
}

async function submitAuthForm(e){
  if(authBusy)return;
  const f=e.target,mode=f.dataset.authMode,fd=new FormData(f);
  const btn=$('#authSaveBtn');
  authBusy=true;
  if(btn)btn.disabled=true;
  if($('#notice'))$('#notice').hidden=true;
  try{
    if(mode==='pk-register'){
      if(!window.PublicKeyCredential||!navigator.credentials?.create){
        throw Error('当前浏览器或连接环境不支持通行密钥注册（需 HTTPS 或 localhost）');
      }
      const name=String(fd.get('name')||'').trim();
      const opts=await authApi('passkey/register/options',{});
      const pubKey={
        challenge:b64uToBytes(opts.challenge),
        rp:opts.rp,
        user:{...opts.user,id:b64uToBytes(opts.user.id)},
        pubKeyCredParams:opts.pubKeyCredParams,
        timeout:opts.timeout||120000,
        attestation:opts.attestation||'none',
        authenticatorSelection:opts.authenticatorSelection,
        excludeCredentials:(opts.excludeCredentials||[]).map(c=>({
          type:c.type||'public-key',
          id:b64uToBytes(c.id),
          ...(c.transports?.length?{transports:c.transports}:{}),
        })),
      };
      let cred;
      try{
        cred=await navigator.credentials.create({publicKey:pubKey});
      }catch(werr){
        if(werr?.name==='InvalidStateError')throw Error('该设备或密码管理器中已存在此站点的通行密钥');
        if(werr?.name==='AbortError'||werr?.name==='NotAllowedError')throw Error('已取消通行密钥注册');
        throw Error(werr?.message||'通行密钥创建失败');
      }
      if(!cred)throw Error('未收到通行密钥注册响应');
      const transports=typeof cred.response.getTransports==='function'?cred.response.getTransports():[];
      authData=await authApi('passkey/register/verify',{
        name,
        credential:{
          id:cred.id,
          rawId:bytesToB64u(cred.rawId),
          type:cred.type,
          response:{
            clientDataJSON:bytesToB64u(cred.response.clientDataJSON),
            attestationObject:bytesToB64u(cred.response.attestationObject),
            transports,
          },
        },
      });
      modal.close();renderAuthSecurity();toast('通行密钥已注册');
    }else if(mode==='totp-confirm'){
      const code=String(fd.get('code')||'').trim();
      const res=await authApi('totp/confirm',{code});
      const recovery=res.recoveryCodes||[];
      authData=res;
      renderAuthSecurity();
      openRecoveryCodesModal(recovery);
    }else if(mode==='totp-disable'){
      const password=String(fd.get('password')||'');
      const code=String(fd.get('code')||'').trim();
      if(!password&&!code)throw Error('请输入当前访问密码或动态码');
      authData=await authApi('totp/disable',{password,code});
      modal.close();renderAuthSecurity();toast('已关闭验证器 2FA');
    }
  }catch(err){warn(err.message);}
  finally{authBusy=false;if(btn)btn.disabled=false;}
}

if($('#passkeyLoginBtn'))$('#passkeyLoginBtn').onclick=startPasskeyLogin;
if($('#totpToggleMode'))$('#totpToggleMode').onclick=()=>{
  totpRecoveryMode=!totpRecoveryMode;
  $('#totpError').hidden=true;
  syncTotpFormMode();
};
if($('#totpBackBtn'))$('#totpBackBtn').onclick=()=>{
  pendingTotpChallenge='';
  totpRecoveryMode=false;
  $('#totpForm').hidden=true;
  $('#login').hidden=false;
  $('#totpError').hidden=true;
  $('#error').hidden=true;
  if($('#password'))$('#password').focus();
};
if($('#totpForm'))$('#totpForm').onsubmit=async e=>{
  e.preventDefault();
  const btn=$('#totpSubmit');
  if(!btn||btn.disabled)return;
  const lbl=btn.querySelector('.login-btn-label');
  cancelPendingPoll();
  btn.disabled=true;btn.classList.add('is-loading');
  if(lbl)lbl.textContent='正在验证…';
  $('#totpError').hidden=true;
  try{
    const r=await fetch('/gate/auth/totp/verify',{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({challenge:pendingTotpChallenge,code:$('#totpCode').value.trim()}),
      cache:'no-store',
      signal:AbortSignal.timeout(REQ_TIMEOUT_MS),
    });
    const res=await r.json().catch(()=>({}));
    if(!r.ok){
      const msg=r.status===429?'尝试过多，请稍后再试':(res.error||(r.status===403?'请求被网关或服务端拒绝 (HTTP 403)，请刷新页面后重试':r.status>=500?`服务或隧道暂时不可用 (HTTP ${r.status})，请稍后重试`:'验证码不正确'));
      $('#totpError').textContent=msg;
      $('#totpError').hidden=false;
      $('#totpCode').select();
      return;
    }
    pendingTotpChallenge='';
    if(res.usedRecoveryCode)pendingRecoveryNotice=res.recoveryRemaining;
    $('#totpCode').value='';
    $('#totpForm').hidden=true;
    await finishLoginPoll();
    if(pendingRecoveryNotice!=null){
      toast(`已使用一次性恢复码登录，剩余 ${pendingRecoveryNotice} 个恢复码`);
      pendingRecoveryNotice=null;
    }
  }catch(err){
    $('#totpError').textContent=describeNetError(err);
    $('#totpError').hidden=false;
  }finally{btn.disabled=false;btn.classList.remove('is-loading');if(lbl)lbl.textContent='验证并登录';}
};
if($('#authSecurityBody'))$('#authSecurityBody').onclick=async e=>{
  const b=e.target.closest('button');
  if(!b||authBusy)return;
  if(b.id==='authAddPasskey')return openPasskeyRegisterModal();
  if(b.id==='authEnableTotp')return openTotpSetupModal();
  if(b.id==='authDisableTotp')return openTotpDisableModal();
  if(b.dataset.pkRemove){
    const pk=(authData?.passkeys||[]).find(x=>x.id===b.dataset.pkRemove);
    if(!pk)return;
    openSubConfirm(
      '删除通行密钥',
      `确认删除通行密钥「${esc(pk.name)}」？删除后该密钥将无法用于免密登录。`,
      '确认删除',
      async()=>{
        authData=await authApi('passkey/remove',{id:pk.id,confirm:true});
        renderAuthSecurity();toast('已删除通行密钥');
      }
    );
  }else if(b.dataset.pwDisabled!==undefined){
    const nextDisabled=b.dataset.pwDisabled==='true';
    if(authData?.policy?.passwordDisabled===nextDisabled)return;
    if(nextDisabled){
      openSubConfirm(
        '启用仅通行密钥登录',
        '开启后将关闭密码登录入口，仅能通过已注册的通行密钥登录。建议至少注册 2 把备用密钥；若不慎锁死，可在服务端设置环境变量 <code>MONITOR_AUTH_RESET=1</code> 重启恢复。',
        '确认关闭密码登录',
        async()=>{
          authData=await authApi('policy',{passwordDisabled:true});
          renderAuthSecurity();toast('已开启仅通行密钥登录');
        }
      );
    }else{
      authBusy=true;
      try{
        authData=await authApi('policy',{passwordDisabled:false});
        renderAuthSecurity();toast('已恢复密码登录入口');
      }catch(err){toast(err.message);}
      finally{authBusy=false;}
    }
  }
};

registerSW();
poll({initial:true});
