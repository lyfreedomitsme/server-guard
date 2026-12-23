#!/usr/bin/env bash
# Server Guard 0.20.0 — Linux / Bash 4.2+ / Python 2.7 or 3
set -o pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C PYTHONIOENCODING=utf-8
cd / || exit 1
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP
if PY=$(type -P python3); then :
elif PY=$(type -P python2.7); then :
elif PY=$(type -P python) && /usr/bin/env -i PATH="$PATH" LC_ALL=C "$PY" -s -B -c 'import sys; sys.exit(0 if sys.version_info[:2] >= (2,7) else 1)'; then :
else echo 'Server Guard needs Python 2.7 or 3 (no automatic package installs).' >&2; exit 1; fi
exec /usr/bin/env -i PATH="$PATH" LC_ALL=C PYTHONIOENCODING=utf-8 "$PY" -s -B - "$@" <<'PY'
# -*- coding: utf-8 -*-
from __future__ import print_function
import argparse, calendar, collections, datetime, errno, fcntl, glob, hashlib
import json, os, re, stat, subprocess, sys, tempfile, time, socket, fnmatch, signal, contextlib, select
VERSION = '0.20.0'
BACKEND = 'nginx'
POLICY = 'block'
RATE = 5
ALLOW = []
TTL = 0
EXTRA_INCLUDE = None
EXTRA_LOG = None
VERIFY_DNS = False
CF_CHECK = False
EXTERNAL_EXPIRY = False
WORDPRESS = False
AUTO_SCAN = False
VERBOSE = True
LOOKBACK = 3600
FINAL_REPORT = False
RUN_RESULT = 'Изменения не внесены.'
OBSERVE = False
HISTORY = None
HISTORY_MAX_BYTES = 32*1024*1024
HISTORY_MAX_LINES = 50000
MAX_LOG_LINE = 16384
MAX_COMMAND_OUTPUT = 16*1024*1024
MAX_SHARED_PROFILES = 16
SEARCH_LIMIT = 12
PROXY_IP = None
QUICK = False
SCAN_SECONDS = 20
SCAN_PARTIAL = False
MENU_HINTS = []
def monotonic_now():
    return getattr(time, 'monotonic', time.time)()
STATE = '/var/lib/server-guard'
GLOBAL_ROOTS = ('/etc/nginx/conf.d','/www/server/panel/vhost/nginx')
GLOBAL = GLOBAL_ROOTS[0]
MAX_FILES, MAX_BYTES, MAX_LINES, WINDOW = 40, 4*1024*1024, 10000, 300
DOMAIN = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z', re.I)
LOG = re.compile(r'^([0-9a-fA-F:.]+)\s+[^\[]*\[([^\]]+)\]\s+"(GET|HEAD|POST|OPTIONS|PUT|PATCH|DELETE) ([^\s"]+) HTTP/[^" ]+"\s+(\d{3})\s+\S+\s+"[^"\n]*"\s+"([^"\n]*)"')
UA = re.compile(r'^Mozilla/5\.0 \([A-Za-z0-9 ._;,+-]{1,140}\) AppleWebKit/537\.36 \(KHTML, like Gecko\) Chrome/[0-9]{2,3}(?:\.[0-9]{1,6}){3} Safari/537\.36$')
# Exact, configuration-safe browser UA strings (no quotes, escapes, variables or PCRE metacharacters beyond the escaped ones).
BROWSER_UA = re.compile(r'^Mozilla/5[.]0 [A-Za-z0-9 ._;,+/():=-]{10,240}$')
def eligible_ua(ua):
    return bool(UA.match(ua) or (AUTO_SCAN and BROWSER_UA.match(ua)))

DYNAMIC = re.compile(r'\.php(?:/|$)', re.I)
# Explicit WordPress mode: classify original URLs, not rewritten index.php.
WP_PATTERN = r'^/(?!wp-admin(?:/|[?]|$)|wp-login[.]php(?:/|[?]|$)|wp-cron[.]php(?:/|[?]|$)|xmlrpc[.]php(?:/|[?]|$)|wp-json(?:/|[?]|$)|wp-content(?:/|[?]|$)|wp-includes(?:/|[?]|$)|[.]well-known(?:/|[?]|$))(?![^?]*[.](?:css|js|mjs|map|jpg|jpeg|png|gif|webp|avif|ico|svg|woff|woff2|ttf|otf|eot|mp4|webm|mp3|ogg|pdf|zip|gz|txt|xml)(?:[?]|$))[^?]*(?:[?].*)?$'
WP_DYNAMIC = re.compile(WP_PATTERN,re.I)

def wp_route(raw):
    path=raw.split('?',1)[0].lower()
    if path=='/wp-json' or path.startswith('/wp-json/') or re.search(r'(?:[?&])rest_route=',raw,re.I): return 'REST'
    if path=='/wp-admin' or path.startswith('/wp-admin/') or path.startswith('/wp-login.php'): return 'ADMIN'
    if path.startswith('/tag/'): return 'TAG'
    if path.startswith('/category/'): return 'CATEGORY'
    if re.search(r'/page/[0-9]+(?:/|$)',path): return 'PAGINATION'
    if re.search(r'(?:[?&])s=',raw,re.I): return 'SEARCH'
    if WP_DYNAMIC.match(raw): return 'PUBLIC_CANDIDATE'
    return 'EXCLUDED'

def is_dynamic(raw,method):
    if protected_path(raw): return False
    if WORDPRESS:
        return method in ('GET','HEAD') and bool(WP_DYNAMIC.match(raw)) and not re.search(r'(?:[?&])rest_route=',raw,re.I)
    return bool(DYNAMIC.search(raw.split('?',1)[0]))
ROUTE = re.compile(r'^/[A-Za-z0-9/_-]{0,150}\.php$', re.I)
CRAWLER = re.compile(r'googlebot|yandex|bingbot|duckduckbot|baiduspider|bot|crawler|spider', re.I)
BLOCK_CRAWLERS = 'AhrefsBot|SemrushBot|DotBot|MJ12bot|PetalBot|BLEXBot|DataForSeoBot|Baiduspider|meta-externalagent|GPTBot|ClaudeBot|Amazonbot|Bytespider'
KNOWN_CRAWLERS = BLOCK_CRAWLERS.split('|')
KNOWN_PATTERN = re.compile(r'(?<![A-Za-z0-9_-])('+BLOCK_CRAWLERS+r')(?![A-Za-z0-9_-])',re.I)
SEARCH_CLAIM = re.compile(r'googlebot|yandex|bingbot|duckduckbot',re.I)
class GuardError(Exception): pass

def fail(msg): raise GuardError(msg)
def decode(b): return b.decode('utf-8', 'replace')
def valid_domain(s): return bool(DOMAIN.match(s or ''))
def digest(b): return hashlib.sha256(b).hexdigest()
MANAGEMENT_PATTERN=r'(?:^|/)(?:ispmgr|mgr5|fastpanel2?|admin|administrator|panel|manager|webmail|roundcube|phpmyadmin|pma|cpanel|whm|directadmin|hestia|wp-admin|wp-login|wp-cron|wp-json|xmlrpc|api|auth|oauth|login|logout|register|registration|reg|password|reset|send|chat|enter|checkout|payment|callback|webhook|[.]well-known)(?:/|[.]php(?:/|$)|[?]|$)'
MANAGEMENT_RE=re.compile(MANAGEMENT_PATTERN,re.I)
PANEL_HOST=re.compile(r'^(?:panel|admin|cp|cpanel|whm|ispmgr|ispmanager|mgr5|fastpanel2?|webmail|phpmyadmin|pma|hestia|directadmin)(?:[.-]|$)',re.I)
PANEL_UPSTREAM=re.compile(r'(?im)proxy_pass\s+https?://[^;\s]+:(?:1500|1501|2222|2083|2087|8083|8443|8888)(?:[/;\s]|$)')
def protected_path(raw):
    path=raw.split('?',1)[0]
    return bool(MANAGEMENT_RE.search(path) or '%' in path or '..' in path or '//' in path or '\\' in path)
def protect_target(domain,body):
    if PANEL_HOST.match(domain) or PANEL_UPSTREAM.search(body) or '/modules-includes/nginx_proxy/' in body: fail('Management host or panel upstream; no automatic protection')
def regular_open(path):
    flag=getattr(os,'O_PATH',0o10000000) # Linux O_PATH, also when old Python lacks the constant
    if flag:
        check=os.open(path,flag|os.O_NOFOLLOW)
        try:
            st=os.fstat(check)
            if not stat.S_ISREG(st.st_mode): fail('Not a regular file: '+repr(path))
            fd=os.open('/proc/self/fd/'+str(check),os.O_RDONLY|os.O_NONBLOCK)
        finally: os.close(check)
    else:
        st=os.stat(path)
        if not stat.S_ISREG(st.st_mode): fail('Not a regular file: '+repr(path))
        fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK)
    try:
        actual=os.fstat(fd)
        if not stat.S_ISREG(actual.st_mode) or (st.st_dev,st.st_ino)!=(actual.st_dev,actual.st_ino): fail('File changed while opening')
        return os.fdopen(fd,'rb')
    except BaseException:
        os.close(fd); raise
def interrupted(signum,frame):
    raise KeyboardInterrupt
@contextlib.contextmanager
def cleanup_signals():
    saved=[]
    try:
        for sig in (signal.SIGHUP,signal.SIGTERM,signal.SIGINT):
            saved.append((sig,signal.signal(sig,signal.SIG_IGN)))
        yield
    finally:
        for sig,handler in reversed(saved): signal.signal(sig,handler)

@contextlib.contextmanager
def defer_interrupt():
    # A signal received during an atomic file/state operation must not be
    # lost. Complete that tiny critical section, then enter normal rollback.
    pending=[]; saved=[]
    def remember(signum,frame): pending.append(signum)
    try:
        for sig in (signal.SIGHUP,signal.SIGTERM,signal.SIGINT):
            saved.append((sig,signal.signal(sig,remember)))
        yield
    finally:
        for sig,handler in reversed(saved): signal.signal(sig,handler)
    if pending: raise KeyboardInterrupt

def read_bytes(p,limit=MAX_COMMAND_OUTPUT):
    with regular_open(p) as f:
        data=f.read(limit+1)
        if len(data)>limit: fail('File exceeds size budget: '+repr(p))
        return data
def command(args, seconds=15):
    try:
        p = subprocess.Popen(['timeout','-k','2s',str(seconds)+'s']+args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,close_fds=True)
        try:
            outfd=p.stdout.fileno(); errfd=p.stderr.fileno()
            streams={outfd:[],errfd:[]}; active=set(streams); total=0; deadline=monotonic_now()+seconds+3
            while active:
                left=deadline-monotonic_now()
                if left<=0: fail('Command output timeout: '+args[0])
                readable,_,_=select.select(list(active),[],[],min(1,left))
                for fd in readable:
                    chunk=os.read(fd,65536)
                    if not chunk: active.remove(fd); continue
                    total+=len(chunk)
                    if total>MAX_COMMAND_OUTPUT: fail('Command output exceeds budget: '+args[0])
                    streams[fd].append(chunk)
            while p.poll() is None:
                if monotonic_now()>=deadline: fail('Command exit timeout: '+args[0])
                time.sleep(.02)
            return p.returncode,decode(b''.join(streams[outfd])),decode(b''.join(streams[errfd]))
        finally:
            with cleanup_signals():
                if p.poll() is None:
                    try:
                        if os.getpgid(p.pid)==p.pid: os.killpg(p.pid,signal.SIGKILL)
                        else: p.kill()
                    except OSError: pass
                p.stdout.close(); p.stderr.close()
    except OSError as e: fail('Command unavailable: %s (%s)' % (args[0], e))
def required(args, seconds=15):
    rc, out, err = command(args, seconds)
    if rc: fail('%s failed (exit=%d); inspect local service/config logs.' % (args[0], rc))
    return out

def timestamp(s):
    try:
        d = datetime.datetime.strptime(s[:20], '%d/%b/%Y:%H:%M:%S')
        z = s[21:26]
        if not re.match(r'^[+-][0-9]{4}$', z): return None
        offset = (int(z[1:3])*60+int(z[3:5]))*60
        return calendar.timegm(d.timetuple()) - (offset if z[0]=='+' else -offset)
    except (ValueError, OverflowError): return None

# The signature report keeps its original small tail. Route analysis consumes
# older blocks directly, without retaining a second list of decoded lines.
ROUTE_MAX_BYTES, ROUTE_MAX_LINES = 96*1024*1024, 640000
ROUTE_MAX_KEYS = 65536
FAST_SECONDS = 15
MIN_SOURCE_RPS = 6

class ScanDeadline(Exception): pass
class RouteCapacity(Exception): pass

def check_budget(deadline):
    if deadline is not None and monotonic_now()>=deadline: raise ScanDeadline()

def tail_records(f,now,deadline,basic,depth,since=None,cap=None):
    """Newest first, one descriptor and one fixed EOF, including during rotation."""
    end=os.fstat(f.fileno()).st_size
    pos=end; carry=b''; pending=True; count=0
    line_cap,byte_cap=cap or (ROUTE_MAX_LINES,ROUTE_MAX_BYTES)
    if since is None and now is not None: since=now//60*60-WINDOW
    extended=False
    floor=max(0,end-MAX_BYTES)
    while pos:
        check_budget(deadline)
        start=max(floor,pos-256*1024)
        f.seek(start)
        block=f.read(pos-start)
        if len(block)!=pos-start: fail('Log truncated during scan')
        pos=start
        parts=(block+carry).split(b'\n')
        if pending:
            pending=len(parts)==1
            parts.pop()  # Ignore the partial record at EOF, even across blocks.
        carry=parts.pop(0)[:MAX_LOG_LINE+1] if pos and parts else b''
        for raw in reversed(parts):
            if count==MAX_LINES and not extended:
                if now is None or depth.get('first',now)<since: break
                extended=True
            if count>=line_cap: break
            count+=1
            if count%512==0: check_budget(deadline)
            if not 0<len(raw)<=MAX_LOG_LINE: continue
            line=decode(raw)
            if not extended: basic.append(line)
            yield line
        if not pos or count>=line_cap: break
        if count>=MAX_LINES or pos==floor:
            if now is None or depth.get('first',now)<since: break
            if pos<=max(0,end-byte_cap): break
            extended=True
            floor=max(0,end-byte_cap)
    depth.update(lines=count,bytes=end-pos,extended=extended,
                 limited=bool(pos or count>=line_cap))

def live_sample(path,now=None,deadline=None,consume=None):
    basic=[]; depth={}
    with regular_open(path) as f:
        lines=tail_records(f,now,deadline,basic,depth)
        if consume is None:
            for _ in lines: pass
            result=None
        else:
            result=consume(lines,depth)
    basic.reverse()
    return basic,result,depth

def sample_file(path):
    return live_sample(path)[0]

def history_lines(path):
    # Bounded scan of an explicitly supplied uncompressed regular log.
    with regular_open(path) as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size>HISTORY_MAX_BYTES: fail('Historical log exceeds 32 MiB or is not regular; use a smaller local copy')
        if path.endswith('.gz') or f.read(2)==b'\x1f\x8b': fail('Decompress rotated log into a private local file first')
        f.seek(0)
        consumed=0
        for n in range(1,HISTORY_MAX_LINES+2):
            line=f.readline(MAX_LOG_LINE+1)
            if not line: break
            consumed+=len(line)
            if len(line)>MAX_LOG_LINE or n>HISTORY_MAX_LINES or consumed>HISTORY_MAX_BYTES: fail('Historical log exceeds scan budget; use a smaller local copy')
            yield decode(line)

def utc_arg(value):
    try:
        return calendar.timegm(datetime.datetime.strptime(value,'%Y-%m-%dT%H:%M:%SZ').timetuple())
    except ValueError:
        fail('Use UTC timestamps YYYY-MM-DDTHH:MM:SSZ')

def signal_summary(codes,total,all_ips,all_routes,ip_peaks,route_peaks,method_peaks,minutes,wp_routes):
    signals=[]
    errors=sum(n for code,n in codes.items() if code.startswith('5'))
    misses=codes.get('404',0)
    if errors>=10 and errors*100>=total*5: signals.append('5XX_ERRORS: %d / %d'%(errors,total))
    if misses>=100 and misses*2>=total: signals.append('404_SCAN_OR_BROKEN_LINKS: %d / %d'%(misses,total))
    if minutes:
        peak=max(n for _,n,_ in minutes)
        if peak>=300: signals.append('HIGH_REQUEST_RATE: %d/min (compare with normal traffic)'%peak)
    if all_ips:
        ip,n=all_ips.most_common(1)[0]
        if n>=120 and ip_peaks[ip]>=60 and n*4>=total: signals.append('CONCENTRATED_LOG_IP: %s %d requests (may be proxy or legitimate)'%(ip,n))
    if all_routes:
        route,n=all_routes.most_common(1)[0]
        if n>=120 and route_peaks[route]>=60 and n*4>=total: signals.append('HOT_ENDPOINT: %s %d requests'%(json.dumps(route),n))
    for method in ('POST','OPTIONS','PUT','PATCH','DELETE'):
        peak=method_peaks.get(method,0)
        if peak>=60: signals.append('METHOD_BURST: %s %d/min'%(method,peak))
    for kind in ('ADMIN','REST','XMLRPC'):
        if wp_routes.get(kind,0)>=120: signals.append('SENSITIVE_ENDPOINT_TRAFFIC: %s %d requests'%(kind,wp_routes[kind]))
    return signals

def proxy_candidates(lines, now):
    # Explicit, operator-identified LOG address, not proof of client identity.
    # No forwarded headers read; never use the shared address as a ban or sole key.
    counts=collections.Counter(); minute_counts=collections.Counter()
    ua_counts=collections.Counter(); ua_minutes=collections.Counter()
    route_counts=collections.Counter(); cache={}
    start,end=now-WINDOW,now+5
    for line in lines:
        if len(line)>MAX_LOG_LINE: continue
        m=LOG.match(line)
        if not m: continue
        ip,stamp,method,raw,code,ua=m.groups()
        if ip!=PROXY_IP or method not in ('GET','HEAD') or not (code.startswith(('2','5')) or code=='499'): continue
        if stamp not in cache: cache[stamp]=timestamp(stamp)
        ts=cache[stamp]
        if ts is None or not start<=ts<=end: continue
        path=raw.split('?',1)[0]
        if not ROUTE.match(path) or protected_path(raw): continue
        if re.search(r'(?:^|/)(?:wp-admin|wp-json|admin|api|auth|login|logout|register|registration|reg|password|reset|send|chat|enter|checkout|payment|callback|webhook|xmlrpc|wp-login|wp-cron)(?:/|[.]php$)',path,re.I): continue
        route_counts[path]+=1
        if CRAWLER.search(ua) or not eligible_ua(ua): continue
        key=(ua,path); minute=ts//60
        counts[key]+=1; minute_counts[(key,minute)]+=1
        ua_counts[ua]+=1; ua_minutes[(ua,minute)]+=1
    total=sum(route_counts.values())
    ua_peaks={}; route_peaks={}
    for (ua,_),n in ua_minutes.items(): ua_peaks[ua]=max(ua_peaks.get(ua,0),n)
    for (key,_),n in minute_counts.items(): route_peaks[key]=max(route_peaks.get(key,0),n)
    selected=[]
    for (ua,path),n in counts.items():
        peak=route_peaks[(ua,path)]
        # Repeated, dominant endpoint signature plus substantial UA volume.
        # Heuristics only, not attribution or a guarantee against false positives.
        if (n>=100 and peak>=25 and n*5>=route_counts[path]*4
                and ua_counts[ua]>=240 and ua_peaks[ua]>=80
                and ua_counts[ua]*5>=total):
            selected.append({'ua':ua,'route':path,'requests':n,'dynamic':n,
                             'ips':1,'peak':peak,'errors':0,'proxy':PROXY_IP})
    return sorted(selected,key=lambda g:(-g['requests'],g['ua'],g['route']))[:8]

BEHAVIOR_QUERY_PATTERN=r'[?&](?:rest_route|wc-ajax|edd-ajax|action|token|key|nonce|_wpnonce|auth|access_token|session|sessionid|sid|code|state|password|redirect_to)(?:=|&|$)'
BEHAVIOR_QUERY_RE=re.compile(BEHAVIOR_QUERY_PATTERN,re.I)
def behavior_query_safe(raw):
    # Avoid authenticated/management-like query parameters; percent-encoded
    # query names are ambiguous and intentionally out of scope.
    query=raw.partition('?')[2]
    return not BEHAVIOR_QUERY_RE.search(raw) and '%' not in query
def route_records(lines,now,deadline,depth):
    """Parse once. Only retain bounded timestamp and address caches."""
    cache={}; addresses={}; minutes=set(); stop=now//60*60
    first=None; last=None
    for i,line in enumerate(lines):
        if i%512==0: check_budget(deadline)
        if len(line)>MAX_LOG_LINE: continue
        m=LOG.match(line)
        if not m: continue
        ip,stamp,method,raw,code,ua=m.groups()
        if len(stamp)>64 or len(ip)>64: continue
        if ip not in addresses:
            parsed=ip_bytes(ip)
            if not parsed: continue
            if len(addresses)>=4096: addresses.clear()
            addresses[ip]=socket.inet_ntop(parsed[0],parsed[1])
        if stamp not in cache:
            if len(cache)>=2048: cache.clear()
            cache[stamp]=timestamp(stamp)
        ts=cache[stamp]
        if ts is None or ts>now+5: continue
        if first is None or ts<first:
            first=ts
            depth['first']=ts
        if last is None or ts>last: last=ts
        if stop-WINDOW<=ts<stop: minutes.add(ts//60)
        yield ts,addresses[ip],method,raw,code,ua
    depth.update(last=last,span=last-first if first is not None else 0,minutes=len(minutes))

def measurement(depth,start,end,codes):
    first=depth.get('first'); last=depth.get('last')
    return {'start':start,'end':end,'codes':dict(codes),'requests':sum(codes.values()),
            'boundary_coverage':first is not None and first<=start and last>=end-60}

def route_sample(lines,now,route,peer=None,deadline=None,peers=None,depth=None):
    if not ROUTE.match(route) or protected_path(route): fail('Unsafe measurement route')
    if depth is None: depth={}
    end=(now//60)*60; start=end-WINDOW
    codes=collections.Counter()
    sources=set(peers or ([peer] if peer else []))
    for ts,ip,method,raw,code,ua in route_records(lines,now,deadline,depth):
        if start<=ts<end and method in ('GET','HEAD') and raw.split('?',1)[0]==route and behavior_query_safe(raw) and (not sources or ip in sources):
            codes[code]+=1
    return measurement(depth,start,end,codes)

def new_group():
    return dict(live=collections.Counter(),prior=collections.Counter(),
                ip=collections.Counter(),peer_minutes=collections.Counter(),
                bands=collections.Counter(),codes=collections.Counter(),
                ua=set(),errors=0,aborts=0,seconds=set())

def record_hit(g,ip,ts,code,ua,early,group_sources,budget):
    # Bound distinct keys across all paths. Refuse partial decisions on overflow.
    period=ts//5 if early else ts//60
    codes=g['codes']
    if (ip,code) not in codes:
        budget[0]-=1
        if budget[0]<0: raise RouteCapacity()
    codes[(ip,code)]+=1
    if not (code.startswith(('2','5')) or code=='499'): return
    if group_sources:
        band=(ip,ts//5)
        if band not in g['bands']:
            budget[0]-=1
            if budget[0]<0: raise RouteCapacity()
        g['bands'][band]+=1
    if early: g['seconds'].add(ts)
    g['live'][period]+=1
    g['ip'][ip]+=1
    g['peer_minutes'][(ip,period)]+=1
    if len(g['ua'])<1024 and budget[1]>0 and ua[:256] not in g['ua']:
        g['ua'].add(ua[:256]); budget[1]-=1
    g['errors']+=int(code.startswith('5')); g['aborts']+=int(code=='499')

def repeated_sources(group,early=False):
    # Ignore activity below the floor even when the IP appears in every minute.
    votes=collections.Counter()
    for (addr,band),hits in group['bands'].items():
        if hits>=MIN_SOURCE_RPS*5: votes[addr]+=1
    periods=collections.Counter(addr for addr,period in group['peer_minutes'])
    peers=sorted(addr for addr,n in votes.items() if n>=3 and (early or periods[addr]>=2))
    if not 2<=len(peers)<=128: return None
    return peers

def behavioral_candidates(lines,now,deadline=None,diagnostics=None,group_sources=False,depth=None):
    if depth is None: depth={}
    end=now//60; stop=end*60
    all_minutes=collections.Counter(); by_route={}; recent={}
    budget=[ROUTE_MAX_KEYS,32768]
    for ts,ip,method,raw,code,ua in route_records(lines,now,deadline,depth):
        minute=ts//60
        if minute<end-20 or ts>=now: continue
        all_minutes[minute]+=1
        path=raw.split('?',1)[0]
        if method not in ('GET','HEAD') or not ROUTE.match(path) or protected_path(path) or not behavior_query_safe(raw): continue
        if path not in by_route:
            if len(by_route)>=4096: raise RouteCapacity()
            by_route[path]=new_group()
        if minute<end-5:
            if code.startswith(('2','5')) or code=='499': by_route[path]['prior'][minute]+=1
            continue
        if ts<stop:
            record_hit(by_route[path],ip,ts,code,ua,False,group_sources,budget)
        if now-FAST_SECONDS<=ts<now:
            if path not in recent: recent[path]=new_group()
            record_hit(recent[path],ip,ts-now%5,code,ua,True,group_sources,budget)
    check_budget(deadline)
    first=min(all_minutes) if all_minutes else end
    baseline_minutes=[m for m in range(end-20,end-5) if m>first and all_minutes[m]>0]
    total=sum(all_minutes[m] for m in range(end-5,end))
    if diagnostics is not None:
        volumes=sorted((sum(g['live'].values()) for g in by_route.values() if g['live']),reverse=True)
        if len(volumes)>=3 and sum(volumes[:10])>=600 and volumes[0]*2<sum(volumes[:10]):
            diagnostics['multi']=(len(volumes),sum(volumes[:10]))
    out=[]
    for path,g in by_route.items():
        check_budget(deadline)
        early=False
        fast=recent.get(path)
        # Three successive complete 5-second periods, each with sustained traffic.
        rapid=fast and len(fast['live'])==3 and min(fast['live'].values())>=500 and len(fast['seconds'])>=12
        if rapid:
            if diagnostics is not None: diagnostics.setdefault('rapid',[]).append(path)
            if len(g['live'])<2 or sum(g['live'].values())<240:
                g=fast; early=True
        n=sum(g['live'].values())
        if n<240 or len(g['live'])<2: continue
        peak=max(g['live'].values())
        if peak<120: continue
        peer,peer_n=g['ip'].most_common(1)[0]
        concentration=peer_n*1.0/n
        agents=len(g['ua']); ips=len(g['ip'])
        score=2; reasons=['sustained volume']
        if not early and n*3>=total: score+=1; reasons.append('route concentration')
        if n>=600 and peak>=240: score+=1; reasons.append('very high sustained route volume')
        if concentration>=.75: score+=1; reasons.append('logged source concentration (may be proxy)')
        if agents>=20 and ips>=20: score+=1; reasons.append('diverse clients (not proof of attack)')
        if (g['errors']+g['aborts'])*10>=n: score+=2; reasons.append('5xx/499 pressure')
        reference=None
        if early:
            score+=2; reasons.append('rapid sample, 3 x 5s')
        elif len(baseline_minutes)>=10:
            values=sorted(g['prior'][m] for m in baseline_minutes)
            reference=values[int((len(values)-1)*.9)]
            if peak>=max(120,reference*4): score+=2; reasons.append('spike versus earlier sampled minutes')
        if rapid and not early:
            score+=1; reasons.append('recent sustained high rate')
        if score<5: continue
        narrow=concentration>=.9
        matched=peer_n if narrow else n
        peer_peak=max(g['peer_minutes'].values())
        matched_peak=max(g['peer_minutes'][(peer,m)] for m in g['live']) if narrow else peak
        denom=10 if early else 120
        proposed=max(2,min(100,((peak if narrow else peer_peak)+denom-1)//denom))
        if narrow and reference is not None: proposed=max(2,min(100,int((reference*1.5+59)//60)))
        profile={'kind':'route','route':path,'peer':peer if narrow else None,
                 'ua':'any (exact route)','requests':matched,'dynamic':matched,'route_requests':n,
                 'ips':ips,'peak':matched_peak,'errors':g['errors'],'aborts':g['aborts'],'agents':agents,
                 'score':score,'reasons':reasons,'peer_peak':peer_peak,'top_count':peer_n,
                 'pressure':(g['errors']+g['aborts'])*10>=n,'early':early,
                 'baseline_minutes':0 if early else len(baseline_minutes),
                 'baseline_rpm':reference,'suggested_rate':proposed}
        if group_sources and not narrow:
            peers=repeated_sources(g,early)
            if peers:
                profile['peers']=peers
                profile['requests']=profile['dynamic']=sum(g['ip'][addr] for addr in peers)
                profile['peak']=max(sum(g['peer_minutes'][(addr,m)] for addr in peers) for m in g['live'])
        if not early:
            sources=set(profile.get('peers') or ([peer] if narrow else []))
            codes=collections.Counter()
            for (addr,code),count in g['codes'].items():
                if not sources or addr in sources: codes[code]+=count
            profile['measurement']=measurement(depth,stop-WINDOW,stop,codes)
        out.append(profile)
    return sorted(out,key=lambda g:(-g['score'],-g['requests'],g['route']))[:5]

def is_behavior(profiles):
    return any(g.get('kind')=='route' for g in profiles)

def select_route(result,profile):
    # Keep before/after metrics tied to the exact route that was reviewed.
    return dict(result,selected=[profile],measurement=profile.get('measurement'))

def analyze(lines, now):
    total=0; dynamic=0; rejected=0; groups={}; named={}; codes=collections.Counter(); routes=collections.Counter(); cache={}; search_ips=collections.Counter(); hot_ips=collections.Counter(); methods=collections.Counter(); minute_codes=collections.Counter(); wp_routes=collections.Counter(); all_ips=collections.Counter(); all_routes=collections.Counter(); ip_minutes=collections.Counter(); route_minutes=collections.Counter(); method_minutes=collections.Counter(); ip_peaks={}; route_peaks={}; method_peaks={}; wp_hint=False; agent_counts=collections.Counter(); blank_agents=0
    start,end=HISTORY if HISTORY else (now-WINDOW,now+5)
    for line in lines:
        if len(line)>MAX_LOG_LINE: continue
        m=LOG.match(line)
        if not m: continue
        ip, stamp, method, raw, code, ua=m.groups()
        if not ip_bytes(ip): continue
        if stamp not in cache: cache[stamp]=timestamp(stamp)
        ts=cache[stamp]
        if ts is None or ts<start or ts>end: continue
        total+=1; codes[code]+=1; methods[method]+=1; minute_codes[(ts//60,'5xx' if code.startswith('5') else 'other')]+=1
        if SEARCH_CLAIM.search(ua):
            provider='google' if re.search('googlebot',ua,re.I) else 'yandex' if re.search('yandex',ua,re.I) else 'other'
            if provider!='other': search_ips[(provider,ip)]+=1
        path=raw.split('?',1)[0]
        lower=path.lower()
        if lower.startswith(('/wp-admin/','/wp-content/','/wp-includes/','/wp-json/','/wp-login.php','/xmlrpc.php','/wp-cron.php')) or lower in ('/wp-json','/wp-admin'): wp_hint=True
        if AUTO_SCAN:
            route=path[:160]
            agent_counts[ua[:256]]+=1
            if ua in ('','-'): blank_agents+=1
            all_ips[ip]+=1; all_routes[route]+=1
            minute=ts//60
            for key,counts,peaks in ((ip,ip_minutes,ip_peaks),(route,route_minutes,route_peaks),(method,method_minutes,method_peaks)):
                counts[(key,minute)]+=1
                peaks[key]=max(peaks.get(key,0),counts[(key,minute)])
        dyn=is_dynamic(raw,method)
        if WORDPRESS: wp_routes['XMLRPC' if lower=='/xmlrpc.php' else wp_route(raw)]+=1
        if dyn: dynamic+=1
        if code in ('403','429','444'): rejected+=1; continue
        if dyn: hot_ips[ip]+=1
        # Named crawlers must demonstrate excessive dynamic activity too.
        bot=KNOWN_PATTERN.search(ua)
        if bot and not SEARCH_CLAIM.search(ua):
            name=next(x for x in KNOWN_CRAWLERS if x.lower()==bot.group(1).lower())
            g=named.setdefault(name,{'n':0,'dyn':0,'minutes':collections.Counter()})
            g['n']+=1
            if dyn: g['dyn']+=1; g['minutes'][ts//60]+=1
        # Deliberately narrow: exact classic desktop Chrome profiles, not generic UA tokens.
        if CRAWLER.search(ua) or not eligible_ua(ua): continue
        if ua not in groups: groups[ua]={'n':0,'ips':set(),'dyn':0,'errors':0,'minutes':collections.Counter(),'routes':collections.Counter()}
        g=groups[ua]; g['n']+=1; g['ips'].add(ip)
        if code.startswith('5'): g['errors']+=1
        if dyn and method in ('GET','HEAD'):
            g['dyn']+=1; g['minutes'][ts//60]+=1
            if WORDPRESS or ROUTE.match(path): g['routes']['/' if WORDPRESS else path]+=1
    selected=[]
    for ua,g in groups.items():
        peak=max(g['minutes'].values() or [0]) if g['minutes'] else 0
        if (g['n']>=120 and len(g['ips'])>=60 and len(g['ips'])*2>=g['n'] and g['dyn']*10>=g['n']*9 and peak>=60 and g['n']*10>=total and g['routes']):
            selected.append({'ua':ua,'requests':g['n'],'ips':len(g['ips']),'dynamic':g['dyn'],'peak':peak,'errors':g['errors'],'route':g['routes'].most_common(1)[0][0]})
    selected.sort(key=lambda g:(-g['requests'],g['ua']))
    crawlers=[]
    for name,g in named.items():
        peak=max(g['minutes'].values()) if g['minutes'] else 0
        if g['n']>=120 and g['dyn']*2>=g['n'] and peak>=60 and g['n']*10>=total:
            crawlers.append({'name':name,'requests':g['n'],'dynamic':g['dyn'],'peak':peak})
    crawlers.sort(key=lambda g:(-g['requests'],g['name']))
    profiles=[{'ua':ua,'requests':g['n'],'ips':len(g['ips']),'dynamic':g['dyn'],'errors':g['errors'],'peak':max(g['minutes'].values()) if g['minutes'] else 0} for ua,g in groups.items()]
    profiles.sort(key=lambda g:(-g['errors'],-g['requests'],g['ua']))
    minutes=[(time.strftime('%Y-%m-%dT%H:%MZ',time.gmtime(m*60)),minute_codes[(m,'other')]+minute_codes[(m,'5xx')],minute_codes[(m,'5xx')]) for m in sorted(set(m for m,_ in minute_codes))]
    signals=signal_summary(codes,total,all_ips,all_routes,ip_peaks,route_peaks,method_peaks,minutes,wp_routes) if AUTO_SCAN else []
    if AUTO_SCAN and total:
        if blank_agents>=60 and blank_agents*5>=total: signals.append('EMPTY_USER_AGENT: %d requests (not a blocklist)'%blank_agents)
        if agent_counts:
            agent,count=agent_counts.most_common(1)[0]
            if count>=120 and count*2>=total and not eligible_ua(agent) and not SEARCH_CLAIM.search(agent):
                signals.append('CONCENTRATED_OTHER_UA: %d requests; inspect client/API before limiting'%count)
        if total>=300 and len(agent_counts)*2>=total: signals.append('HIGH_UA_VARIETY: %d distinct UA for %d requests (review possible rotation)'%(len(agent_counts),total))
    return {'signals':signals,'wp_hint':wp_hint,'wp_routes':dict(wp_routes),'profiles':profiles[:12],'minutes':minutes,'total':total,'dynamic':dynamic,'rejected':rejected,'codes':dict(codes),'selected':selected[:12],'crawlers':crawlers,'search_ips':search_ips.most_common(SEARCH_LIMIT),'hot_ips':hot_ips.most_common(8),'methods':dict(methods),'top_routes':all_routes.most_common(5),'peak_rpm':max([n for _,n,_ in minutes] or [0])}

def discover_logs(domain, now, quiet=False, inventory=None):
    patterns=['/var/log/httpd/domains/*.log','/var/log/apache2/domains/*.log','/var/log/nginx/domains/*.log','/var/www/httpd-logs/*.access.log','/www/wwwlogs/*.log','/var/www/*/data/logs/*.access.log','/var/www/*/data/logs/*.log','/var/log/nginx/*.access.log','/var/log/nginx/*.log','/var/log/apache2/*.access.log','/var/log/httpd/*.access.log','/www/server/panel/vhost/logs/*.log','/var/log/fastpanel2/*.log','/var/log/fastpanel2-sites/*/*.access.log']
    found={}
    if EXTRA_LOG:
        if quiet: return [(now,domain,EXTRA_LOG)]
        st=os.stat(EXTRA_LOG)
        if not stat.S_ISREG(st.st_mode): fail('Custom log must be a regular file')
        return [(st.st_mtime,domain,EXTRA_LOG)]
    for pat in patterns:
        for p in glob.glob(pat):
            name=os.path.basename(p)
            if name.endswith(('.error.log','.bytes.log','.debug.log')): continue
            if name.endswith('.access.log'): d=name[:-11]
            elif name.endswith('.log'): d=name[:-4]
            else: continue
            rank=1
            if re.match(r'^/var/www/[^/]+/data/logs/',p) or p.startswith('/var/log/fastpanel2-sites/'):
                if d.endswith('-frontend'): d=d[:-9]; rank=2
                elif d.endswith('-backend'): d=d[:-8]; rank=0
            if not valid_domain(d) or (domain and d.lower()!=domain): continue
            if PROXY_IP and rank==0: continue
            try:
                st=os.stat(p)
                if not stat.S_ISREG(st.st_mode) or st.st_mtime<now-(LOOKBACK if AUTO_SCAN and not QUICK else WINDOW)-60: continue
                name=d.lower()
                # FastPanel exposes the same inode through a user-owned symlink
                # and a direct log. Prefer the regular frontend, never follow
                # the alias on open. Do not select backend over a frontend.
                regular=stat.S_ISREG(os.lstat(p).st_mode)
                canonical=p.startswith('/var/log/fastpanel2-sites/')
                item=(rank,regular,canonical,st.st_mtime,p)
                if name not in found or item>found[name]: found[name]=item
            except OSError: continue
    if not quiet and len(found)>MAX_FILES: print('WARNING: %d discovered domains; only %d freshest logs scanned; use --domain for others'%(len(found),MAX_FILES))
    ordered=sorted(((mtime,d,p) for d,(_,_,_,mtime,p) in found.items()), reverse=True)
    # Different paths (e.g. panel aliases) can refer to the same log inode.
    unique=[]; seen=set()
    for item in ordered:
        try:
            st=os.stat(item[2]); inode=(st.st_dev,st.st_ino)
            if inode in seen: continue
            seen.add(inode); unique.append(item)
        except OSError: continue
    if inventory is not None: inventory['omitted']=max(0,len(unique)-MAX_FILES)
    return unique[:MAX_FILES]

def earlier_sample(lines,now,deadline=None):
    # Five-minute overlapping windows, advanced by one minute. Aggregate
    # errors are counted once; the strongest window per UA is retained.
    # No result from this function is ever used for a live protection plan.
    global HISTORY
    old=HISTORY; start=now-LOOKBACK; end=now-WINDOW-1
    try:
        HISTORY=(start,end)
        result=analyze(lines,now)
        buckets=collections.defaultdict(list); cache={}
        for line in lines:
            m=LOG.match(line)
            if not m: continue
            stamp=m.group(2)
            if stamp not in cache: cache[stamp]=timestamp(stamp)
            ts=cache[stamp]
            if ts is not None and start<=ts<=end: buckets[ts//60].append(line)
        best={}; bots={}
        for minute in range(start//60,end//60+1):
            if deadline is not None and monotonic_now()>=deadline: break
            lo=max(start,minute*60); hi=min(end,minute*60+299)
            sample=[]
            for key in range(minute,minute+5): sample.extend(buckets.get(key,[]))
            if len(sample)<120: continue
            HISTORY=(lo,hi)
            window=analyze(sample,now)
            for field,found,key in (('selected',best,'ua'),('crawlers',bots,'name')):
                for g in window[field]:
                    score=(g.get('errors',0),g['requests'],g['peak'])
                    name=g[key]
                    if name not in found or score>found[name][0]:
                        item=dict(g,window_start=lo,window_end=hi)
                        found[name]=(score,item)
        result['selected']=[x[1] for x in sorted(best.values(),key=lambda x:x[0],reverse=True)[:12]]
        result['crawlers']=[x[1] for x in sorted(bots.values(),key=lambda x:x[0],reverse=True)]
        return result
    finally: HISTORY=old

def inspect(domain,group_sources=False):
    global SCAN_PARTIAL,MENU_HINTS
    SCAN_PARTIAL=False; MENU_HINTS=[]
    deadline=None if HISTORY else monotonic_now()+SCAN_SECONDS
    now=int(time.time()); best={}; dns_cache={}; checked=0; warnings=0; older_hits=0
    logs=discover_logs(domain,now)
    if not HISTORY: load_report()
    if QUICK and not HISTORY:
        print('Быстрый анализ: %d доменных логов, последние 5 минут, бюджет %d сек.'%(len(logs),SCAN_SECONDS))
        sys.stdout.flush()
    for _,d,p in logs:
        if deadline is not None and monotonic_now()>=deadline:
            SCAN_PARTIAL=True; break
        try:
            detect_routes=AUTO_SCAN and not HISTORY and BACKEND=='nginx' and POLICY=='rate' and not PROXY_IP and not ALLOW
            diagnostics={}
            def consume_routes(stream,depth):
                return behavioral_candidates(stream,now,deadline,diagnostics,group_sources,depth)
            if HISTORY: lines=history_lines(p)
            else:
                lines,behavior,depth=live_sample(p,now if detect_routes else None,deadline,
                                                 consume_routes if detect_routes else None)
            result=analyze(lines,now)
            if detect_routes:
                for route in sorted(diagnostics.get('rapid',[]))[:5]:
                    print('  RAPID',d,route,'три интервала по 5 с с частотой от 100 запросов/с. Проверьте происхождение трафика.')
                if diagnostics.get('multi'):
                    result['signals'].append('MULTI_ROUTE: %d paths, %d requests on top 10 in completed minutes'%diagnostics['multi'])
                if depth['lines'] or depth['limited']:
                    print('  ROUTE_SAMPLE',d,'rows='+str(depth['lines']),'bytes_read='+str(depth['bytes']),
                          'span_s='+str(depth['span']),'minutes_with_data=%d/5'%depth['minutes'],
                          'extended='+str(depth['extended']),'limited='+str(depth['limited']))
                if depth['minutes']<2 and not behavior and (depth['limited'] or result['total']>=240):
                    print('  Для анализа маршрутов нужны записи хотя бы из двух завершённых минут. Данных недостаточно.')
                if any(not g['pressure'] and not g['peer'] for g in behavior):
                    print('  Возможен обычный пик посещаемости. Менее 10% ответов 5xx/499. Сначала используйте наблюдение.')
                result['behavior']=behavior
                for g in behavior:
                    print('  BEHAVIOR:',g['route'],'score='+str(g['score']),'requests='+str(g['requests']),('peak/5s=' if g['early'] else 'peak/min=')+str(g['peak']),'ips='+str(g['ips']),'UA_count='+str(g['agents']),'baseline/min='+str(g['baseline_rpm']),'signals='+', '.join(g['reasons']))
                if behavior and not result['selected'] and not result['crawlers']:
                    result=select_route(result,behavior[0])
                    if len(behavior)>1:
                        print('Несколько PHP-маршрутов. Число запросов не показывает затраты CPU. Сверьте пути с временем обработки и журналом PHP-FPM.')
            if PROXY_IP:
                result['selected']=proxy_candidates(lines,now)
                result['crawlers']=[]
                print('PROXY_CANDIDATES',d,len(result['selected']),'(operator supplied log IP; exact PHP endpoint, UA and method; no IP ban)')
            if deadline is not None and monotonic_now()>=deadline:
                SCAN_PARTIAL=True; break
        except RouteCapacity:
            print('WARNING: route analysis reached the distinct key limit.')
            SCAN_PARTIAL=True; break
        except ScanDeadline:
            SCAN_PARTIAL=True; break
        except (GuardError,OSError,IOError) as exc:
            if HISTORY: raise
            print('Unreadable/unsafe log:',repr(p),log_error(p,exc)); continue
        result['domain']=d; result['log']=p
        score=sum(g['requests'] for g in result['selected'])+sum(g['requests'] for g in result['crawlers'])
        checked+=1
        errors=sum(n for c,n in result['codes'].items() if c.startswith('5'))
        signals=result['signals']
        warnings+=bool(score or signals)
        if not HISTORY and not PROXY_IP and result['hot_ips']:
            ip,n=result['hot_ips'][0]
            parsed=ip_bytes(ip)
            if parsed and parsed[0]==socket.AF_INET and n>=120 and n*2>=result['dynamic']:
                MENU_HINTS.append((n,d,ip))
        if QUICK: sys.stdout.flush()
        if AUTO_SCAN and not HISTORY:
            print('\n=== %s | %s ==='%(d,'WordPress markers detected' if result['wp_hint'] else 'generic public routes (CMS not confirmed)'))
            print('Запросы за 5 мин: %d | потенциально динамические: %d | ошибки 5xx: %d | 404: %d'%(result['total'],result['dynamic'],errors,result['codes'].get('404',0)))
            try: limited=len(lines)>=MAX_LINES or os.stat(p).st_size>MAX_BYTES
            except OSError: limited=True
            if limited: print('Ограничение выборки: общий отчёт по хвосту лога (%d строк). Для маршрутов окно считается отдельно.'%len(lines))
            if not result['total']: print('Нет распознанных запросов в текущем окне; проверьте формат/время лога.')
            if result['selected'] or result['crawlers']:
                print('Найдены подозрительные группы запросов; доступна проверка плана защиты.')
                for g in result['selected']:
                    print('  Профиль: %d запросов, %d IP из лога, %d динамических, %d ошибок 5xx, пик %d/%s'%(g['requests'],g['ips'],g['dynamic'],g['errors'],g['peak'],'5с' if g.get('early') else 'мин'))
                for g in result['crawlers']: print('  Краулер: %s, %d запросов, пик %d/мин'%(g['name'],g['requests'],g['peak']))
            elif signals: print('Есть признаки аномалии; безопасный автоматический профиль не найден.')
            elif result['total']: print('Признаков флуда по текущим порогам не обнаружено.')
            signal_labels={'MULTI_ROUTE':'Высокая суммарная нагрузка на несколько PHP-маршрутов, проверьте вручную','5XX_ERRORS':'Ошибки серверной обработки','404_SCAN_OR_BROKEN_LINKS':'Много 404: возможен сканер или битые ссылки','HIGH_REQUEST_RATE':'Высокая частота запросов','CONCENTRATED_LOG_IP':'Концентрация запросов на одном IP (возможен прокси)','HOT_ENDPOINT':'Частые запросы к одному адресу','METHOD_BURST':'Всплеск запросов по HTTP-методу','SENSITIVE_ENDPOINT_TRAFFIC':'Нагрузка на служебный/API маршрут','EMPTY_USER_AGENT':'Запросы без User-Agent','CONCENTRATED_OTHER_UA':'Концентрация запросов другого клиента/API','HIGH_UA_VARIETY':'Высокое разнообразие User-Agent'}
            for signal in signals:
                kind,detail=signal.split(': ',1)
                print('  ВНИМАНИЕ:',signal_labels.get(kind,kind),'|',detail)
            if not score and lines and not QUICK and not PROXY_IP:
                old=earlier_sample(lines,now,deadline)
                old_errors=sum(n for c,n in old['codes'].items() if c.startswith('5'))
                if old['selected'] or old['crawlers'] or old_errors>=10:
                    older_hits+=1
                    print('  Ранее (до 60 мин, ограниченная выборка): %d ошибок 5xx, %d подозрительных групп. Старые данные не применяются как текущая защита.'%(old_errors,len(old['selected'])+len(old['crawlers'])))
                    for g in old['selected'][:3]:
                        print('  Всплеск %s-%s UTC: %d запросов, %d IP из лога, %d ошибок 5xx, пик %d/мин'%(time.strftime('%H:%M:%S',time.gmtime(g['window_start'])),time.strftime('%H:%M:%S',time.gmtime(g['window_end'])),g['requests'],g['ips'],g['errors'],g['peak']))
                    for g in old['crawlers'][:3]: print('  Ранее: краулер %s, %d запросов, пик %d/мин'%(g['name'],g['requests'],g['peak']))
        if VERBOSE or HISTORY or not AUTO_SCAN:
            print('LOG %s requests=%d dynamic=%d already_rejected=%d suspicious=%d' % (p,result['total'],result['dynamic'],result['rejected'],score))
            for g in result['selected']:
                print('  PROFILE requests=%d unique_ips=%d peak/%s=%d route=%s UA=%s' % (g['requests'],g['ips'],'5s' if g.get('early') else 'min',g['peak'],g['route'],g['ua']))
            for g in result['crawlers']:
                print('  CRAWLER name=%s requests=%d peak/min=%d'%(g['name'],g['requests'],g['peak']))
            if result.get('top_routes'): print('  TOP_URL:',json.dumps(result['top_routes']))
            if result['hot_ips']: print('  TOP_DYNAMIC_LOG_IPS (not a blocklist):',', '.join('%s=%d'%x for x in result['hot_ips']))
            print('  HTTP_STATUS',json.dumps(result['codes'],sort_keys=True),'METHODS',json.dumps(result['methods'],sort_keys=True))
            for g in result['profiles']:
                if g['requests']>=10 or g['errors']:
                    print('  UA_EVIDENCE requests=%d unique_ips=%d dynamic=%d 5xx=%d peak_dynamic/min=%d UA=%s'%(g['requests'],g['ips'],g['dynamic'],g['errors'],g['peak'],g['ua']))
            if WORDPRESS: print('  WP_ROUTES',json.dumps(result['wp_routes'],sort_keys=True),'(REST/admin excluded from automatic rate policy)')
            if HISTORY:
                for stamp,n,errors in result['minutes']: print('  MINUTE_UTC %s requests=%d 5xx=%d'%(stamp,n,errors))
        if VERIFY_DNS:
            for (provider,ip),n in result['search_ips']:
                key=(provider,ip)
                if key not in dns_cache and len(dns_cache)<SEARCH_LIMIT: dns_cache[key]=verify_search(provider,ip)
                print('SEARCH_DNS provider=%s ip=%s requests=%d status=%s (logged address only)'%(provider,ip,n,dns_cache.get(key,'not-checked-budget')))
        if score and (d not in best or score>best[d][0]): best[d]=(score,result)
    if deadline is not None and monotonic_now()>=deadline: SCAN_PARTIAL=True
    if SCAN_PARTIAL: print('WARNING: scan time or capacity limit reached; report is partial; no protection will be applied. Use --domain --quick or increase --scan-seconds.')
    if AUTO_SCAN and not HISTORY:
        print('\n=== ИТОГ ===')
        print('Проверено доменов: %d | с признаками аномалий: %d | с текущими кандидатами защиты: %d | с недавними признаками: %d'%(checked,warnings,len(best),older_hits))
        if not checked: print('Нет доступных свежих доменных логов; это не подтверждает отсутствие флуда.')
        print('Ограниченная выборка HTTP; не проверяет весь сетевой трафик. Отдельные IP/пути/404/методы — диагностика, не автоматический бан.')
    MENU_HINTS.sort(key=lambda x:(-x[0],x[1],x[2]))
    return sorted(best.values(),key=lambda x:(-x[0],x[1]['domain']))

def trusted_dir(p):
    # Reject symlinks and writable-by-nonroot ancestors; do not modify unsafe paths.
    p=os.path.abspath(p)
    while True:
        st=os.lstat(p)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o022:
            fail('Unsafe configuration/state directory: '+p)
        if p=='/': break
        p=os.path.dirname(p)

def fsync_directory(path):
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_DIRECTORY',0))
    try: os.fsync(fd)
    finally: os.close(fd)

def atomic_new(path, data, mode=0o644):
    parent=os.path.dirname(path); trusted_dir(parent)
    if os.path.lexists(path): fail('Will not overwrite '+path)
    fd,tmp=tempfile.mkstemp(prefix='.sg-stage-',dir=parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); f.write(data); f.flush(); os.fsync(f.fileno())
        os.link(tmp,path) # Atomic, fails if destination already exists.
        try: fsync_directory(parent)
        except BaseException:
            os.unlink(path); raise
    finally: os.unlink(tmp)

def finish_manifest(path,record):
    # All file writes are recorded before apply. A pending journal is never
    # advertised as verified protection even after an abrupt disconnect.
    parent=os.path.dirname(path); trusted_dir(parent)
    old=json.dumps(record).encode('ascii')
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077 or read_bytes(path)!=old: fail('Pending transaction journal changed')
    committed=dict(record); committed['phase']='active'
    if 'measurement' in committed:
        committed['measurement']=dict(committed['measurement']); committed['measurement']['recorded_at']=int(time.time())
    fd,tmp=tempfile.mkstemp(prefix='.sg-state-',dir=parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),0o600); f.write(json.dumps(committed).encode('ascii')); f.flush(); os.fsync(f.fileno())
        os.rename(tmp,path); fsync_directory(parent)
    finally:
        if os.path.lexists(tmp): os.unlink(tmp)

def validate_reload_command(info,binary):
    # Accept only a single conventional nginx -s reload or kill -HUP
    # systemd action, never a shell, restart, or a custom helper.
    if info.count('{ path=')!=1: fail('Unknown nginx ExecReload action')
    match=re.search(r'\{ path=([^ ;}]+)\s*;\s*argv\[\]=(.*?)\s*;\s*ignore_errors=no(?:\s*;|\s*\})',info,re.S)
    if not match: fail('Cannot verify nginx ExecReload command')
    path,args=match.groups()
    argv=args.strip().split(None,1)
    if len(argv)!=2 or not argv[0].startswith('/') or os.path.realpath(argv[0])!=os.path.realpath(path):
        fail('Unexpected nginx reload executable')
    tail=argv[1].strip()
    if os.path.realpath(path)==binary:
        # nginx packages commonly include these two harmless global options.
        tail=re.sub(r'-g\s+["\']?\s*daemon\s+on\s*;\s*master_process\s+on\s*;\s*["\']?\s*','',tail).strip()
        if tail=='-s reload': return
    if os.path.realpath(path) in ('/usr/bin/kill','/bin/kill') and re.match(r'^(?:-s\s+HUP|-HUP)\s+["\']?\$[{]?MAINPID[}]?["\']?$',tail): return
    fail('Nonstandard nginx ExecReload; manual integration required')

def validate_nginx_runtime():
    # A panel can ship another Nginx binary or use a custom -c/-p. Never
    # validate one configuration and reload a different running instance.
    info=required(['systemctl','show','-p','MainPID','nginx'],5)
    m=re.match(r'^MainPID=([1-9][0-9]*)$',info.strip())
    if not m: fail('Cannot confirm running nginx master PID')
    pid=m.group(1)
    binary=next((os.path.realpath(os.path.join(p,'nginx')) for p in os.environ.get('PATH','').split(':')
                 if p.startswith('/') and os.path.isfile(os.path.join(p,'nginx')) and os.access(os.path.join(p,'nginx'),os.X_OK)),None)
    actual=os.readlink('/proc/'+pid+'/exe')
    if not binary or actual!=binary: fail('Running nginx executable differs from PATH nginx; no changes')
    cmd=decode(read_bytes('/proc/'+pid+'/cmdline',65536)).replace('\x00',' ').strip()
    if 'nginx: master process' not in cmd or re.search(r'(?:^|\s)-[cp](?:\s|\S|$)',cmd):
        fail('Custom nginx master configuration/prefix cannot be confirmed')
    if re.search(r'(?:^|\s)-g(?:\s|$)',cmd):
        extra=re.split(r'(?:^|\s)-g\s+',cmd,1)[-1].strip().strip('"\'')
        if re.sub(r'\b(?:daemon|master_process)\s+(?:on|off)\s*;','',extra).strip(): fail('Custom nginx global directives; manual review required')
    validate_reload_command(required(['systemctl','show','-p','ExecReload','nginx'],5),binary)
    return pid

def nginx_dump():
    required(['nginx','-t']); return required(['nginx','-T'])

def sections(dump):
    parts=re.split(r'^# configuration file ([^\n]+):\s*\n',dump,flags=re.M)
    return [(parts[i],parts[i+1]) for i in range(1,len(parts)-1,2)]

def nginx_server_blocks(body):
    # Tokenize existing configuration; only top-level directives belonging to
    # a real HTTP server block are eligible. No edits to existing vhost files.
    token=re.compile(r'''#[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[{};]|[^\s{};#]+''')
    stack=[]; words=[]; blocks=[]; includes=[]
    for m in token.finditer(body):
        t=m.group(0)
        if t.startswith('#'): continue
        if t=='{':
            if not words: fail('Unrecognized nginx block')
            stack.append({'name':words[0],'direct':[],'parents':[x['name'] for x in stack]}); words=[]
        elif t=='}':
            if not stack or words: fail('Unrecognized nginx nesting')
            f=stack.pop()
            if f['name']=='server' and f['parents'] in ([],['http']): blocks.append(f['direct'])
        elif t==';':
            clean=[x[1:-1] if len(x)>=2 and x[0]==x[-1] and x[0] in ('"',"'") else x for x in words]
            if clean and clean[0]=='include' and len(clean)==2: includes.append(clean[1])
            if stack and clean: stack[-1]['direct'].append(clean)
            words=[]
        else: words.append(t)
    if stack or words: fail('Unrecognized nginx configuration nesting')
    return blocks,includes

def global_http_slot(dump,domain):
    docs=sections(dump)
    if not docs: fail('Cannot identify nginx main config')
    body=docs[0][1]
    token=re.compile(r'''#[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[{};]|[^\s{};#]+''')
    stack=[]; words=[]; http=[]
    for match in token.finditer(body):
        v=match.group(0)
        if v.startswith('#'): continue
        if v=='{':
            if not words: fail('Unknown nginx main configuration')
            stack.append(words[0]); words=[]
        elif v=='}':
            if not stack or words: fail('Invalid nginx main nesting')
            stack.pop()
        elif v==';':
            if stack==['http'] and len(words)==2 and words[0]=='include': http.append(words[1].strip('"\''))
            words=[]
        else: words.append(v)
    if stack or words: fail('Invalid nginx main configuration')
    all_patterns=[]
    for _,section in docs: all_patterns.extend(nginx_server_blocks(section)[1])
    if any(not os.path.isabs(x) and any(c in x for c in '*?[') for x in all_patterns):
        fail('Relative wildcard include may overlap managed configuration; manual review required')
    for root in GLOBAL_ROOTS:
        pattern=root+'/*.conf'
        if http.count(pattern)!=1: continue
        names=[os.path.join(root,'server-guard-'+hashlib.sha256(domain.encode('ascii')).hexdigest()[:16]+'.conf'),
               os.path.join(root,'server-guard-http-settings.conf')]
        if all([x for x in all_patterns if fnmatch.fnmatchcase(name,x)]==[pattern] for name in names):
            trusted_dir(root); return root
    fail('No unique root-owned HTTP include for Server Guard; no files written')

def parse_listener(words):
    if len(words)<2 or 'default_server' in words[2:] or 'default' in words[2:]: fail('Default or invalid vhost listener')
    value=words[1]
    m=re.match(r'^(?:(\d{1,3}(?:\.\d{1,3}){3}|\*):)?(80|443)$',value)
    if m:
        ip,port=m.groups()
        if ip not in (None,'*','0.0.0.0') and not ip_bytes(ip): fail('Invalid IPv4 listener')
        return (ip if ip not in (None,'*','0.0.0.0') else '127.0.0.1',int(port))
    m=re.match(r'^\[([0-9a-fA-F:]+)\]:(80|443)$',value)
    if m:
        ip,port=m.groups(); parsed=ip_bytes(ip)
        if parsed and parsed[0]==socket.AF_INET6: return ('::1' if ip=='::' else ip,int(port))
    fail('Non-web or unsupported listener; automatic protection refused: '+value)

def target_includes(dump,domain):
    de=re.escape(domain); user=r'[A-Za-z0-9_-]+'
    allowed=re.compile(r'^/home/'+user+r'/conf/web/(?:(?:s?nginx\.'+de+r'\.conf\*?)|(?:'+de+r'/nginx(?:\.ssl)?\.conf_?\*))$')
    results=[]; patterns=[]; possible=[]; documents=dict(sections(dump))
    for file,body in sections(dump):
        # If a file contains only included fragment directives, parse those as
        # well to find overlap. Unknown syntax causes conservative refusal.
        blocks,inc=nginx_server_blocks(body); patterns.extend(inc)
        possible.extend((file,b) for b in blocks)
    for file,direct in possible:
        names=[x[1:] for x in direct if x[0]=='server_name']
        if not any(domain in n for n in names): continue
        if len(names)!=1 or not set(names[0]).issubset({domain,'www.'+domain}): fail('Shared or ambiguous vhost: '+file)
        protect_target(domain,documents[file])
        declared=[x[1] for x in direct if x[0]=='include' and len(x)==2]
        matches=[p for p in declared if (p.endswith('*') and allowed.match(p)) or (EXTRA_INCLUDE and p==EXTRA_INCLUDE) or (not EXTRA_INCLUDE and p.endswith('/*.conf') and domain in p.split('/'))]
        if len(matches)!=1: fail('No unique supported vhost include: '+file)
        pattern=matches[0]
        dest=pattern[:-6]+'server_guard.conf' if pattern.endswith('/*.conf') else pattern[:-1]+('server_guard' if pattern.endswith('_*') else '_server_guard')
        if not os.path.isabs(dest) or patterns.count(pattern)!=1: fail('Shared or relative include: '+pattern)
        if any(other!=pattern and fnmatch.fnmatchcase(dest,other) for other in patterns): fail('Overlapping include patterns for '+dest)
        listeners=[parse_listener(x) for x in direct if x[0]=='listen']
        if not listeners: fail('No supported HTTP(S) listener: '+file)
        if any(p==dest for p,_ in results): fail('Duplicate vhost destination')
        results.extend((dest,listener) for listener in sorted(set(listeners)))
    if not results: fail('No supported active vhost for '+domain)
    return results

def safe_regex(ua):
    if not eligible_ua(ua): fail('Unsafe UA profile')
    return ''.join('['+c+']' if c in '.()+ ' and c!=' ' else c for c in ua)

def panel_scope_path(domain,path):
    name=re.escape(domain)
    if re.match(r'^/etc/nginx/fastpanel2-sites/[A-Za-z0-9_-]+/'+name+r'[.]conf$',path): return 'FastPanel'
    if re.match(r'^/etc/nginx/vhosts/[A-Za-z0-9_-]+/'+name+r'[.]conf$',path): return 'ISPmanager'
    if re.match(r'^/www/server/panel/vhost/nginx/'+name+r'[.]conf$',path): return 'aaPanel'
    if re.match(r'^/home/[A-Za-z0-9_-]+/conf/web/'+name+r'/nginx(?:[.]ssl)?[.]conf$',path): return 'Hestia'
    if re.match(r'^/home/[A-Za-z0-9_-]+/conf/web/(?:s?nginx[.]'+name+'|'+name+r'[.]nginx)[.]conf$',path): return 'Vesta/Hestia'
    return None

def fastpanel_targets(dump,domain):
    # Recognized FastPanel layout: create a host-scoped HTTP policy, never
    # overwrite panel-owned vhosts/includes. Existing rate policies cause refusal.
    allowed=re.compile(r'^/etc/nginx/fastpanel2-sites/[A-Za-z0-9_-]+/'+re.escape(domain)+r'[.]conf$')
    targets=[]; have_application=False
    for file,body in sections(dump):
        blocks,_=nginx_server_blocks(body)
        for direct in blocks:
            names=[x[1:] for x in direct if x[0]=='server_name']
            if not any(domain in n for n in names): continue
            panel=panel_scope_path(domain,file)
            if not panel or len(names)!=1 or not names[0] or names[0][0]!=domain or not set(names[0]).issubset({domain,'www.'+domain}): fail('Ambiguous or unsupported panel vhost: '+file)
            protect_target(domain,body)
            redirects=[x for x in direct if x[0]=='return' and len(x)>=2 and x[1] in ('301','302','307','308')]
            if not redirects:
                if panel=='FastPanel' and [x for x in direct if x==['include',file[:-5]+'.includes']]!=[['include',file[:-5]+'.includes']]:
                    fail('Expected dedicated FastPanel include missing: '+file)
                if panel=='ISPmanager' and not any(x[0]=='root' or x[:2]==['set','$root_path'] or (x[0]=='include' and len(x)==2 and '/vhosts-resources/'+domain+'/' in x[1]) for x in direct): fail('Unrecognized ISPmanager application layout')
                if panel=='aaPanel' and not any(x[0]=='root' for x in direct): fail('Unrecognized aaPanel application layout')
                if panel in ('Hestia','Vesta/Hestia') and not any(x[0]=='root' or (x[0]=='include' and len(x)==2 and domain in x[1] and x[1].startswith('/home/')) for x in direct): fail('Unrecognized Hestia/Vesta layout')
                have_application=True
            listeners=[parse_listener(x) for x in direct if x[0]=='listen']
            if not listeners: fail('No supported panel listener: '+file)
            targets.extend((file,l) for l in sorted(set(listeners)))
    if not targets or not have_application: fail('No dedicated FastPanel application vhost for '+domain)
    if len(set(l for _,l in targets))!=len(targets): fail('Ambiguous FastPanel listeners')
    return targets

def rate_snippet(tag,shared=False):
    rows=['# Managed by Server Guard '+VERSION,'limit_req zone='+tag+'_zone burst='+str(max(2,RATE*2))+' nodelay;']
    if not shared:
        rows.append('limit_req_status 429;')
        if OBSERVE: rows.append('limit_req_dry_run on;')
    return rows

def proxy_config_files(domain,profiles,targets,http_scope=False,shared=False):
    if not PROXY_IP or not profiles or POLICY!='rate' or ALLOW: fail('Proxy profile requires explicit IP, rate policy and exact routes')
    tag='sg_'+hashlib.sha256(domain.encode('ascii')).hexdigest()[:16]
    path=os.path.join(GLOBAL,'server-guard-'+tag[3:]+'.conf')
    # Both effective server and requested host must match. Nonmatches have
    # an empty key; the proxy address is a selector, not a per-user identity.
    host=domain.replace('.', '[.]')
    peer=PROXY_IP.replace('.', '[.]')
    rows=['# Managed by Server Guard '+VERSION,
          'map "$server_name:$host:$remote_addr:$request_method:$request_uri:$http_user_agent" $'+tag+'_key {',
          '    default "";']
    seen=set()
    for g in profiles:
        ua,route=g['ua'],g['route']
        if g.get('proxy')!=PROXY_IP or not ROUTE.match(route) or protected_path(route) or not eligible_ua(ua): fail('Unsafe proxy profile')
        if (ua,route) in seen: continue
        seen.add((ua,route))
        rows.append('    "~^(?:www[.])?'+host+':(?:www[.])?'+host+':'+peer+':(?:GET|HEAD):'+route.replace('.','[.]')+'(?:[?][^ ]*)?:'+safe_regex(ua)+'$" flood;')
    rows+=['}','limit_req_zone $'+tag+'_key zone='+tag+'_zone:1m rate='+str(RATE)+'r/s;']
    snippet=rate_snippet(tag,shared)
    if http_scope: rows+=snippet
    files=[(path,('\n'.join(rows)+'\n').encode('ascii'))]
    if not http_scope: files.extend((p,('\n'.join(snippet)+'\n').encode('ascii')) for p in sorted(set(x[0] for x in targets)))
    return files

def fastpanel_config_files(domain,profiles,targets,crawlers):
    if POLICY!='rate': fail('FastPanel no-overwrite adapter supports rate policy only')
    if PROXY_IP: return proxy_config_files(domain,profiles,targets,True,True)
    # Reuse the existing signature/exclusion/allowlist generator; scope its
    # bucket to exact host plus effective server before HTTP inheritance.
    tag='sg_'+hashlib.sha256(domain.encode('ascii')).hexdigest()[:16]
    files=config_files(domain,profiles,[('unused',targets[0][1])],crawlers)
    global_path,body=files[0]
    if is_behavior(profiles):
        # The route map already binds both host and effective server. Its key
        # can be binary, so never feed it through the literal 'flood' map.
        return [(global_path,body+('\n'.join(rate_snippet(tag,True))+'\n').encode('ascii'))]
    old='limit_req_zone $'+tag+'_key '
    scope_map='\n'.join(['map "$server_name:$host:$'+tag+'_key" $'+tag+'_scoped {','    default "";',
                       '    "'+domain+':'+domain+':flood" flood;',
                       '    "'+domain+':www.'+domain+':flood" flood;','}'])
    body=decode(body)
    if body.count(old)!=1: fail('Unexpected rate generator output')
    body=body.replace(old,scope_map+'\nlimit_req_zone $'+tag+'_scoped ')
    return [(global_path,(body+'\n'.join(rate_snippet(tag,True))+'\n').encode('ascii'))]

RATE_DIRECTIVE=re.compile(r'(?m)(?:^|[;{}])\s*limit_req(?:_zone|_status|_dry_run|_log_level)?\s+')

def is_fastpanel_plan(domain,targets):
    pattern=re.compile(r'^/etc/nginx/fastpanel2-sites/[A-Za-z0-9_-]+/'+re.escape(domain)+r'[.]conf$')
    return bool(targets) and all(panel_scope_path(domain,p) for p,_ in targets)

def shared_settings(mode,root=None):
    root=root or GLOBAL
    if root not in GLOBAL_ROOTS and root!=GLOBAL: fail('Unknown managed HTTP include root')
    # Stable format for co-owned settings, independent of script version.
    if mode not in ('observe','rate'): fail('Invalid shared HTTP mode')
    rows=['# Managed by Server Guard shared HTTP settings v1','limit_req_status 429;']
    if mode=='observe': rows.append('limit_req_dry_run on;')
    return (os.path.join(root,'server-guard-http-settings.conf'),('\n'.join(rows)+'\n').encode('ascii'))

def validate_shared(entry,mode):
    if not isinstance(entry,(tuple,list)) or len(entry)!=2: fail('Invalid shared settings entry')
    path,body=shared_settings(mode,os.path.dirname(entry[0]))
    if entry[0]!=path or entry[1]!=decode(body):
        fail('Invalid shared HTTP settings in manifest')
    return path,body

def verified_managed_file(path,body):
    trusted_dir(os.path.dirname(path))
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o022 or read_bytes(path)!=body:
        fail('Managed configuration changed: '+path)

def shared_inventory():
    if not os.path.lexists(STATE): return []
    trusted_dir(STATE)
    paths=glob.glob(os.path.join(STATE,'*.json'))
    profiles=managed_profiles()
    if len(paths)!=len(profiles): fail('Cannot verify all manifests; shared HTTP changes refused')
    found=[]
    for name,data,_ in profiles:
        if 'shared' in data:
            validate_shared(data['shared'],data.get('mode'))
            found.append((name,data))
    return found

def shared_rate_plan(dump,domain):
    # Only verified managed policies with separate host keys and one shared
    # mode may coexist. Never override an external rule or mix modes.
    mode='observe' if OBSERVE else 'rate'
    path,body=shared_settings(mode)
    inventory=shared_inventory()
    if len(inventory)>=MAX_SHARED_PROFILES: fail('Shared profile limit reached; remove unused policies first')
    owned={}
    for name,data in inventory:
        if data['shared'][0]!=path or data.get('phase')=='pending': fail('Existing policy uses another root or is incomplete; rollback first')
        if name==domain: fail('Existing HTTP policy for this domain; rollback first')
        if data.get('mode')!=mode: fail('Existing FastPanel HTTP policies use another mode; observe and enforce cannot be mixed')
        entries=data['files']
        expected=os.path.join(GLOBAL,'server-guard-'+hashlib.sha256(name.encode('ascii')).hexdigest()[:16]+'.conf')
        if len(entries)!=1 or not isinstance(entries[0],(tuple,list)) or len(entries[0])!=2 or entries[0][0]!=expected:
            fail('Invalid FastPanel HTTP profile manifest: '+name)
        p,raw=entries[0]; content=raw.encode('ascii')
        verified_managed_file(p,content); owned[p]=content
    if inventory:
        verified_managed_file(path,body); owned[path]=body
    elif os.path.lexists(path): fail('Orphaned shared HTTP settings; inspect state before applying')
    seen=set()
    for p,section in sections(dump):
        if RATE_DIRECTIVE.search(section):
            if p not in owned: fail('Existing unmanaged limit_req configuration: '+p)
            if section.rstrip('\n')!=decode(owned[p]).rstrip('\n'):
                fail('Loaded managed rate configuration does not match manifest: '+p)
            seen.add(p)
    if seen!=set(owned): fail('Cannot verify loaded managed HTTP settings and profiles')
    if RATE_DIRECTIVE.search(dump) and not seen: fail('Unrecognized existing rate configuration')
    return [] if inventory else [(path,body)]

def route_scope(profile):
    if profile.get('peer'): return 'single-source'
    if profile.get('peers'): return 'shared-sources'
    return 'shared-route' if profile.get('shared_route') else 'per-address'

def behavior_config_files(domain,profiles,targets,crawlers):
    if (len(profiles)!=1 or profiles[0].get('kind')!='route' or POLICY!='rate'
            or BACKEND!='nginx' or crawlers or PROXY_IP or ALLOW or not valid_domain(domain)):
        fail('Route-wide candidate requires one exact route, Nginx rate, no mixed profiles or allowlist')
    route=profiles[0]['route']; peer=profiles[0].get('peer')
    if not ROUTE.match(route) or protected_path(route): fail('Unsafe route')
    peers=profiles[0].get('peers')
    if peers is not None and (peer or not 2<=len(peers)<=128 or len(set(peers))!=len(peers)):
        fail('Invalid repeated source group')
    if (peer or peers) and profiles[0].get('shared_route'): fail('Cannot widen a source-specific rule')
    bucket='$binary_remote_addr' if route_scope(profiles[0])=='per-address' else 'flood'
    addresses=peers or ([peer] if peer else [])
    for addr in addresses:
        parsed=ip_bytes(addr)
        if not parsed or socket.inet_ntop(parsed[0],parsed[1])!=addr: fail('Invalid logged source selector')
    tag='sg_'+hashlib.sha256(domain.encode('ascii')).hexdigest()[:16]
    host=domain.replace('.','[.]')
    rows=['# Managed by Server Guard '+VERSION,
          'map $request_uri $'+tag+'_query_safe {','    default 1;',
          '    "~*'+BEHAVIOR_QUERY_PATTERN+'" 0;','    "~[?].*%" 0;','}']
    if addresses:
        rows+=['geo $remote_addr $'+tag+'_peer {','    default 0;']
        rows.extend('    '+addr+' 1;' for addr in addresses)
        rows.append('}')
    else:
        rows+=['map $host $'+tag+'_peer {','    default 1;','}']
    rows+=['map "$server_name:$host:$'+tag+'_peer:$'+tag+'_query_safe:$request_method:$request_uri" $'+tag+'_key {',
          '    default "";',
          '    "~^(?:www[.])?'+host+':(?:www[.])?'+host+':1:1:(?:GET|HEAD):'+route.replace('.','[.]')+'(?:[?].*)?$" '+bucket+';',
          '}','limit_req_zone $'+tag+'_key zone='+tag+'_zone:1m rate='+str(RATE)+'r/s;']
    files=[(os.path.join(GLOBAL,'server-guard-'+tag[3:]+'.conf'),('\n'.join(rows)+'\n').encode('ascii'))]
    files.extend((p,('\n'.join(rate_snippet(tag))+'\n').encode('ascii')) for p in sorted(set(x[0] for x in targets)))
    return files

def config_files(domain, profiles, targets, crawlers=()):
    if is_behavior(profiles): return behavior_config_files(domain,profiles,targets,crawlers)
    key=hashlib.sha256(domain.encode('ascii')).hexdigest()[:16]
    tag='sg_'+key; global_path=os.path.join(GLOBAL,'server-guard-'+key+'.conf')
    # Regex entries bypass map hash size issues on old Nginx.
    rows=['# Managed by Server Guard '+VERSION,'map $http_user_agent $'+tag+'_ua {','    default 0;']
    for g in profiles: rows.append('    "~^'+safe_regex(g['ua'])+'$" 1;')
    rows+=['}','map $uri $'+tag+'_management_normalized {','    default 0;','    "~*'+MANAGEMENT_PATTERN+'" 1;','}',
           'map $request_uri $'+tag+'_management_original {','    default 0;','    "~*'+MANAGEMENT_PATTERN+'" 1;','    "~^/[^?]*%" 1;','    "~^/[^?]*[.][.]" 1;','}',
           'map "$'+tag+'_management_normalized:$'+tag+'_management_original" $'+tag+'_management {','    default 1;','    "0:0" 0;','}']
    if WORDPRESS:
        rows+=['map "$request_method:$request_uri" $'+tag+'_php {','    default 0;','    "~*[?&]rest_route=" 0;','    "~*^(GET|HEAD):'+WP_PATTERN[1:]+'" 1;','}']
    else:
        rows+=['map "$request_method:$request_uri" $'+tag+'_php {','    default 0;','    "~*^(GET|HEAD):/[^?]*[.]php(?:/|[?]|$)" 1;','}']
    rows+=['map "$'+tag+'_ua:$'+tag+'_php" $'+tag+'_block {','    default 0;','    "1:1" 1;','}']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['map $http_user_agent $'+tag+'_crawler {','    default 0;','    "~*(Googlebot|Yandex|Bingbot|DuckDuckBot)" 0;','    "~*(?<![A-Za-z0-9_-])('+ '|'.join(crawlers) +')(?![A-Za-z0-9_-])" 1;','}']
    rows+=['geo $remote_addr $'+tag+'_allow {','    default 0;']
    for ip in ALLOW: rows.append('    '+ip+' 1;')
    rows+=['}']
    rows+=['map "$'+tag+'_allow:$'+tag+'_block:$'+tag+'_management" $'+tag+'_deny {','    default 0;','    "0:1:0" 1;','}']
    if crawlers:
        if WORDPRESS:
            rows+=['map "$'+tag+'_allow:$'+tag+'_crawler:$'+tag+'_php:$'+tag+'_management" $'+tag+'_named {','    default 0;','    "0:1:1:0" 1;','}']
        else:
            rows+=['map "$'+tag+'_allow:$'+tag+'_crawler:$'+tag+'_management" $'+tag+'_named {','    default 0;','    "0:1:0" 1;','}']
    if POLICY=='rate':
        if crawlers:
            rows+=['map "$'+tag+'_deny:$'+tag+'_named" $'+tag+'_key {','    default "";','    "1:0" flood;','    "0:1" flood;','    "1:1" flood;','}']
        else:
            rows+=['map $'+tag+'_deny $'+tag+'_key {','    default "";','    1 flood;','}']
        rows+=['limit_req_zone $'+tag+'_key zone='+tag+'_zone:1m rate='+str(RATE)+'r/s;']
        snippet=['# Managed by Server Guard '+VERSION,'limit_req zone='+tag+'_zone burst='+str(max(2,RATE*2))+' nodelay;','limit_req_status 429;']
        if OBSERVE: snippet.append('limit_req_dry_run on;')
    else:
        snippet=['# Managed by Server Guard '+VERSION,'if ($'+tag+'_deny = 1) { return 403; }']
    if crawlers and POLICY=='block': snippet.append('if ($'+tag+'_named = 1) { return 403; }')
    files=[(global_path, ('\n'.join(rows)+'\n').encode('ascii'))]
    files.extend((p,('\n'.join(snippet)+'\n').encode('ascii')) for p in sorted(set(x[0] for x in targets)))
    return files

def http_probe(domain, listener, ua, route):
    ip,port=listener
    if not valid_domain(domain) or port not in (80,443) or not ip_bytes(ip) or not route.startswith('/') or any(c in route for c in ('\r','\n',' ')): fail('Unsafe health probe')
    address='['+ip+']' if ':' in ip else ip
    url=('https' if port==443 else 'http')+'://'+domain+route
    rc,out,_=command(['curl','-q','--noproxy','*','-ksS','--connect-timeout','4','--max-time','12','-o','/dev/null','-w','%{http_code} %{time_total}','--resolve','%s:%d:%s'%(domain,port,address),'-A',ua,url],15)
    return out.strip() if not rc and re.match(r'^\d{3} [0-9.]+$',out.strip()) else '000 timeout/error'

def available_cpus():
    try: cpus=float(len(os.sched_getaffinity(0)))
    except (AttributeError,OSError):
        try: cpus=float(os.sysconf('SC_NPROCESSORS_ONLN'))
        except (AttributeError,OSError,ValueError): return None
    if cpus<=0: return None
    # Common cgroup v2 and v1 layouts. Check visible parent limits as well.
    groups=[('/sys/fs/cgroup',True),('/sys/fs/cgroup/cpu',False),('/sys/fs/cgroup/cpu,cpuacct',False)]
    try:
        with open('/proc/self/cgroup') as f:
            entries=[entry.strip().split(':',2) for entry in f]
    except (OSError,IOError): entries=[]
    for root,v2 in groups:
        paths=set([root])
        for entry in entries:
            if len(entry)!=3: continue
            if v2 and entry[1]: continue
            if not v2 and 'cpu' not in entry[1].split(','): continue
            parts=entry[2].strip('/').split('/')
            if '..' in parts: continue
            path=root
            for part in parts[:64]:
                if part:
                    path=os.path.join(path,part)
                    paths.add(path)
        for path in paths:
            try:
                if v2:
                    with open(path+'/cpu.max') as f: quota,period=f.read(128).split()
                else:
                    with open(path+'/cpu.cfs_quota_us') as f: quota=f.read(128)
                    with open(path+'/cpu.cfs_period_us') as f: period=f.read(128)
                if int(quota)>0 and int(period)>0: cpus=min(cpus,float(quota)/int(period))
            except (OSError,IOError,ValueError,OverflowError): pass
    return cpus

def load_report():
    try: la=os.getloadavg()[0]
    except (AttributeError,OSError): return
    cpus=available_cpus()
    if not cpus: return
    print('LOAD_1M=%.2f CPU_CAPACITY=%.3g LOAD_PER_CPU=%.2f'%(la,cpus,la/cpus))
    if la>=cpus:
        print('Высокая системная нагрузка относительно доступных CPU. Проверьте очередь задач и ожидание I/O. Причина может быть вне сайта.')

def cpu():
    def counters():
        with open('/proc/stat') as f: a=list(map(int,f.readline().split()[1:9]))
        return a
    a=counters(); time.sleep(1); b=counters(); dif=[y-x for x,y in zip(a,b)]; total=sum(dif)
    if total<=0: return None
    busy=100.0*sum(dif[i] for i in (0,1,2,5,6))/total
    with open('/proc/loadavg') as f: load=f.read().strip()
    print('CPU busy=%.1f%% iowait=%.1f%% steal=%.1f%% load=%s'%(busy,100.0*dif[4]/total,100.0*dif[7]/total,load))
    return busy

def state_setup():
    trusted_dir('/var/lib')
    try: os.mkdir(STATE,0o700)
    except OSError as e:
        if e.errno!=errno.EEXIST: raise
    trusted_dir(STATE)
    fd=os.open(os.path.join(STATE,'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe Server Guard lock')
        try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except (IOError,OSError): fail('Another Server Guard change is in progress')
        return fd
    except BaseException:
        os.close(fd); raise

def manifest(domain): return os.path.join(STATE,domain+'.json')
def rollback_files(files):
    for p,data in files:
        if os.path.lexists(p): verified_managed_file(p,data)
    for p,data in reversed(files):
        if os.path.lexists(p):
            trusted_dir(os.path.dirname(p)); st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=data: fail('Changed file, refusing to remove: '+p)
            os.unlink(p); fsync_directory(os.path.dirname(p))


def apache_runtime():
    for svc,ctl in [('apache2','apache2ctl'),('httpd','apachectl')]:
        try:
            rc,_,_=command(['systemctl','is-active',svc])
            if rc==0: return svc,ctl
        except GuardError: continue
    fail('No active supported Apache systemd service')

def apache_snapshot():
    svc,ctl=apache_runtime()
    required([ctl,'-t'])
    modules=required([ctl,'-M'])
    if 'rewrite_module' not in modules: fail('Apache mod_rewrite is not loaded')
    raw=required([ctl,'-t','-D','DUMP_INCLUDES'])
    paths=re.findall(r'(?m)^\s*\((?:\*|[0-9]+)\)\s+(/[^\n]+)$',raw)
    # apachectl often writes dump to stderr; command() preserves both streams.
    if not paths:
        rc,out,err=command([ctl,'-t','-D','DUMP_INCLUDES'])
        if rc: fail('Apache include dump failed')
        paths=re.findall(r'(?m)^\s*\((?:\*|[0-9]+)\)\s+(/[^\n]+)$',out+'\n'+err)
    if not paths or len(paths)>200: fail('Apache include inventory missing or too large')
    docs=[]; size=0
    for p in paths:
        p=p.strip()
        st=os.stat(p)
        if not stat.S_ISREG(st.st_mode) or st.st_size>2*1024*1024: fail('Unsupported Apache configuration file')
        size+=st.st_size
        if size>8*1024*1024: fail('Apache configuration exceeds inspection budget')
        docs.append((p,decode(read_bytes(p))))
    return svc,ctl,docs

def apache_plan(domain,profiles,crawlers):
    if POLICY!='block' or ALLOW: fail('Apache adapter supports explicit --policy block without IP allowlist only')
    try:
        rc,_,_=command(['systemctl','is-active','nginx'])
        if rc==0: fail('Nginx is active; use the frontend instead of Apache')
    except GuardError as e:
        if 'frontend' in str(e): raise
    svc,ctl,docs=apache_snapshot()
    targets=[]; all_patterns=[]
    for p,body in docs:
        all_patterns.extend(re.findall(r'(?im)^\s*Include(?:Optional)?\s+["\']?([^"\'\s]+)',body))
        for m in re.finditer(r'(?ims)^\s*<VirtualHost\s+([^>\n]+)>\s*\n(.*?)^\s*</VirtualHost\s*>',body):
            addr,block=m.groups()
            names=re.findall(r'(?im)^\s*ServerName\s+([^#\s]+)',block)
            if domain not in names: continue
            aliases=[]
            for value in re.findall(r'(?im)^\s*ServerAlias\s+([^#\n]+)',block): aliases.extend(value.split())
            if names!=[domain] or not set(aliases).issubset({domain,'www.'+domain}): fail('Shared Apache vhost')
            protect_target(domain,block)
            # Reject nested sections around the include; no .htaccess writes.
            depth=0; candidates=[]
            for line in block.splitlines():
                line=line.strip()
                if not line or line.startswith('#'): continue
                if line.startswith('</'): depth-=1; continue
                if line.startswith('<'): depth+=1; continue
                if depth!=0: continue
                match=re.match(r'(?i)^IncludeOptional\s+["\']?(/[^"\'\s]+/[*]\.conf)["\']?\s*$',line)
                if match:
                    pattern=match.group(1)
                    if pattern==EXTRA_INCLUDE or (not EXTRA_INCLUDE and domain in pattern.split('/')): candidates.append(pattern)
            if len(candidates)!=1: fail('Apache requires a unique dedicated IncludeOptional /absolute/site/*.conf inside each vhost')
            pattern=candidates[0]; dest=pattern[:-6]+'server_guard.conf'
            listeners=[]
            for value in addr.split():
                match=re.match(r'^(?:(\d{1,3}(?:\.\d{1,3}){3}|\*):)(80|443)$',value)
                if not match: fail('Unsupported Apache listener: '+value)
                ip,port=match.groups(); listeners.append((ip if ip not in ('*','0.0.0.0') else '127.0.0.1',int(port)))
            if len(listeners)!=1: fail('Apache adapter requires one explicit IPv4 HTTP(S) listener per vhost')
            targets.append((dest,listeners[0],pattern))
    if not targets: fail('No supported Apache vhost with dedicated include')
    for dest,_,pattern in targets:
        if all_patterns.count(pattern)!=1 or any(x!=pattern and fnmatch.fnmatchcase(dest,x) for x in all_patterns): fail('Shared or overlapping Apache include')
    if len(set(p for p,_,_ in targets))!=len(targets): fail('Duplicate Apache snippet')
    rows=['# Managed by Server Guard '+VERSION,'RewriteEngine On']
    for g in profiles:
        rows+=['RewriteCond %{REQUEST_URI} !"'+MANAGEMENT_PATTERN+'" [NC]','RewriteCond %{HTTP_USER_AGENT} "^'+safe_regex(g['ua'])+'$"','RewriteCond %{REQUEST_URI} "[.]php(/|$)" [NC]','RewriteRule ^ - [F,L]']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['RewriteCond %{REQUEST_URI} !"'+MANAGEMENT_PATTERN+'" [NC]','RewriteCond %{HTTP_USER_AGENT} !(Googlebot|Yandex|Bingbot|DuckDuckBot) [NC]','RewriteCond %{HTTP_USER_AGENT} "(?<![A-Za-z0-9_-])('+'|'.join(crawlers)+')(?![A-Za-z0-9_-])" [NC]','RewriteRule ^ - [F,L]']
    files=[(p,('\n'.join(rows)+'\n').encode('ascii')) for p,_,_ in targets]
    snapshot=digest(json.dumps(docs).encode('utf-8'))
    return snapshot,[(p,l) for p,l,_ in targets],files

def backend_test(backend):
    if backend=='apache':
        svc,ctl=apache_runtime(); required([ctl,'-t']); return svc
    if backend!='nginx': fail('Unknown stored backend')
    required(['nginx','-t']); return 'nginx'

def backend_reload(backend):
    svc=backend_test(backend)
    if backend=='nginx': validate_nginx_runtime()
    required(['systemctl','reload',svc])

def rollback(domain):
    global RUN_RESULT
    path=manifest(domain)
    if not os.path.isfile(path): fail('No managed state for '+domain)
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe manifest')
    data=json.loads(decode(read_bytes(path)))
    if data.get('domain')!=domain: fail('Manifest domain mismatch')
    backend=data.get('backend','nginx')
    if backend not in ('nginx','apache'): fail('Invalid manifest backend')
    files=[(p,body.encode('ascii')) for p,body in data['files']]
    if 'shared' in data:
        shared=validate_shared(data['shared'],data.get('mode'))
        others=[item for item in shared_inventory() if item[0]!=domain]
        if others:
            if any(item[1].get('mode')!=data.get('mode') or item[1]['shared'][0]!=shared[0] for item in others): fail('Inconsistent shared HTTP mode; manual review required')
            verified_managed_file(*shared)
        else:
            files.append(shared)
    # Preflight all managed files before removing any.
    for p,body in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p):
            st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=body: fail('Changed file: '+p)
    existing=[(p,body) for p,body in files if os.path.exists(p)]
    RUN_RESULT='Откат начат; при ошибке проверьте журнал и конфигурацию.'
    with cleanup_signals():
        try:
            rollback_files(files); backend_test(backend)
        except Exception:
            for p,body in existing:
                if not os.path.lexists(p): atomic_new(p,body,0o600 if data.get('route_scope')=='shared-sources' else 0o644)
            RUN_RESULT='Откат требует ручной проверки, журнал сохранён.'
            raise
        try: backend_reload(backend)
        except Exception:
            RUN_RESULT='Правила сняты с диска; reload не подтверждён. Журнал сохранён; повторите --rollback.'
            raise
        os.unlink(path); fsync_directory(STATE)
    RUN_RESULT='Защита снята, проверка и reload выполнены: '+domain; print('ROLLED BACK',domain)

def managed_profiles(domain=''):
    if not os.path.lexists(STATE): return []
    trusted_dir(STATE)
    result=[]
    for path in sorted(glob.glob(os.path.join(STATE,'*.json'))):
        name=os.path.basename(path)[:-5]
        if not valid_domain(name) or (domain and name!=domain): continue
        try:
            st=os.lstat(path)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077 or st.st_size>2*1024*1024: fail('Unsafe manifest')
            raw=read_bytes(path); data=json.loads(decode(raw))
            if not isinstance(data,dict) or data.get('domain')!=name or data.get('backend','nginx') not in ('nginx','apache') or not isinstance(data.get('files'),list): fail('Invalid manifest')
            result.append((name,data,digest(raw)))
        except (GuardError,OSError,IOError,ValueError,TypeError) as e:
            print('WARNING: cannot list managed profile',name,':',e,file=sys.stderr)
    return result

def protection_status(domain=''):
    # Read-only inventory, no state directory creation. Manifest and matching
    # files on disk do not prove that the running workers loaded those files.
    print('\n=== СОСТОЯНИЕ ЗАЩИТЫ SERVER GUARD ===')
    print('Результат запуска:',RUN_RESULT)
    try:
        if not os.path.lexists(STATE):
            print('Защита: НЕ УСТАНОВЛЕНА (журнал управляемых профилей отсутствует).'); return
        trusted_dir(STATE)
        if not os.access(STATE,os.R_OK|os.X_OK): fail('State directory is not readable')
        paths=[p for p in glob.glob(os.path.join(STATE,'*.json')) if not domain or os.path.basename(p)==domain+'.json']
        profiles=managed_profiles(domain)
        if not paths:
            print('Защита: НЕТ ЗАРЕГИСТРИРОВАННЫХ ПРОФИЛЕЙ.'); return
        if len(profiles)!=len(paths): print('ВНИМАНИЕ: часть журналов не удалось проверить.')
        for name,data,_ in profiles:
            files=list(data['files']); verified=bool(files)
            if 'shared' in data:
                try:
                    path,body=validate_shared(data['shared'],data.get('mode'))
                    files.append([path,decode(body)])
                except (GuardError,ValueError,TypeError): verified=False
            for entry in files:
                try:
                    path,body=entry
                    trusted_dir(os.path.dirname(path)); st=os.lstat(path)
                    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(path)!=body.encode('ascii'): verified=False
                except (GuardError,OSError,IOError,ValueError,TypeError,AttributeError): verified=False
            mode=data.get('mode','legacy')
            if data.get('phase')=='pending': status='НЕ ПОДТВЕРЖДЕНА: незавершенная транзакция; используйте --rollback '+name
            elif not verified: status='НЕ ПОДТВЕРЖДЕНА: файлы отсутствуют или изменены'
            elif mode=='observe': status='НАБЛЮДЕНИЕ (без отклонения запросов)'
            else: status='УСТАНОВЛЕНА (файлы совпадают с журналом)'
            print('  %s: %s'%(name,status))
        print('Проверено состояние файлов на диске; активность правил в рабочих процессах отдельно не подтверждена.')
    except (GuardError,OSError,IOError,ValueError,TypeError) as e:
        print('Защита: СТАТУС НЕИЗВЕСТЕН; требуется проверка:',e)

def show_managed(profiles):
    if not profiles: print('No readable managed profiles.'); return
    for i,(name,data,_) in enumerate(profiles,1):
        expires=data.get('expires_at',0)
        expiry=time.strftime('%Y-%m-%d %H:%M:%S UTC',time.gmtime(expires)) if isinstance(expires,(int,float)) and 0<expires<4102444800 else 'persistent/unspecified'
        print('%d) %s backend=%s mode=%s expires=%s files=%d'%(i,name,data.get('backend','nginx'),data.get('mode','legacy'),expiry,len(data['files'])),
              'scope='+data['route_scope'] if 'route_scope' in data else '')

def tty_choice(prompt):
    try:
        with open('/dev/tty','r') as tty:
            print(prompt,end='',file=sys.stderr); sys.stderr.flush()
            return tty.readline().strip().lower()
    except (IOError,OSError,KeyboardInterrupt): return ''

def repeat_menu(profiles):
    # Return True only for report-only analysis. Other choices stop the run.
    show_managed(profiles)
    print('1) Keep existing protection and analyze (no changes)')
    print('2) Remove one managed profile (safe rollback)')
    print('0) Exit / keep protection [default]')
    choice=tty_choice('Choose [0/1/2]: ')
    if choice=='1': return True
    if choice!='2': return False
    value=tty_choice('Profile number to remove: ')
    if not value.isdigit() or len(value)>9 or not 1<=int(value)<=len(profiles): return False
    name,data,checksum=profiles[int(value)-1]
    print('ROLLBACK TARGET',name,'backend='+data.get('backend','nginx'))
    for item in data['files']:
        print('REMOVE MANAGED FILE',item[0])
    if 'shared' in data: print('Shared HTTP settings are removed only when the last referencing profile is removed.')
    if tty_choice('Remove this profile? [y/N]: ') not in ('y','yes'): return False
    lock=state_setup()
    try:
        current=managed_profiles(name)
        if not current or current[0][2]!=checksum: fail('Managed state changed since selection; rerun')
        rollback(name)
    finally: os.close(lock)
    return False

def choose_number(prompt,size):
    value=tty_choice(prompt)
    if not value.isdigit() or len(value)>9 or not 1<=int(value)<=size: return None
    return int(value)-1

def menu_remove(profiles):
    global RUN_RESULT
    if not profiles:
        print('Нет управляемой защиты для снятия.'); return
    show_managed(profiles)
    index=0 if len(profiles)==1 else choose_number('Номер профиля (Enter = отмена): ',len(profiles))
    if index is None: return
    name,data,checksum=profiles[index]
    print('Снять только защиту Server Guard:',name)
    for entry in data['files']: print('  REMOVE',entry[0])
    if 'shared' in data: print('Общие настройки сохраняются, пока есть другие управляемые профили.')
    if tty_choice('Снять защиту этого сайта? [y/N]: ') not in ('y','yes'):
        print('Отменено.'); return
    lock=state_setup()
    try:
        current=managed_profiles(name)
        if not current or current[0][2]!=checksum: fail('Managed state changed since selection; rerun')
        rollback(name)
    finally: os.close(lock)

def diagnostics_menu(domain,action=None):
    print('\n=== ДОПОЛНИТЕЛЬНАЯ ДИАГНОСТИКА (без изменений) ===')
    print('1) Расширенный HTTP-отчёт (топ URL, IP, боты)')
    print('2) Состояние системы и служб')
    print('3) SSH: конфигурация и недавние ошибки авторизации')
    print('0) Выход')
    if action is None: action=tty_choice('Выберите [0/1/2/3]: ')
    if action=='1':
        global VERBOSE
        old=VERBOSE; VERBOSE=True
        try: inspect(domain)
        finally: VERBOSE=old
    elif action=='2':
        for args in (['uptime'],['free','-m'],['df','-h','/'],['df','-i','/'],['ss','-s']):
            try:
                rc,out,_=command(args,4)
                if rc==0: print(out.rstrip())
            except GuardError: pass
        for service in ('nginx','apache2','httpd','mariadb','mysql','sshd','ssh'):
            try:
                rc,out,_=command(['systemctl','is-active',service],3)
                print(service,out.strip() or 'unknown')
            except GuardError: pass
    elif action=='3':
        try:
            rc,out,_=command(['sshd','-T'],5)
            if rc==0:
                for line in out.splitlines():
                    if line.split(' ',1)[0] in ('port','permitrootlogin','passwordauthentication','pubkeyauthentication','maxauthtries','maxstartups','authenticationmethods'):
                        print(line)
            else: print('sshd -T unavailable; inspect manually.')
            rc,out,_=command(['journalctl','-u','sshd','-u','ssh','--since','1 hour ago','-n','1000','--no-pager','-o','cat'],5)
            if rc==0:
                errors=sum(1 for line in out.splitlines() if re.search(r'Failed password|Invalid user|authentication failure',line,re.I))
                print('SSH auth failures in bounded journal sample:',errors)
        except GuardError as e: print('SSH audit unavailable:',e)
        print('Только диагностика. SSH, ключи, firewall и службы не изменены.')

def complete_inventory():
    profiles=managed_profiles()
    if os.path.lexists(STATE):
        paths=glob.glob(os.path.join(STATE,'*.json'))
        if len(paths)!=len(profiles): fail('Не все журналы читаются. Массовое снятие остановлено; нужна ручная проверка.')
    return profiles

def menu_remove_all():
    global RUN_RESULT
    profiles=complete_inventory()
    if not profiles:
        print('Нет профилей Server Guard.'); return
    show_managed(profiles)
    print('Будут сняты только перечисленные управляемые профили. Клиентские настройки не удаляются.')
    if tty_choice('Снять ВСЕ профили Server Guard? [y/N]: ') not in ('y','yes'):
        print('Отменено.'); return
    lock=state_setup(); removed=[]
    try:
        current=complete_inventory()
        if [(n,h) for n,_,h in current]!=[(n,h) for n,_,h in profiles]: fail('State changed since confirmation; rerun')
        for name,_,_ in current:
            rollback(name); removed.append(name)
        RUN_RESULT='Все зарегистрированные профили сняты: '+str(len(removed))
    except (Exception,KeyboardInterrupt):
        RUN_RESULT='Массовый откат не завершен; снято %d из %d. Повторите после проверки.'%(len(removed),len(profiles))
        print(RUN_RESULT,file=sys.stderr); raise
    finally: os.close(lock)

def measurement_report(domain=''):
    profiles=managed_profiles(domain)
    available=[(name,data) for name,data,_ in profiles if isinstance(data.get('measurement'),dict) and data.get('phase')=='active']
    if not available:
        print('Нет активных профилей с исходным замером; эта функция доступна для новых точных route-профилей.'); return
    for i,(name,_) in enumerate(available,1): print('%d) %s'%(i,name))
    index=0 if len(available)==1 else choose_number('Выберите профиль (Enter = отмена): ',len(available))
    if index is None: return
    name,data=available[index]; meta=data['measurement']; route=meta['route']
    now=int(time.time())
    if not valid_domain(name) or not ROUTE.match(route) or protected_path(route): fail('Invalid measurement manifest')
    if now//60*60-300<meta['recorded_at']+60:
        print('Недостаточно времени для отдельного пятиминутного окна после применения. Повторите вручную позднее.'); return
    deadline=monotonic_now()+SCAN_SECONDS
    def measure(stream,depth):
        return route_sample(stream,now,route,meta.get('peer'),deadline,meta.get('peers'),depth)
    try: fresh=live_sample(meta['log'],now,deadline,measure)[1]
    except ScanDeadline:
        print('Недостаточно времени для полного сравнения.'); return
    prior=meta['before']
    print('=== СРАВНЕНИЕ HTTP '+name+' '+route+' ===')
    for label,window in (('BEFORE',prior),('AFTER',fresh)):
        print(label,time.strftime('%Y-%m-%dT%H:%MZ',time.gmtime(window['start'])),
              'requests='+str(window['requests']),'status='+json.dumps(window['codes'],sort_keys=True),
              'sample_boundary_coverage='+str(window['boundary_coverage']))
    if not prior['boundary_coverage'] or not fresh['boundary_coverage']:
        print('Выборка ограничена или лог ротирован; прямое сравнение недостоверно.')
    print('HTTP 429 may come from other rules/application. Access log is not proof of backend work or malicious attribution.')
    print('No automatic threshold changes; current CPU snapshot:')
    cpu()

def guide_select(report):
    print('\n=== ДИАГНОСТИКА | ЛОКАЛЬНЫЕ ДАННЫЕ, НЕ ПУБЛИКУЙТЕ ===')
    m=report['metrics']
    print('CPU %s%% | ядро %s%% | LA1 %s | создано процессов и потоков/с %s'%
          tuple(m.get(k,'?') for k in ('cpu_busy_pct','cpu_system_pct','load_1m','tasks_s')))
    print('PHP new_seen=%s | Apache new_seen=%s | MariaDB/MySQL CPU=%s%% одного ядра'%(
        report['services']['php']['new_seen'],report['services']['apache']['new_seen'],
        report['services']['mysql']['cpu_pct']))
    if m.get('cpu_busy_pct',0)>=85:
        print('Высокая загрузка CPU. Сверьте обработчик PHP, фоновые задачи и SQL. По числу запросов причину установить нельзя.')
    c=report['coverage']
    print('Распознано %d из %d журналов. Пропущено сверх лимита %d.'%(c['recognized'],c['selected'],c['omitted']))
    if report['partial']: print('Обзор неполный. Проверьте --doctor или повторите для одного --domain.')
    sites=sorted((s for s in report['sites'] if s.get('requests') and valid_domain(s.get('domain',''))),
                 key=lambda s:-s['requests'])
    for i,s in enumerate(sites,1):
        print('%d) %s | запросов %d | IP %s | 5xx %d | %s'%(i,s['domain'],s['requests'],
              s['logged_ips'],s['http_5xx'],'границы минуты есть' if s['boundaries'] else 'неполная минута'))
    if not sites:
        print('Нет трафика с привязкой к сайту. Проверьте путь и формат frontend-журнала.')
        return
    idx=choose_number('Номер сайта для проверки (Enter = выход): ',len(sites))
    if idx is None: return
    s=sites[idx]
    for p in s['top_paths']:
        print('  %s | запросов %d | 5xx %d'%(p.get('path',p['id']),p['requests'],p['http_5xx']))
    if s.get('error') or s.get('unparsed') or not s['boundaries'] or s['source']=='backend':
        print('Недостаточно данных. Проверьте формат frontend-журнала и повторите на полной минуте.')
        return
    if s['logged_ips']==1 or (s.get('top_ip_requests') or 0)*10>=9*s['requests']:
        print('Один адрес даёт не менее 90% запросов. Проверьте прокси и NAT. Сопоставьте логи на входе и на сервере. Мастер не ограничивает такой IP.')
        return
    if tty_choice('Подтверждаете, что в журнале и Nginx видны реальные IP клиентов? [y/N]: ') not in ('y','yes'):
        print('Сначала проверьте передачу адресов и доверенные прокси.')
        return
    return s['domain']

def guide_action(candidates):
    if SCAN_PARTIAL or not candidates:
        print('Нет полного анализа с подходящим профилем. Проверьте PHP, SQL и журнал обратного прокси. Правил не добавлено.')
        return
    print('Найден профиль. Сначала рекомендуем наблюдение. Оба режима меняют конфигурацию Nginx после подтверждения.')
    choice=tty_choice('1) Наблюдение без отказов  2) Ограничение с 429  Enter) Выход: ')
    return {'1':'3','2':'1'}.get(choice)


def startup_menu(domain):
    print('\n========================================')
    print(' SERVER GUARD '+VERSION+' | HTTP Anti-Flood')
    print('========================================')
    print('1) Анализ HTTP-флуда и установка защиты')
    print('2) Продвинутые настройки / диагностика')
    print('3) Очистить профиль / снять защиту')
    print('4) Мастер Nginx — диагностика, выбор сайта и план защиты')
    print('0) Выход без изменений [по умолчанию]')
    action=tty_choice('Выберите [0/1/2/3/4]: ')
    if action=='4': return 'guide'
    if action=='1': return '1'
    if action=='3':
        if os.geteuid()!=0: print('Снятие требует root.'); return None
        print('1) Снять все профили Server Guard')
        print('2) Снять профиль одного сайта')
        print('0) Отмена')
        choice=tty_choice('Выберите [0/1/2]: ')
        if choice=='1': menu_remove_all()
        elif choice=='2': menu_remove(managed_profiles(domain))
        return None
    if action=='2':
        print('\n=== ПРОДВИНУТЫЕ НАСТРОЙКИ ===')
        print('1) Расширенный HTTP-отчет (URL, IP, боты)')
        print('2) Состояние системы и служб')
        print('3) SSH: аудит доступа и ошибок (без изменений)')
        print('4) Защита сайта за известным обратным прокси')
        print('5) Наблюдение HTTP без отклонения запросов')
        print('6) Углубленный HTTP-анализ (история)')
        print('7) Сравнение HTTP до и после защиты')
        print('0) Выход')
        choice=tty_choice('Выберите [0/1/2/3/4/5/6/7]: ')
        if choice=='7': measurement_report(domain); return None
        if choice in ('1','2','3'): diagnostics_menu(domain,choice); return None
        if choice in ('4','5','6'): return {'4':'4','5':'3','6':'deep'}[choice]
    return None

def interactive_menu(domain,candidates,proxy_allowed,action=None):
    global OBSERVE,PROXY_IP,QUICK,RUN_RESULT
    profiles=managed_profiles(domain)
    if profiles:
        print('\n=== УСТАНОВЛЕННАЯ ЗАЩИТА ===')
        show_managed(profiles)
    installed=set(x[0] for x in profiles)
    available=[x for x in candidates if x[1]['domain'] not in installed] if not SCAN_PARTIAL else []
    if action is None:
        print('\n=== SERVER GUARD | ДЕЙСТВИЯ ===')
        print('1) Установить защиту (%d кандидатов)'%len(available))
        print('2) Снять защиту (%d профилей)'%len(profiles))
        print('3) Наблюдение без блокировок')
        if proxy_allowed: print('4) Анализ сайта за обратным прокси')
        print('0) Выход без изменений [по умолчанию]')
        action=tty_choice('Выберите действие [0/1/2/3/4]: ')
    elif action=='1' and not available and proxy_allowed and MENU_HINTS:
        print('Есть концентрированный трафик. Если сайт за известным прокси, можно уточнить профиль без IP-бана.')
        if tty_choice('Проверить этот вариант? [y/N]: ') in ('y','yes'): action='4'
    if action=='5':
        diagnostics_menu(domain); return None
    if action=='2':
        menu_remove(profiles); return None
    if action=='4' and proxy_allowed:
        print('IP из лога может принадлежать прокси, NAT или посетителю. Подтвердите его назначение самостоятельно.')
        hints=[h for h in MENU_HINTS if h[1] not in installed][:10]
        for i,(n,d,ip) in enumerate(hints,1):
            print('%d) %s | IP в логе %s | %d запросов'%(i,d,ip,n))
        print('m) Указать домен и IP вручную')
        value=tty_choice('Выберите сайт (номер/m, Enter = отмена): ')
        if value=='m':
            target=domain or tty_choice('Домен: ')
            peer=tty_choice('IPv4 известного обратного прокси из frontend-лога: ')
        elif value.isdigit() and len(value)<=9 and 1<=int(value)<=len(hints):
            _,target,peer=hints[int(value)-1]
        else: return None
        parsed=ip_bytes(peer)
        if (not valid_domain(target) or (domain and target!=domain) or target in installed
                or not parsed or parsed[0]!=socket.AF_INET or socket.inet_ntop(socket.AF_INET,parsed[1])!=peer
                or (EXTRA_LOG and EXTRA_LOG.endswith('-backend.access.log'))):
            print('Недопустимый домен/IP, backend-лог или уже установленная защита.'); return None
        if tty_choice('Подтверждаете, что '+peer+' — обратный прокси этого сайта? [y/N]: ') not in ('y','yes'): return None
        PROXY_IP=peer; QUICK=True
        available=inspect(target)
        if SCAN_PARTIAL or not available:
            print('Нет завершенного анализа с подходящими профилями; изменений нет.'); return None
        print('1) Ограничение запросов (429)')
        print('3) Наблюдение без блокировок (рекомендуется первым)')
        print('0) Выход')
        action=tty_choice('Выберите режим [0/1/3]: ')
    if action not in ('1','3'): return None
    if action=='3' and (BACKEND!='nginx' or POLICY!='rate'):
        print('Наблюдение доступно только для Nginx rate policy.'); return None
    if not available:
        print('Нет безопасных текущих кандидатов для установки.'); return None
    OBSERVE=action=='3'
    print('\n=== ВЫБОР САЙТА ===')
    for i,(score,item) in enumerate(available,1):
        print('%d) %s | совпавших запросов: %d'%(i,item['domain'],score))
    index=0 if len(available)==1 else choose_number('Номер сайта (Enter = отмена): ',len(available))
    if index is None: return None
    selected=available[index][1]
    if is_behavior(selected['selected']) and len(selected.get('behavior',[]))>1:
        routes=selected['behavior']
        for i,g in enumerate(routes,1):
            print('%d) %s | %d запросов | %s'%(i,g['route'],g['requests'],'15 с, только наблюдение' if g['early'] else 'завершённые минуты'))
        index=choose_number('Номер маршрута (Enter = отмена): ',len(routes))
        if index is None: return None
        selected=select_route(selected,routes[index])
    if is_behavior(selected['selected']) and not OBSERVE:
        if selected['selected'][0].get('early'):
            print('Ранний сигнал. До двух завершённых минут доступно только наблюдение.')
            OBSERVE=True
            return selected
        print('Точный PHP-маршрут. Лимит по IP. За NAT или прокси несколько посетителей могут разделять один лимит.')
        print('1) Наблюдение (рекомендуется), 2) Активное ограничение, 0) Отмена')
        choice=tty_choice('Режим [0/1/2]: ')
        if choice not in ('1','2'): return None
        OBSERVE=choice=='1'
    return selected

def preflight(domain,profiles,crawlers):
    global GLOBAL
    protect_target(domain,'')
    if PROXY_IP and BACKEND!='nginx': fail('Proxy profile requires Nginx')
    if WORDPRESS and (BACKEND!='nginx' or POLICY!='rate'): fail('Public route automatic protection requires Nginx rate policy; use --php-only for legacy Apache support')
    if OBSERVE and (BACKEND!='nginx' or POLICY!='rate'): fail('Observe mode requires Nginx rate policy')
    if TTL and not EXTERNAL_EXPIRY:
        required(['systemctl','is-active','server-guard-expire.timer'])
        version=required(['/bin/bash','/usr/local/lib/server-guard/server_guard.sh','--version']).strip()
        if version!=VERSION: fail('Installed expiry worker version differs; update it first or explicitly use --external-expiry')
    if BACKEND=='apache':
        plan=apache_plan(domain,profiles,crawlers)
        for p,_ in plan[2]:
            trusted_dir(os.path.dirname(p))
            if os.path.lexists(p): fail('Already exists: '+p)
        if os.path.lexists(manifest(domain)): fail('Existing transaction; rollback first')
        return plan
    required(['systemctl','is-active','nginx'])
    master=validate_nginx_runtime()
    dump=nginx_dump()
    GLOBAL=global_http_slot(dump,domain)
    fastpanel=any(panel_scope_path(domain,p) for p,_ in sections(dump))
    if POLICY=='rate' and not fastpanel and RATE_DIRECTIVE.search(dump):
        fail('Existing limit_req policy detected; refusing to override inheritance. Use explicit --policy block or integrate manually.')
    if ALLOW and re.search(r'(?im)(?:^|[;{}])\s*(?:real_ip_header|set_real_ip_from|real_ip_recursive)\s+',dump):
        fail('IP allowlist with a configured proxy chain requires manual trust review; no automatic changes')
    if PROXY_IP and (BACKEND!='nginx' or POLICY!='rate' or crawlers or ALLOW): fail('Proxy profile supports Nginx rate only')
    if fastpanel:
        targets=fastpanel_targets(dump,domain)
        files=fastpanel_config_files(domain,profiles,targets,crawlers)+shared_rate_plan(dump,domain)
    else:
        targets=target_includes(dump,domain)
        files=proxy_config_files(domain,profiles,targets) if PROXY_IP else config_files(domain,profiles,targets,crawlers)
    for p,_ in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p): fail('Already exists: '+p+'; use --rollback first if managed')
    path=manifest(domain)
    if os.path.lexists(path): fail('Existing transaction: '+path+'; use --rollback first')
    return (digest((master+'\n'+dump).encode('utf-8')),targets,files)

def estimate(result,crawlers):
    total=result.get('total',0); dynamic=result.get('dynamic',0)
    profiles=sum(g['dynamic'] for g in result['selected'])
    named=[g for g in result['crawlers'] if g['name'] in crawlers]
    matched=profiles+sum(g['dynamic'] if WORDPRESS else g['requests'] for g in named)
    matched_dynamic=profiles+sum(g['dynamic'] for g in named)
    return (matched,total,matched_dynamic,dynamic)

def show_plan(result,crawlers,plan):
    print('\n=== PROPOSED CHANGES (nothing applied yet) ===')
    print('TARGET',result['domain'],'profiles='+str(len(result['selected'])),'crawlers='+','.join(crawlers))
    print('Source log:',result.get('log','none; explicitly requested crawler policy'))
    matched,total,matched_dynamic,dynamic=estimate(result,crawlers)
    if is_behavior(result['selected']):
        g=result['selected'][0]
        print('ESTIMATE exact route sample', '15s' if g['early'] else 'completed minutes',g['requests'],'eligible requests')
        if g['early']:
            print('Ранний сигнал за 15 секунд. Нет исходного пятиминутного замера. Сначала используйте наблюдение.')
    else:
        if total: print('ESTIMATE sampled requests matching proposed protection: %d/%d (%.1f%%)'%(matched,total,100.0*matched/total))
        else: print('ESTIMATE no traffic sample available')
        if dynamic: print('ESTIMATE sampled dynamic PHP requests matching protection: %d/%d (%.1f%%)'%(matched_dynamic,dynamic,100.0*matched_dynamic/dynamic))
    print('This is sample coverage, not a CPU or latency forecast. Actual backend savings depend on traffic and request cost.')
    print('Current server load (short snapshot):'); cpu()
    if plan is not None:
        _,targets,files=plan
        for path,body in files:
            print('CREATE (no overwrite):',path)
            if VERBOSE: print(decode(body).rstrip())
        print('Origin probes:',', '.join('%s:%d'%listener for _,listener in targets))
    print('State file:',manifest(result['domain']))
    print('Actions after approval: verify configuration again, create managed files, test and reload '+BACKEND+', probe responses, compare CPU, rollback on failed checks.')
    scope_name=route_scope(result['selected'][0]) if is_behavior(result['selected']) else 'shared matched-profile'
    print('POLICY:',POLICY,scope_name+' rate='+str(RATE)+'r/s' if POLICY=='rate' else 'HTTP 403','allowlist='+','.join(ALLOW),'ttl='+str(TTL)+'s')
    if TTL: print('Expiry: timer checked before apply; with --external-expiry operator must run --monitor --expire or --expire-only. Rules remain until cleanup succeeds.')
    print('Scope: one vhost, '+('one exact route, '+scope_name if is_behavior(result['selected']) else 'browser signatures and selected crawlers')+'. Rollback: --rollback '+result['domain'])
    if not PROXY_IP:
        for g in result['selected']: print('  MATCH',g.get('route','/'),'requests='+str(g.get('requests',0)),'UA='+g['ua'])
    if is_behavior(result['selected']):
        g=result['selected'][0]
        if g.get('peers'):
            print('Общий лимит GET/HEAD только для перечисленных IP (%d). Остальные адреса не ограничены.'%len(g['peers']))
            print('Адреса из лога, проверьте соответствие $remote_addr и наличие NAT или прокси:',', '.join(g['peers']))
            print('На каждом IP не менее %d запросов/с в среднем в каждом из трёх интервалов по 5 с. Это могут быть обычные посетители.'%MIN_SOURCE_RPS)
        else:
            print('EXACT ROUTE: GET/HEAD; '+('logged address '+g['peer']+' only (may be proxy or NAT)' if g.get('peer') else 'all visitors regardless of IP/UA')+'. No firewall or IP ban.')
        print('Evidence:',', '.join(g['reasons']),'score='+str(g['score']))
        print('Earlier sampled p90 requests/min:',g['baseline_rpm'],'sampled minutes:',g['baseline_minutes'])
        print('Earlier traffic is not a trusted normal baseline. Suggested rate is not verified capacity.')
        print('Route share of busiest address: %.1f%%. Confirm that logged IP equals nginx remote_addr.'%
              (100.0*g['top_count']/g['route_requests']))
        if scope_name=='per-address':
            print('Отдельный лимит для каждого IP. Суммарная нагрузка не ограничивается. Общий NAT или прокси делит лимит.')
            if not g['early'] and g['peer_peak']<=60*RATE:
                print('Пиковая минута одного адреса (%d) укладывается в %d запросов/мин. Ровный поток может пройти целиком.'%(g['peer_peak'],60*RATE))
                print('Для проверки повторяющихся адресов используйте --dry-run --shared-sources с --domain и --rate.')
        elif scope_name=='shared-route':
            print('ВНИМАНИЕ: общий лимит на весь маршрут. Даже редкие запросы с других IP могут получить 429.')
        if not g['pressure']:
            print('Мало 5xx/499. Возможен обычный пик посещаемости. Рекомендуется --observe.')
        if g.get('peer'): print('Source selector is not a verified end user or ban target; shared NAT/proxy users may match.')
        print('Known sensitive query parameters are excluded.')
    if PROXY_IP:
        print('PROXY SCOPE: exact effective server/host, logged address, UA and GET/HEAD PHP endpoint; one shared bucket. No proxy IP block or real-IP trust changes.')
        print('Ordinary users with matching signatures can be rate limited. Origin probe does not validate traffic through the proxy.')
        for g in result['selected']: print('  MATCH',g['route'],'requests='+str(g['requests']),'UA='+g['ua'])
    if plan is not None and is_fastpanel_plan(result['domain'],plan[1]):
        print('PANEL ADAPTER: host-scoped HTTP include only; existing panel files untouched. Multiple managed domains may share one mode; unmanaged rate policies or mixed observe/enforce are refused.')
    if OBSERVE: print('OBSERVE: Nginx records excess matches but does not reject them. This is a real configuration change.')
    if POLICY=='rate': print('Coverage estimates matched traffic, not rejected traffic; burst allowance and timing affect the result.')
    if ALLOW: print('Allowlist exclusions are not subtracted from sample coverage.')
    if WORDPRESS: print('WordPress classification is heuristic; public URL shapes can be cached or served statically. Admin, REST, POST and common static assets are excluded.')
    print('Risk: User-Agent can be spoofed; legitimate visitors may match. No firewall, SSH, SWAP, DNS or database configuration changes.')

def confirm():
    # Python source arrives via stdin in the shell heredoc. Never read approval
    # from stdin (curl pipe or redirected data); use the controlling terminal.
    try:
        with open('/dev/tty','r') as tty:
            print('Применить предложенные изменения? [y/N]: ',end='',file=sys.stderr)
            sys.stderr.flush()
            return tty.readline().strip().lower() in ('y','yes')
    except (IOError,OSError,KeyboardInterrupt):
        print('No interactive confirmation available. No changes.',file=sys.stderr)
        return False

def apply(domain,profiles,crawlers,expected=None,evidence=None):
    global RUN_RESULT
    plan=preflight(domain,profiles,crawlers)
    if expected is not None and plan!=expected: fail('Configuration changed after preview; run Server Guard again')
    _,targets,files=plan
    fastpanel=is_fastpanel_plan(domain,targets)
    strict_health=True
    before={}
    for _,listener in targets:
        before[listener]=http_probe(domain,listener,'Mozilla/5.0','/')
        print('BEFORE',listener,before[listener])
    if strict_health and any(x[0] not in '23' for x in before.values()): fail('Cannot confirm normal origin health before change; no changes made')
    before_cpu=cpu()
    if preflight(domain,profiles,crawlers)!=plan: fail('Configuration changed during probes; no changes made')
    path=manifest(domain)
    RUN_RESULT='Применение начато; при ошибке проверьте журнал и конфигурацию.'
    record={'domain':domain,'phase':'pending','expires_at':int(time.time())+TTL if TTL else 0,'backend':BACKEND,'mode':'observe' if OBSERVE else POLICY,'files':[(p,decode(body)) for p,body in files]}
    if is_behavior(profiles): record['route_scope']=route_scope(profiles[0])
    if evidence and is_behavior(profiles) and evidence.get('measurement') and evidence.get('log'):
        record['measurement']={'route':profiles[0]['route'],'peer':profiles[0].get('peer'),'peers':profiles[0].get('peers'),'log':evidence['log'],
                               'before':evidence['measurement'],'recorded_at':int(time.time())}
    if fastpanel:
        shared_path,shared_body=shared_settings(record['mode'])
        record['shared']=[shared_path,decode(shared_body)]
        record['files']=[entry for entry in record['files'] if entry[0]!=shared_path]
    created=[]; reload_attempted=False; journal_created=False
    try:
        with defer_interrupt():
            atomic_new(path,json.dumps(record).encode('ascii'),0o600)
            journal_created=True
        for p,body in files:
            with defer_interrupt():
                if record.get('route_scope')=='shared-sources': atomic_new(p,body,0o600)
                else: atomic_new(p,body)
                created.append((p,body))
        if BACKEND=='apache':
            _,_,docs=apache_snapshot(); loaded=set(p for p,_ in docs)
        else:
            dump=nginx_dump(); loaded=set(p for p,_ in sections(dump))
        if not all(p in loaded for p,_ in files): fail('Generated include not loaded by selected web server')
        reload_attempted=True
        backend_reload(BACKEND)
        time.sleep(1)
        for _,listener in targets:
            if profiles and POLICY=='block' and not ALLOW:
                test=http_probe(domain,listener,profiles[0]['ua'],profiles[0]['route']); print('BLOCK TEST',listener,test)
                if not test.startswith('403 '): fail('Block probe did not return 403')
            if crawlers and POLICY=='block' and not ALLOW:
                test=http_probe(domain,listener,crawlers[0]+'/1.0','/'); print('CRAWLER TEST',listener,test)
                if not test.startswith('403 '): fail('Crawler probe did not return 403')
            after=http_probe(domain,listener,'Mozilla/5.0','/'); print('AFTER',listener,after)
            if before[listener][0] in '23' and after[0] not in '23': fail('Normal probe regressed; reverting')
            if after[0] not in '23': print('WARNING: normal visitor health not confirmed; inspect overload and application.')
        with defer_interrupt(): finish_manifest(path,record)
    except (Exception, KeyboardInterrupt):
        with cleanup_signals():
            RUN_RESULT='Применение прервано; журнал сохранён до подтверждения отката.'
            rollback_files(created)
            if reload_attempted: backend_reload(BACKEND)
            if journal_created:
                os.unlink(path); fsync_directory(STATE)
            RUN_RESULT='Применение не удалось; изменения откачены.'
            print('Changes rolled back.',file=sys.stderr)
        raise
    RUN_RESULT=('Наблюдение установлено (без отклонения запросов): ' if OBSERVE else 'Защита ПРИМЕНЕНА, проверка и reload выполнены: ')+domain
    print('APPLIED',domain,'profiles='+str(len(profiles)),'crawler_filter='+','.join(crawlers)); after_cpu=cpu()
    if before_cpu is not None and after_cpu is not None:
        print('MEASURED CPU before=%.1f%% after=%.1f%% change=%+.1f percentage points (short snapshots, not proof of causation)'%(before_cpu,after_cpu,after_cpu-before_cpu))
    print('Expiry recorded in manifest (cleanup worker required)' if TTL else 'Persistent rules; review after incident and remove with --rollback '+domain)


def server_level_include(body,pattern):
    token=re.compile(r'''#[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[{};]|[^\s{};#]+''')
    stack=[]; words=[]; count=0
    for m in token.finditer(body):
        t=m.group(0)
        if t.startswith('#'): continue
        if t=='{':
            stack.append(words[0] if words else ''); words=[]
        elif t=='}':
            if not stack: return False
            stack.pop(); words=[]
        elif t==';':
            if words==['include',pattern] and stack==['server']: count+=1
            words=[]
        else: words.append(t)
    return not stack and count==1

def ip_bytes(ip):
    for family in (socket.AF_INET,socket.AF_INET6):
        try: return family,socket.inet_pton(family,ip)
        except (socket.error,ValueError): pass
    return None

def valid_network(value):
    parts=value.split('/')
    if len(parts)>2: return False
    parsed=ip_bytes(parts[0])
    if not parsed: return False
    if len(parts)==1: return True
    return bool(re.match(r'^[0-9]{1,3}$',parts[1])) and 0<=int(parts[1])<=(32 if parsed[0]==socket.AF_INET else 128)

def verify_search(provider,ip):
    parsed=ip_bytes(ip)
    if not parsed: return 'invalid-address'
    suffixes={'google':('googlebot.com',),'yandex':('yandex.ru','yandex.net','yandex.com')}
    if provider not in suffixes: return 'unsupported'
    resolver="import socket,sys; print(socket.gethostbyaddr(sys.argv[1])[0])"
    try:
        rc,out,_=command([sys.executable,'-c',resolver,ip],3)
        if rc: return 'unverified-ptr'
        host=out.strip().lower().rstrip('.')
        if not valid_domain(host) or not any(host.endswith('.'+s) for s in suffixes[provider]): return 'unverified-domain'
        resolver="import socket,sys; print('\\n'.join(sorted(set(x[4][0] for x in socket.getaddrinfo(sys.argv[1],None)))))"
        rc,out,_=command([sys.executable,'-c',resolver,host],3)
        if rc: return 'unverified-forward'
        return 'verified' if parsed in [ip_bytes(x) for x in out.splitlines()] else 'unverified-forward'
    except (GuardError,OSError): return 'unverified-resolver'

def adaptive_rate(result):
    if is_behavior(result['selected']): return result['selected'][0]['suggested_rate']
    peak=sum(g.get('peak',0) for g in result['selected']+result.get('crawlers',[]))
    return max(2,min(20,int((peak+299)//300)))

def expire_managed():
    if not os.path.isdir(STATE): print('No managed rules.'); return
    lock=state_setup()
    try:
        for path in sorted(glob.glob(os.path.join(STATE,'*.json'))):
            domain=os.path.basename(path)[:-5]
            if not valid_domain(domain): continue
            try:
                st=os.lstat(path)
                if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe manifest')
                data=json.loads(decode(read_bytes(path)))
                expiry=data.get('expires_at',0)
                if expiry and expiry<=int(time.time()):
                    print('EXPIRED',domain); rollback(domain)
            except (GuardError,OSError,IOError,ValueError) as e:
                print('Expiry failed for',domain,':',e,file=sys.stderr)
    finally: os.close(lock)

def monitor(domain,interval,expire):
    global RUN_RESULT
    try:
        while True:
            print('=== MONITOR UTC '+time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime())+' ===')
            cpu(); candidates=inspect(domain)
            if candidates: print('Найдены текущие кандидаты. Для применения запустите обычный интерактивный режим; монитор ничего не устанавливает.')
            if expire: expire_managed()
            print('Мониторинг: новые правила не применяются.')
            sys.stdout.flush(); time.sleep(interval)
    except KeyboardInterrupt:
        print('\nМониторинг остановлен пользователем.')
        if not expire: RUN_RESULT='Мониторинг остановлен; изменения не внесены.'

def cloudflare_report(trusts):
    ranges=[]
    for url in ('https://www.cloudflare.com/ips-v4','https://www.cloudflare.com/ips-v6'):
        rc,out,_=command(['curl','-q','--proto','=https','--connect-timeout','4','--max-time','10','-fsS',url],12)
        items=out.split()
        if rc or not items or not all(valid_network(x) and '/' in x for x in items):
            print('CLOUDFLARE official range check unavailable; no trust changes.'); return
        ranges.extend(items)
    official=set(ranges); configured=set(trusts)
    print('CLOUDFLARE exact trust entry comparison official=%d configured=%d missing=%d extra=%d'%(len(official),len(configured),len(official-configured),len(configured-official)))
    print('Missing:',','.join(sorted(official-configured)) or 'none')
    print('Extra:',','.join(sorted(configured-official)) or 'none')
    print('Comparison of declared CIDRs only; not proof of effective proxy trust, routing or origin authentication.')

def detect_backend():
    # Nginx is preferred when both daemons run (usual reverse proxy layout).
    for service,backend in [('nginx','nginx'),('apache2','apache'),('httpd','apache')]:
        try:
            rc,_,_=command(['systemctl','is-active',service],5)
            if rc==0: return backend
        except GuardError: pass
    return 'nginx'

def print_platform():
    panels=[('VestaCP','/usr/local/vesta'),('HestiaCP','/usr/local/hestia'),('ISPmanager','/usr/local/mgr5'),('FastPanel','/usr/local/fastpanel2'),('FastPanel','/opt/fastpanel2'),('FastPanel','/usr/local/fastpanel'),('aaPanel','/www/server/panel')]
    print('PANEL_HINT',','.join(n for n,p in panels if os.path.isdir(p)) or 'none detected')
    try:
        rc,dump,_=command(['nginx','-T'])
        if rc==0:
            headers=re.findall(r'(?im)^\s*real_ip_header\s+([^;\s]+)\s*;',dump)
            trusts=re.findall(r'(?im)^\s*set_real_ip_from\s+([^;\s]+)\s*;',dump)
            print('NGINX_PROXY', 'Cloudflare header configured' if any(x.lower()=='cf-connecting-ip' for x in headers) else 'real_ip header present' if headers else 'no explicit real_ip header', 'trusted_entries='+str(len(trusts)), '(not a trust-chain validation)')
            if any(x in ('0.0.0.0/0','::/0') for x in trusts): print('WARNING: all-address proxy trust found; review real_ip settings')
            if CF_CHECK:
                try: cloudflare_report(trusts)
                except GuardError: print('CLOUDFLARE check unavailable')
            print('Guard does not read forwarding headers or rewrite proxy trust.')
            return
    except GuardError: pass
    print('NGINX unavailable or configuration unreadable. Apache uses a separate dedicated-vhost adapter.')

def integration_hint():
    print('For Apache-only servers use --php-only --backend apache --policy block --domain DOMAIN and a dedicated IncludeOptional SITE/*.conf; unknown layouts are report-only.')
    print('Apache mod_ratelimit controls bandwidth, not request frequency.')
    print('Cloudflare: rules use UA/PHP matching, not CF-Connecting-IP. No real_ip trust settings are modified.')

# Doctor has its own parser and report schema. Never pass raw command output,
# request strings or arbitrary process names into the shareable report.
DOCTOR_SCHEMA='server-guard-doctor/1'
DOCTOR_SERVICES=('nginx','php-fpm','php','mysql','apache','fastpanel')
DOCTOR_TIMES=re.compile(r'^\s+rt=([0-9]{1,6}(?:\.[0-9]{1,6})?)(?:\s+urt=([0-9]{1,6}(?:\.[0-9]{1,6})?|-))?\s*$')
DOCTOR_PROC_LIMIT=4096

def doctor_service(comm):
    if re.match(r'^php-fpm(?:-?[0-9.]+)?$',comm): return 'php-fpm'
    if re.match(r'^php(?:-cgi)?(?:-?[0-9.]+)?$',comm): return 'php'
    if comm in ('fastpanel','fastpanel2'): return 'fastpanel'
    if comm in ('mysqld','mariadbd','mysqld_safe'): return 'mysql'
    if comm in ('httpd','apache2'): return 'apache'
    if comm in ('nginx','php','python','python3','java','node','redis-server','postgres','docker','containerd','kworker','rsync','gzip','tar'): return comm
    return 'other'

def doctor_proc(line):
    # comm can contain spaces and parentheses. Match pid AND starttime.
    left=line.index('('); right=line.rindex(')')
    fields=line[right+1:].split()
    return ((int(line[:left]),int(fields[19])),doctor_service(line[left+1:right]),
            int(fields[11])+int(fields[12]),max(0,int(fields[21])))

def doctor_read(path):
    with open(path,'rb') as f: return decode(f.read(65536))

def doctor_snapshot():
    snap={'time':monotonic_now(),'procs':{},'missed':0,'truncated':False}
    try:
        rows=doctor_read('/proc/stat').splitlines()
        snap['cpu']=[int(x) for x in rows[0].split()[1:9]]
        for row in rows:
            if row.startswith('processes '): snap['tasks']=int(row.split()[1])
    except (OSError,IOError,ValueError,IndexError): pass
    for name in ('meminfo','vmstat'):
        try:
            for row in doctor_read('/proc/'+name).splitlines():
                parts=row.split()
                if len(parts)>=2 and parts[0].rstrip(':') in ('MemTotal','MemAvailable','SwapTotal','SwapFree','pgpgin','pgpgout','pswpin','pswpout'):
                    snap[parts[0].rstrip(':')]=int(parts[1])
        except (OSError,IOError,ValueError): pass
    try: snap['uptime_ticks']=int(float(doctor_read('/proc/uptime').split()[0])*os.sysconf('SC_CLK_TCK'))
    except (IOError,OSError,ValueError,IndexError): pass
    try: pids=sorted(int(p) for p in os.listdir('/proc') if p.isdigit())
    except (IOError,OSError): snap['truncated']=True; return snap
    snap['truncated']=len(pids)>DOCTOR_PROC_LIMIT
    for pid in pids[:DOCTOR_PROC_LIMIT]:
        if pid==os.getpid(): continue
        try:
            key,service,ticks,rss=doctor_proc(doctor_read('/proc/%d/stat'%pid))
            snap['procs'][key]=(service,ticks,rss)
        except (OSError,IOError,ValueError,IndexError): snap['missed']+=1
    return snap

def log_error(path,exc):
    # Return stable categories only. O_PATH | O_NOFOLLOW reports symlinks
    # as a non-regular file, while some kernels return ELOOP.
    code=getattr(exc,'errno',None)
    if code in (errno.EACCES,errno.EPERM): return 'permission_denied'
    if code==errno.ENOENT: return 'missing_or_rotated'
    if code==errno.ELOOP: return 'symlink_refused'
    try:
        mode=os.lstat(path).st_mode
        if stat.S_ISLNK(mode): return 'symlink_refused'
        if not stat.S_ISREG(mode): return 'not_regular'
    except (OSError,IOError): pass
    if isinstance(exc,GuardError): return 'unsafe_or_changed'
    return 'read_failed'

def doctor_raid():
    try: rows=doctor_read('/proc/mdstat').splitlines()
    except (IOError,OSError): return {'status':'unavailable'}
    arrays=sum(bool(re.match(r'^md\S*\s*:',line)) for line in rows)
    degraded=sum(bool(re.search(r'\[[U_]*_[U_]*\]',line)) for line in rows)
    actions=sorted(set(re.findall(r'\b(check|resync|recovery|repair|reshape)\s*=', '\n'.join(rows))))
    return dict(arrays=arrays,degraded=degraded,activity=','.join(actions) or 'none')

DB_COUNTERS=('Questions','Slow_queries','Created_tmp_disk_tables','Uptime','Threads_running','Threads_connected')

def doctor_db():
    # Optional, local socket only. One fixed status statement, no SQL text
    # or error detail from the server reaches the report.
    client=next((x for x in ('mariadb','mysql') if os.access('/usr/bin/'+x,os.X_OK)),None)
    if not client: return {}
    sql="SHOW GLOBAL STATUS WHERE Variable_name IN ('"+"','".join(DB_COUNTERS)+"')"
    rc,out,_=doctor_check(['/usr/bin/'+client,'--no-defaults','--protocol=socket','--connect-timeout=1',
                           '--batch','--skip-column-names','-e',sql])
    if rc!=0: return {}
    values={}
    for line in out.splitlines():
        pair=line.split()
        if len(pair)==2 and pair[0] in DB_COUNTERS and re.match(r'^[0-9]{1,20}$',pair[1]):
            values[pair[0]]=int(pair[1])
    if 'Uptime' not in values: return {}
    values['_time']=monotonic_now()
    return values

def doctor_db_rates(first,last):
    if not last: return {'status':'unavailable'}
    result={k:last[k] for k in DB_COUNTERS if k in last}
    if not first or last['Uptime']<first['Uptime']: return result
    dt=last['_time']-first['_time']
    if dt<=0: return result
    result['sample_s']=round(dt,2)
    for k in ('Questions','Slow_queries','Created_tmp_disk_tables'):
        if k in last and k in first and last[k]>=first[k]:
            result[k+'_s']=round((last[k]-first[k])/dt,2)
    return result

def doctor_activity(first,samples):
    # Use the last observed counters for each pid/start pair, even when
    # a process exits between the first and final snapshots.
    ticks=collections.Counter(); arrivals=collections.Counter()
    start=first.get('uptime_ticks')
    seen={key:(name,value) for key,(name,value,_) in first['procs'].items() if name in DOCTOR_SERVICES}
    missed=first['missed']; truncated=first['truncated']
    for snap in samples:
        missed+=snap['missed']
        truncated=truncated or snap['truncated']
        for key,(service,total,rss) in snap['procs'].items():
            if service not in DOCTOR_SERVICES: continue
            old=seen.get(key)
            if old and old[0]==service:
                ticks[service]+=max(0,total-old[1])
            elif not old:
                arrivals[service]+=1
                if start is not None and key[1]>start: ticks[service]+=total
            seen[key]=(service,total)
    scale=100./(os.sysconf('SC_CLK_TCK')*max(.001,snap['time']-first['time']))
    activity={name:(round(ticks[name]*scale,1),arrivals[name]) for name in DOCTOR_SERVICES}
    return snap,activity,missed,truncated

def doctor_intervals(seconds):
    for _ in range(seconds*4):
        time.sleep(.25)
        yield doctor_snapshot()

def doctor_coverage(sites,inventory):
    recognized=sum(1 for s in sites if s.get('parsed') and not s.get('error'))
    total=inventory.get('selected',len(sites))
    return dict(selected=total,attempted=len(sites),recognized=recognized,
                failed=sum('error' in s for s in sites),not_scanned=max(0,total-len(sites)),
                recognized_pct=round(100.*recognized/total,1) if total else None,
                windows_with_edges=sum(bool(s.get('boundaries')) and not s.get('unparsed') for s in sites),
                omitted=inventory.get('omitted',0))

def doctor_resources(a,b,local):
    elapsed=max(.001,b['time']-a['time'])
    metrics={'sample_s':round(elapsed,3),'cpu_capacity':available_cpus()}
    try:
        for period,value in zip((1,5,15),os.getloadavg()):
            metrics['load_%dm'%period]=round(value,2)
        if metrics['cpu_capacity']:
            metrics['load_per_cpu']=round(metrics['load_1m']/metrics['cpu_capacity'],2)
    except (AttributeError,OSError): pass
    delta=[max(0,y-x) for x,y in zip(a.get('cpu',[]),b.get('cpu',[]))]
    if len(delta)==8 and sum(delta):
        for label,idx in [('cpu_busy_pct',(0,1,2,5,6)),('cpu_system_pct',(2,)),('iowait_pct',(4,)),('steal_pct',(7,))]:
            metrics[label]=round(100.*sum(delta[i] for i in idx)/sum(delta),2)
    for name,key in [('MemTotal','ram_total_mib'),('MemAvailable','ram_available_mib'),('SwapTotal','swap_total_mib')]:
        if name in b: metrics[key]=round(b[name]/1024.,1)
    if 'SwapTotal' in b and 'SwapFree' in b:
        metrics['swap_used_mib']=round((b['SwapTotal']-b['SwapFree'])/1024.,1)
    for name,key in [('tasks','tasks_s'),('pgpgin','read_kib_s'),('pgpgout','write_kib_s'),('pswpin','swap_in_pages_s'),('pswpout','swap_out_pages_s')]:
        if name in a and name in b and b[name]>=a[name]:
            metrics[key]=round((b[name]-a[name])/elapsed,2 if name=='tasks' else 1)
    ticks_s=os.sysconf('SC_CLK_TCK')*elapsed
    page_mib=os.sysconf('SC_PAGE_SIZE')/1048576.
    services={name:dict(count=0,cpu_pct=0.,rss_mib=0.) for name in DOCTOR_SERVICES}
    top=[]; unmatched=0
    for key,(service,ticks,pages) in b['procs'].items():
        old=a['procs'].get(key)
        cpu_pct=None
        if old is not None and old[0]==service and ticks>=old[1]:
            cpu_pct=100.*(ticks-old[1])/ticks_s
        else: unmatched+=1
        if service in services:
            s=services[service]; s['count']+=1
            s['rss_mib']+=pages*page_mib
            if cpu_pct is not None: s['cpu_pct']+=cpu_pct
        if cpu_pct is not None:
            row=dict(pid=key[0],service=service,cpu_pct=round(cpu_pct,1),rss_mib=round(pages*page_mib,1))
            if local:
                try:
                    row['comm']=re.sub('[^A-Za-z0-9_.+-]','_',doctor_read('/proc/%d/comm'%key[0]).strip()[:32])
                except (OSError,IOError): pass
            top.append(row)
    for s in services.values():
        for k in ('cpu_pct','rss_mib'): s[k]=round(s[k],1)
    top.sort(key=lambda r:(-r['cpu_pct'],-r['rss_mib'],r['pid']))
    return dict(metrics=metrics,services=services,top=top[:8],processes_seen=len(b['procs']),
                processes_truncated=a['truncated'] or b['truncated'],
                process_reads_missed=a['missed']+b['missed'],processes_unmatched=unmatched)

def doctor_check(args):
    try: return command(args,2)
    except GuardError: return -1,'',''

def doctor_platform():
    checks={'root':os.geteuid()==0,'python':'%d.%d.%d'%sys.version_info[:3],
            'systemd':os.path.isdir('/run/systemd/system')}
    for name in ('curl','timeout','nginx','httpd','apache2','systemctl'):
        checks[name]=any(os.access(os.path.join(p,name),os.X_OK) for p in os.environ['PATH'].split(':'))
    if checks['systemd'] and checks['systemctl'] and checks['timeout']:
        for unit in ('nginx','server-guard-expire.timer'):
            rc,out,_=doctor_check(['systemctl','is-active',unit])
            checks[unit+'_state']=out.strip() if out.strip() in ('active','inactive','failed','activating') else 'unknown'
    if checks['nginx']:
        rc,out,err=doctor_check(['nginx','-v'])
        v=re.search(r'nginx/([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})',out+err)
        if v and not rc:
            checks['nginx_version']=v.group(1)
            checks['observe_version_ok']=tuple(map(int,v.group(1).split('.')))>=(1,17,1)
    # nginx -T can open/create logs. Only inspect bounded standard config files.
    found=0; conflicts=False; proxy=False
    paths=['/etc/nginx/nginx.conf']+sorted(glob.glob('/etc/nginx/conf.d/*.conf'))[:63]
    for path in paths:
        try: body=decode(read_bytes(path,256*1024))
        except (OSError,IOError,GuardError): continue
        found+=1
        if RATE_DIRECTIVE.search(body): conflicts=True
        if re.search(r'(?m)^\s*(?:real_ip_header|set_real_ip_from|real_ip_recursive)\s',body): proxy=True
    checks.update(config_files_sampled=found,limit_req_seen=conflicts,real_ip_seen=proxy)
    return checks

def doctor_id(value):
    return digest(value.encode('utf-8'))[:16]

def doctor_stats():
    return dict(requests=0,http_2xx=0,http_4xx=0,http_403=0,http_444=0,http_429=0,http_5xx=0,http_499=0,rt=[],urt=[])

def doctor_finish(stats):
    for key in ('rt','urt'):
        samples=sorted(stats.pop(key))
        stats[key+'_samples']=len(samples)
        if samples:
            stats[key+'_p95_ms']=round(samples[(95*len(samples)-1)//100]*1000,2)
            stats[key+'_sum_s']=round(sum(samples),3)
    return stats

def doctor_http(lines,now,deadline,local,depth,proxy=None):
    totals=doctor_stats(); paths={}; cache={}; first=None; last=None
    bad=0; parsed=0; overflow=False
    sources=collections.Counter(); buckets=collections.Counter(); proxy_hits=0; wp_hits=0; wp_denied=0
    source_cap=False
    for i,line in enumerate(lines):
        if i%256==0: check_budget(deadline)
        m=LOG.match(line)
        addr=ip_bytes(m.group(1)) if m else None
        if not addr or len(m.group(2))>64:
            bad+=1; continue
        stamp=m.group(2)
        if stamp not in cache:
            if len(cache)>=2048: cache.clear()
            cache[stamp]=timestamp(stamp)
        ts=cache[stamp]
        if ts is None or ts>now+5: bad+=1; continue
        parsed+=1
        if ts>=now: continue
        first=ts if first is None else min(first,ts)
        depth["first"]=first
        last=ts if last is None else max(last,ts)
        if ts<now-60: continue
        buckets[ts]+=1
        if addr in sources or len(sources)<8192: sources[addr]+=1
        else: source_cap=True
        if proxy and addr==proxy: proxy_hits+=1
        path=m.group(4).split('?',1)[0]
        if path.lower().startswith(('/wp-','/wp_','/xmlrpc.php')):
            wp_hits+=1
            if m.group(5) in ('403','429','444'): wp_denied+=1
        if len(path)>200: path='[long]'
        if path not in paths:
            if len(paths)>=4096: overflow=True; path='[other]'
            if path not in paths: paths[path]=doctor_stats()
        code=m.group(5)
        times=DOCTOR_TIMES.match(line[m.end():])
        for record in (totals,paths[path]):
            record['requests']+=1
            record['http_2xx']+=int(code[0]=='2')
            record['http_4xx']+=int(code[0]=='4')
            record['http_403']+=int(code=='403')
            record['http_444']+=int(code=='444')
            record['http_429']+=int(code=='429')
            record['http_499']+=int(code=='499')
            record['http_5xx']+=int(code.startswith('5'))
            if times:
                record['rt'].append(float(times.group(1)))
                if times.group(2) not in (None,'-'): record['urt'].append(float(times.group(2)))
    routes=[]
    for path,stats in paths.items():
        stats['id']=doctor_id(path)
        if local and re.match(r'^/[a-zA-Z0-9_./-]{0,199}\Z',path): stats['path']=path
        routes.append(doctor_finish(stats))
    routes.sort(key=lambda x:(-x.get('rt_sum_s',0),-x['requests'],x['id']))
    full=first is not None and first<=now-60 and last>=now-5
    totals.update(logged_ips=len(sources),ips_capped=source_cap,peak_rps=max(buckets.values()) if buckets else 0,
                  top_ip_requests=max(sources.values()) if sources and not source_cap else None,wp_like=wp_hits,wp_denied=wp_denied)
    if proxy: totals['proxy_hits']=proxy_hits
    totals.update(parsed=parsed,unparsed=bad,paths_grouped=overflow,boundaries=full,
                  last_age_s=now-last if last is not None else None,top_paths=routes[:5])
    return doctor_finish(totals)

def doctor_sites(domain,now,seconds,local,inventory=None,proxy=None):
    if inventory is None: inventory={}
    sites=[]; partial=False
    deadline=monotonic_now()+seconds
    try: logs=discover_logs(domain,now,quiet=True,inventory=inventory)
    except (OSError,IOError,GuardError): return [],True
    if not domain and not logs:
        # A standard shared log cannot safely be attributed to one vhost.
        for path in ('/var/log/nginx/access.log','/var/log/apache2/access.log','/var/log/httpd/access_log'):
            try: st=os.stat(path)
            except (OSError,IOError): continue
            if stat.S_ISREG(st.st_mode) and st.st_mtime>=now-WINDOW:
                logs.append((st.st_mtime,None,path))
    inventory['selected']=len(logs)
    for _,name,path in logs:
        item={'id':doctor_id(name or path),'shared_log':name is None}
        item['source']='frontend' if path.endswith('-frontend.access.log') else ('backend' if path.endswith('-backend.access.log') else 'access')
        if local:
            if name: item['domain']=name
            else: item['log']=path
        try:
            with regular_open(path) as f:
                depth={}
                stream=tail_records(f,now,deadline,[],depth,now-60,(120000,24*1024*1024))
                item.update(doctor_http(stream,now,deadline,local,depth,proxy))
                item['tail_limited']=depth['limited']
                if not item['parsed']: item['error']='unrecognized_or_empty'
        except ScanDeadline:
            partial=True; break
        except (GuardError,OSError,IOError) as exc: item['error']=log_error(path,exc)
        sites.append(item)
    sites.sort(key=lambda x:(-x.get('rt_sum_s',0),-x.get('requests',0),x['id']))
    return sites,partial or any(s.get("error") for s in sites)

def doctor_baseline(path):
    try:
        data=json.loads(decode(read_bytes(path,1024*1024)))
        if (isinstance(data,dict) and data.get('schema')==DOCTOR_SCHEMA and
                isinstance(data.get('metrics'),dict) and isinstance(data.get('sites'),list)):
            return data
    except (OSError,IOError,ValueError,RuntimeError,GuardError): pass
    fail('Invalid doctor baseline. Use a regular --doctor --json file up to 1 MiB.')

def doctor_diff(report,old):
    # Compare only named numeric fields. Never echo strings from a supplied file.
    def changes(current,prior,keys):
        result={}
        for key in keys:
            x=current.get(key); y=prior.get(key)
            if (type(x) in (float,int) and type(y) in (float,int)
                    and abs(x)<1e16 and abs(y)<1e16):
                result[key]=round(x-y,3)
        return result
    if not report.get('boot_id') or report['boot_id']!=old.get('boot_id'):
        fail('Cannot compare different or unidentified system boots.')
    if old.get('schema')!=DOCTOR_SCHEMA or type(old.get('epoch'))!=int or old['epoch']>=report['epoch']:
        fail('Expected an earlier doctor snapshot.')
    elapsed=report['epoch']-old['epoch']
    diff={'elapsed_s':elapsed,'system':changes(report['metrics'],old['metrics'],
          ('cpu_busy_pct','iowait_pct','steal_pct','load_1m','ram_available_mib','swap_used_mib','read_kib_s','write_kib_s')),'sites':{}}
    def usable(site):
        return site.get('boundaries') and not site.get('unparsed') and not site.get('error')
    diff['services']={}
    previous=old.get('services')
    if isinstance(previous,dict):
        for name,service in report['services'].items():
            if isinstance(previous.get(name),dict):
                diff['services'][name]=changes(service,previous[name],('cpu_pct','rss_mib','count'))
    prior={s['id']:s for s in old['sites'] if isinstance(s,dict) and isinstance(s.get('id'),type(u'')) and usable(s)}
    for site in report['sites']:
        before=prior.get(site['id'])
        if elapsed<60 or not before or not usable(site): continue
        diff['sites'][site['id']]=changes(site,before,('requests','http_429','http_499','http_5xx','rt_p95_ms','urt_p95_ms'))
    return diff

def doctor_http_totals(sites):
    counters=('requests','http_2xx','http_4xx','http_403','http_429','http_444','http_499',
              'http_5xx','wp_like','wp_denied','proxy_hits','unparsed','rt_samples')
    return {key:sum(s.get(key,0) for s in sites) for key in counters if any(key in s for s in sites)}

def doctor_text(report,brief=False):
    def fields(data):
        return ' '.join('%s=%s'%(k,data[k]) for k in sorted(data) if k!='top_paths')
    print('SERVER GUARD',VERSION,'DOCTOR UTC',report['utc'],'LOCAL' if report['local'] else 'SHARE')
    print('Только диагностика. Конфигурация и службы не изменены.')
    print('SYSTEM',fields(report['metrics']))
    print('CPU процессов в % одного ядра, RSS суммирует общие страницы. Системные счётчики могут относиться ко всему хосту.')
    print('PROCESSES seen=%d missed=%d unmatched=%d truncated=%s'%(report['processes_seen'],
          report['process_reads_missed'],report['processes_unmatched'],report['processes_truncated']))
    for name in DOCTOR_SERVICES: print('SERVICE',name,fields(report['services'][name]))
    for proc in report['top']: print('TOP',fields(proc))
    print('RAID',fields(report['raid']))
    if 'db' in report: print('DB',fields(report['db']))
    print('CHECK',fields(report['checks']))
    print('Предварительная проверка стандартных файлов. Для проверки конкретного плана используйте --dry-run.')
    print('HTTP 60s sites=%d partial=%s'%(len(report['sites']),report['partial']))
    print('COVERAGE',fields(report['coverage']))
    print('LOG_TOTAL',fields(report['log_total']))
    sites=report['sites']
    if brief:
        errors=collections.Counter(s['error'] for s in sites if 'error' in s)
        if errors: print('LOG_ERRORS',fields(errors))
        sites=sorted((s for s in sites if not s.get('error')),key=lambda s:-s['requests'])[:10]
        print('Краткая выборка до 10 сайтов по числу запросов. LOG_TOTAL учитывает все проверенные журналы.')
    for site in sites:
        if brief:
            keys=('id','domain','source','requests','peak_rps','logged_ips','ips_capped','top_ip_requests',
                  'proxy_hits','http_2xx','http_4xx','http_5xx','wp_like','wp_denied','rt_p95_ms','boundaries')
            print('SITE',fields({k:site[k] for k in keys if k in site}))
        else:
            print('SITE',fields(site))
            for route in site.get('top_paths',[]): print('  PATH',fields(route))
    if report.get('diff'):
        diff=report['diff']
        print('Изменения относительно исходного замера через %d с'%diff['elapsed_s'])
        print('DELTA',fields(diff['system']))
        for key,value in sorted(diff['services'].items()): print('DELTA SERVICE',key,fields(value))
        for key,value in sorted(diff['sites'].items()): print('DELTA SITE',key,fields(value))
        if not diff['sites']: print('Нет сопоставимых непересекающихся окон HTTP за 60 с.')
    for msg in report['notes']: print('INFO',msg)
    if not report['local']: print('Для расшифровки имён на сервере используйте --doctor --local. Этот локальный вывод не публикуйте.')

def doctor_main(argv,collect=False):
    global EXTRA_LOG,QUICK
    parser=argparse.ArgumentParser(prog='server_guard.sh --doctor',description='Read-only resource and HTTP report')
    parser.add_argument('--domain',help='Only inspect the named virtual host')
    parser.add_argument('--log',help='Absolute combined log for --domain')
    parser.add_argument('--scan-seconds',type=int,default=10,help='HTTP scan budget, 5..120')
    parser.add_argument('--local',action='store_true',help='Private report with domains, paths and executable names')
    output=parser.add_mutually_exclusive_group()
    output.add_argument('--brief',action='store_true',help='Summarize all logs and list up to ten busiest sites')
    output.add_argument('--json',action='store_true',help='Emit a single JSON snapshot to stdout')
    parser.add_argument('--sample-seconds',type=int,default=3,help='Process sampling duration, 1..10 seconds')
    parser.add_argument('--proxy-ip',help='Count this known proxy address in logs without showing it')
    parser.add_argument('--db-status',action='store_true',help='Read local MariaDB/MySQL global counters over the default Unix socket')
    parser.add_argument('--compare',help='Earlier --doctor --json snapshot from this boot')
    args=parser.parse_args(argv)
    domain=(args.domain or '').lower()
    if args.domain is not None and not valid_domain(domain): parser.error('Invalid domain')
    if args.log is not None and (not domain or not os.path.isabs(args.log)): parser.error('Use --log with --domain and an absolute path')
    if not 5<=args.scan_seconds<=120: parser.error('Invalid scan budget')
    if not 1<=args.sample_seconds<=10: parser.error('Invalid process sampling duration')
    proxy=ip_bytes(args.proxy_ip) if args.proxy_ip else None
    if args.proxy_ip is not None and not proxy: parser.error('Invalid proxy address')
    EXTRA_LOG=args.log; QUICK=True
    old=doctor_baseline(args.compare) if args.compare is not None else None
    db_start=doctor_db() if args.db_status else None
    first=doctor_snapshot()
    last,activity,missed,truncated=doctor_activity(first,doctor_intervals(args.sample_seconds))
    report=doctor_resources(first,last,args.local)
    report['process_reads_missed']=missed
    report['processes_truncated']=truncated
    for name,(pct,count) in activity.items():
        report['services'][name].update(cpu_pct=pct,new_seen=count)
    del first,last
    if args.db_status: report['db']=doctor_db_rates(db_start,doctor_db())
    report['raid']=doctor_raid()
    now=int(time.time())
    try: boot=doctor_id(doctor_read('/proc/sys/kernel/random/boot_id').strip())
    except (OSError,IOError): boot=None
    inventory={}
    sites,partial=doctor_sites(domain,now,args.scan_seconds,args.local,inventory,proxy)
    report['coverage']=doctor_coverage(sites,inventory)
    report['log_total']=doctor_http_totals(sites)
    checks=doctor_platform()
    notes=[]
    if any(s.get('shared_log') for s in sites): notes.append('Общий журнал может содержать несколько сайтов. Связь с конкретным доменом не установлена.')
    if args.db_status and report['db'].get('status')=='unavailable': notes.append('Локальные счётчики БД недоступны. Проверьте клиент и доступ через Unix-сокет.')
    if any(s.get('proxy_hits') for s in sites): notes.append('В журнале виден IP прокси. До проверки передачи адресов не ограничивайте его.')
    if any(s.get('error')=='symlink_refused' for s in sites): notes.append('Символическая ссылка отклонена. Используйте --log с прямым путём к журналу Nginx.')
    if report['coverage']['omitted']: notes.append('Показаны только самые свежие журналы. Уточните --domain.')
    if report['processes_truncated']: notes.append('Превышен лимит процессов. Статистика служб неполная.')
    if not sites or inventory.get('omitted') or any(s.get('unparsed') for s in sites):
        partial=True
    if not sites: notes.append('Свежие доменные журналы не найдены. Проверьте права или укажите --domain и --log одного сайта.')
    if partial: notes.append('Анализ HTTP неполный. Проверьте COVERAGE и ошибки журналов. При нехватке времени укажите --domain или увеличьте --scan-seconds.')
    if any(s.get('error')=='unrecognized_or_empty' or s.get('unparsed') for s in sites): notes.append('Проверьте права и формат журнала. Ожидается combined.')
    if any(not s.get('error') and not s.get('boundaries') for s in sites): notes.append('Нет данных на границах минуты. Число запросов может быть занижено.')
    if any(s.get('requests') for s in sites) and not any(s.get('rt_samples') for s in sites): notes.append('Нет замеров задержки. Ожидается combined с полем rt=$request_time и необязательным urt=$upstream_response_time.')
    if not checks['systemd']: notes.append('Не обнаружен systemd. Проверьте управление службами до применения.')
    if not checks['nginx'] or not checks.get('observe_version_ok'): notes.append('Проверьте версию Nginx и поддержку limit_req_dry_run перед наблюдением.')
    if checks['limit_req_seen']: notes.append('Обнаружены директивы limit_req. Проверьте наследование.')
    if checks['real_ip_seen']: notes.append('Проверьте доверенные прокси и соответствие адресов перед ограничением по IP.')
    if report['metrics'].get('load_per_cpu',0)>=1: notes.append('Высокая нагрузка. Проверьте процессы и ожидание ввода-вывода.')
    report.update(schema=DOCTOR_SCHEMA,version=VERSION,epoch=now,boot_id=boot,local=args.local,
                  utc=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(now)),sites=sites,
                  partial=partial,checks=checks,notes=notes)
    if collect: return report
    if old is not None: report['diff']=doctor_diff(report,old)
    if args.json: print(json.dumps(report,sort_keys=True,allow_nan=False))
    else: doctor_text(report,args.brief)
    return 4 if partial else 0

def main():
    global BACKEND,POLICY,RATE,ALLOW,TTL,EXTRA_INCLUDE,EXTRA_LOG,VERIFY_DNS,CF_CHECK,EXTERNAL_EXPIRY,WORDPRESS,OBSERVE,HISTORY,AUTO_SCAN,VERBOSE,FINAL_REPORT,RUN_RESULT,PROXY_IP,QUICK,SCAN_SECONDS,SCAN_PARTIAL
    FINAL_REPORT=False; RUN_RESULT='Изменения не внесены.'
    if '--doctor' in sys.argv[1:]:
        argv=sys.argv[1:]
        argv.remove('--doctor')
        return doctor_main(argv)
    parser=argparse.ArgumentParser(epilog='Use --doctor --help for read-only diagnostics and before/after comparison.',description='Server Guard '+VERSION+' — bounded local HTTP flood mitigation')
    parser.add_argument('--version',action='version',version=VERSION)
    parser.add_argument('--domain',help='Limit inspection to one exact vhost')
    parser.add_argument('--route',help='Select one exact PHP path among current behavioral candidates for --domain')
    mode=parser.add_mutually_exclusive_group(); mode.add_argument('--apply',action='store_true',help='Preview and ask before applying'); mode.add_argument('--dry-run',action='store_true',help='Report and preview only, never ask or apply'); mode.add_argument('--rollback',metavar='DOMAIN',help='Remove only managed rules for domain')
    parser.add_argument('--yes',action='store_true',help='Explicitly approve without a terminal; requires --apply')
    parser.add_argument('--block-crawlers',action='store_true',help='Also block selected named crawlers; requires --domain and --apply')
    mode.add_argument('--monitor',action='store_true',help='Foreground read-only monitoring')
    mode.add_argument('--expire-only',action='store_true',help='Remove expired managed rules')
    parser.add_argument('--expire',action='store_true',help='Allow monitor to remove expired rules')
    parser.add_argument('--interval',type=int,default=60)
    parser.add_argument('--ttl',type=int,default=0,help='Lifetime seconds; requires active expiry timer or --external-expiry')
    parser.add_argument('--external-expiry',action='store_true',help='Explicitly take responsibility for an external expiry worker')
    parser.add_argument('--cloudflare-check',action='store_true',help='Compare configured real_ip trust entries with official Cloudflare ranges (read-only HTTPS)')
    parser.add_argument('--backend',choices=['auto','nginx','apache'],default='auto')
    parser.add_argument('--policy',choices=['rate','block'],help='Default: rate for nginx, block for Apache')
    parser.add_argument('--rate',type=int,help='Requests/s (1-100) per matching address for behavioral routes, shared for signatures')
    buckets=parser.add_mutually_exclusive_group()
    buckets.add_argument('--shared-sources',action='store_true',help='One rate for 2-128 reviewed repeat addresses on an exact route')
    buckets.add_argument('--shared-route',action='store_true',help='Opt in to one aggregate bucket on a distributed exact route, requires domain and rate')
    parser.add_argument('--allow',action='append',default=[],help='Explicit IP/CIDR exemption (repeatable)')
    parser.add_argument('--verify-search',action='store_true',help='Bounded reverse and forward DNS checks for logged Google/Yandex claims')
    parser.add_argument('--include',help='Exact absolute existing unique server-level wildcard include')
    parser.add_argument('--log',help='Explicit access-log path, requires --domain')
    mode.add_argument('--list',action='store_true',help='List managed profiles without changing configuration')
    classification=parser.add_mutually_exclusive_group()
    classification.add_argument('--wordpress',action='store_true',help='Public WordPress routes (also checked automatically)')
    classification.add_argument('--php-only',action='store_true',help='Legacy exact PHP URL classification, including Apache block adapter')
    parser.add_argument('--verbose',action='store_true',help='Show detailed log, UA and route statistics')
    parser.add_argument('--since',help='Historical UTC start YYYY-MM-DDTHH:MM:SSZ; requires explicit domain/log')
    parser.add_argument('--until',help='Historical UTC end YYYY-MM-DDTHH:MM:SSZ; inclusive, report only')
    parser.add_argument('--sar-file',help='Optional local sysstat archive for historical CPU/load/RAM context (same UTC day)')
    parser.add_argument('--observe',action='store_true',help='Nginx limit_req_dry_run; requires --apply or --dry-run')
    parser.add_argument('--proxy-ip',help='Explicit IPv4 address seen in logs for a known reverse proxy; exact-route rate plan, never ban the proxy')
    scan=parser.add_mutually_exclusive_group()
    scan.add_argument('--quick',action='store_true',help='Current traffic only (default for interactive and dry-run)')
    scan.add_argument('--deep-scan',action='store_true',help='Include historical lookback (more CPU/time)')
    parser.add_argument('--scan-seconds',type=int,default=20,help='Soft time budget for live scan (5-120); incomplete scans cannot apply')
    args=parser.parse_args()
    interactive=not any((args.apply,args.dry_run,args.rollback,args.monitor,args.expire_only,args.list,args.since,args.until))
    PROXY_IP=args.proxy_ip; QUICK=args.quick or bool(PROXY_IP) or ((interactive or args.dry_run) and not args.deep_scan); SCAN_SECONDS=args.scan_seconds; SCAN_PARTIAL=False
    if not 5<=SCAN_SECONDS<=120: parser.error('--scan-seconds must be 5..120')
    aggregate=args.shared_route or args.shared_sources
    if args.route is not None and (not (args.apply or args.dry_run) or not args.domain
            or not ROUTE.match(args.route) or protected_path(args.route) or args.yes
            or PROXY_IP or args.allow or args.php_only or args.block_crawlers
            or args.backend=='apache' or args.policy=='block' or args.since or args.until):
        parser.error('--route requires an exact public PHP path, --domain and --dry-run or --apply, Nginx rate only, no automatic approval')
    if aggregate and (not (args.apply or args.dry_run) or not args.domain or args.rate is None
            or args.yes or PROXY_IP or args.allow or args.php_only or args.block_crawlers
            or args.backend=='apache' or args.policy=='block' or args.since or args.until):
        parser.error('Shared route modes require --apply or --dry-run, --domain and --rate, no --yes, proxy or allowlist')
    if PROXY_IP:
        parsed=ip_bytes(PROXY_IP)
        if (not parsed or parsed[0]!=socket.AF_INET or socket.inet_ntop(socket.AF_INET,parsed[1])!=PROXY_IP
                or not args.domain or not (args.dry_run or args.apply) or args.yes
                or args.policy=='block' or args.backend=='apache' or args.allow or args.block_crawlers
                or args.since or args.until or args.php_only or args.wordpress or args.include):
            parser.error('--proxy-ip requires one canonical IPv4, explicit --domain and --dry-run or --apply; Nginx rate only, no automatic approval, allowlist or history')
        if args.log and args.log.endswith('-backend.access.log'): parser.error('Proxy mode requires a frontend access log')
        if args.apply and not args.observe and args.rate is None: parser.error('Proxy enforcement requires explicit --rate; first use --apply --observe')
    AUTO_SCAN=not (args.php_only or args.block_crawlers); WORDPRESS=args.wordpress or AUTO_SCAN; VERBOSE=args.verbose or not AUTO_SCAN; OBSERVE=args.observe; HISTORY=None
    if args.since or args.until:
        if not (args.since and args.until and args.domain and args.log) or args.apply or args.monitor or args.rollback or args.expire_only or args.list or args.yes or args.observe or args.ttl or args.block_crawlers:
            parser.error('History requires --since --until --domain --log; report-only')
        HISTORY=(utc_arg(args.since),utc_arg(args.until))
        if not 0<=HISTORY[1]-HISTORY[0]<=86400: parser.error('Historical interval must be 0..24 hours')
    if args.sar_file and (not HISTORY or not os.path.isabs(args.sar_file) or args.since[:10]!=args.until[:10]): parser.error('--sar-file requires history, absolute archive path and same UTC day')
    if OBSERVE and (not (args.apply or args.dry_run) or args.policy=='block'): parser.error('--observe requires --apply or --dry-run with rate policy')
    if args.wordpress and args.block_crawlers: parser.error('--wordpress does not combine with broad crawler blocking')
    BACKEND=args.backend; POLICY=args.policy or 'rate'; RATE=args.rate or 5; ALLOW=args.allow; TTL=args.ttl; EXTRA_INCLUDE=args.include; EXTRA_LOG=args.log; VERIFY_DNS=args.verify_search; CF_CHECK=args.cloudflare_check; EXTERNAL_EXPIRY=args.external_expiry
    if args.rate is not None and not 1<=args.rate<=100: parser.error('Rate must be 1-100')
    if args.rate is not None and args.policy=='block': parser.error('--rate requires --policy rate')
    if not 30<=args.interval<=3600 or not 0<=TTL<=604800: parser.error('Invalid interval/TTL')
    if len(ALLOW)>64 or not all(valid_network(x) for x in ALLOW): parser.error('Invalid allowlist address/CIDR')
    if args.log and (not args.domain or not os.path.isabs(args.log)): parser.error('--log requires an absolute path and --domain')
    if EXTRA_INCLUDE and (not args.domain or not re.match(r'^/[A-Za-z0-9_./-]+(?:\*|\*\.conf)$',EXTRA_INCLUDE) or '/..' in EXTRA_INCLUDE or EXTRA_INCLUDE.endswith('/*')): parser.error('Invalid explicit include; --domain required')
    if args.expire and not args.monitor: parser.error('--expire requires --monitor')
    if args.external_expiry and not TTL: parser.error('--external-expiry requires --ttl')
    if (args.expire or args.expire_only) and os.geteuid()!=0: fail('Expiry requires root')
    domain=(args.domain or '').lower()
    if args.domain and not valid_domain(domain): parser.error('Invalid domain')
    if args.yes and not args.apply: parser.error('--yes requires --apply')
    if args.rollback and (args.domain or args.block_crawlers or not valid_domain(args.rollback)): parser.error('Invalid rollback arguments')
    if args.block_crawlers and not (domain and args.apply): parser.error('--block-crawlers requires explicit --domain and --apply')
    if (args.apply or args.rollback) and os.geteuid()!=0: fail('Apply/rollback requires root')
    FINAL_REPORT=True
    print('SERVER GUARD',VERSION,'mode='+('history' if HISTORY else 'list' if args.list else 'rollback' if args.rollback else 'expire' if args.expire_only else 'monitor' if args.monitor else 'dry-run' if args.dry_run else 'auto-approved' if args.yes else 'interactive'))
    if args.rollback:
        lock=state_setup()
        try: rollback(args.rollback.lower())
        finally: os.close(lock)
        return
    if args.list:
        show_managed(managed_profiles(domain)); return
    if HISTORY:
        print('HISTORICAL UTC interval',args.since,args.until,'classification='+('public routes' if WORDPRESS else 'php'),'report only')
        inspect(domain)
        if args.sar_file:
            print('=== SYSSTAT ARCHIVE CONTEXT (verify date/timezone in header; interval averages, not per-request causality) ===')
            try:
                if not stat.S_ISREG(os.stat(args.sar_file).st_mode): fail('Not a regular sysstat archive')
                start_context=max(HISTORY[0]-900,HISTORY[0]-(HISTORY[0]%86400))
                start_clock=time.strftime('%H:%M:%S',time.gmtime(start_context))
                print('SYSSTAT context includes up to 15 minutes before the requested interval.')
                for flag in ('-q','-u','-r'):
                    rc,out,err=command(['env','TZ=UTC','S_TIME_FORMAT=ISO','sar',flag,'-f',args.sar_file,'-s',start_clock,'-e',args.until[11:19]],30)
                    print('SYSSTAT',flag)
                    if rc: print('SYSSTAT unavailable, exit='+str(rc))
                    elif len(out.strip().splitlines())<4: print(out,'No archive samples in requested interval; use a wider window.')
                    else: print(out)
            except (GuardError,OSError,IOError): print('SYSSTAT unavailable')
        print('Historical report only; no current protection plan or configuration changes.')
        return
    report_only=args.dry_run or (interactive and os.geteuid()!=0)
    if args.expire_only: expire_managed(); return
    if args.monitor: monitor(domain,args.interval,args.expire); return
    menu_action=None
    if interactive:
        menu_action=startup_menu(domain)
        if menu_action is None: return
        if menu_action=='deep': QUICK=False; VERBOSE=True; report_only=True
    guided=menu_action=='guide'
    if guided:
        if BACKEND=='apache' or POLICY!='rate' or not AUTO_SCAN or EXTRA_LOG or EXTRA_INCLUDE or args.deep_scan:
            fail('Запустите мастер без дополнительных настроек или только с --domain')
        BACKEND='nginx'
        opts=['--local','--scan-seconds',str(SCAN_SECONDS)]
        report=doctor_main(opts+(['--domain',domain] if domain else []),collect=True)
        domain=guide_select(report)
        if not domain: return
    if BACKEND=='auto': BACKEND=detect_backend()
    if args.policy is None: POLICY='block' if BACKEND=='apache' else 'rate'
    if args.rate is not None and POLICY!='rate': parser.error('--rate is only supported by Nginx')
    print('BACKEND',BACKEND,'POLICY',POLICY)
    print_platform()
    candidates=inspect(domain,group_sources=True) if args.shared_sources else inspect(domain)
    scan_completed=monotonic_now()
    if guided and not report_only:
        menu_action=guide_action(candidates)
        if not menu_action: return
    if interactive and os.geteuid()==0 and not report_only:
        cpu()
        result=interactive_menu(domain,candidates,BACKEND=='nginx' and POLICY=='rate' and AUTO_SCAN and not ALLOW and not EXTRA_INCLUDE,action=menu_action)
        if result is None: return
        if PROXY_IP: scan_completed=monotonic_now()
    else:
        if SCAN_PARTIAL:
            RUN_RESULT='Неполная выборка: изменения не внесены.'; return 4
        result=None
    if result is None and not candidates and not args.block_crawlers:
        if not PROXY_IP: print('If a known reverse proxy hides client addresses, use --dry-run --domain DOMAIN --proxy-ip LOG_IP; do not ban the shared proxy.')
        RUN_RESULT='Новых правил нет: подходящие текущие кандидаты не обнаружены.'
        print('Нет подходящего текущего профиля защиты. Изменения не внесены.'); cpu()
        if AUTO_SCAN: print('При повторении нагрузки запустите --monitor --interval 30 (только наблюдение) или повторите анализ.')
        return 3 if args.apply or aggregate or args.route else 0
    if result is None and len(candidates)>1:
        print('Кандидаты защиты (выберите один домен; планы не объединяются автоматически):')
        for i,(_,candidate) in enumerate(candidates,1): print('%d) %s — %d совпавших запросов'%(i,candidate['domain'],candidates[i-1][0]))
        if report_only or os.geteuid()!=0 or args.yes:
            print('Для плана конкретного сайта используйте --domain DOMAIN; при нескольких кандидатах автоматического выбора нет.')
            return 3 if args.apply else 0
        choice=tty_choice('Номер домена (Enter = отмена): ')
        if not choice.isdigit() or len(choice)>9 or not 1<=int(choice)<=len(candidates): print('Отменено.'); return 6
        result=candidates[int(choice)-1][1]
    elif result is None: result=candidates[0][1] if candidates else {'domain':domain,'selected':[],'crawlers':[]}
    if args.route:
        choices=[g for g in result.get('behavior',[]) if g['route']==args.route]
        if len(choices)!=1 or not is_behavior(result['selected']) or result['crawlers']:
            print('Маршрут отсутствует в текущем списке доступных профилей. Изменения не внесены.')
            return 3
        result=select_route(result,choices[0])
    elif not interactive and is_behavior(result['selected']) and len(result.get('behavior',[]))>1:
        print('Уточните один путь из списка BEHAVIOR с помощью --domain и --route. Изменения не внесены.')
        return 3
    crawlers=KNOWN_CRAWLERS if args.block_crawlers else [g['name'] for g in result['crawlers']]
    if args.shared_sources and (not is_behavior(result['selected']) or not result['selected'][0].get('peers')):
        fail('--shared-sources needs 2..128 addresses with at least 30 requests in each of 3 distinct 5s intervals. No fallback to a broader rule')
    if args.shared_route:
        if is_behavior(result['selected']) and result['selected'][0].get('early'):
            fail('Early sample cannot authorize --shared-route. Review a longer sample')
        if not is_behavior(result['selected']) or result['selected'][0].get('peer'):
            fail('--shared-route requires a distributed exact route. Cannot widen another profile')
        result['selected'][0]['shared_route']=True
    if args.rate is None: RATE=adaptive_rate(result)
    if is_behavior(result['selected']):
        if args.yes: fail('Route-wide policy cannot be auto-approved; use interactive confirmation')
        if result['selected'][0].get('early') and not report_only and not OBSERVE:
            print('Ранний сигнал. На коротком окне разрешено только наблюдение. Используйте --apply --observe.')
            RUN_RESULT='Нужно дождаться более длинной выборки для ограничения.'
            return 5
        if not report_only and not OBSERVE and args.rate is None:
            value=tty_choice('Лимит маршрута на IP 1-100 запросов/сек (предложение %d; Enter = отмена): '%RATE)
            if not value.isdigit() or len(value)>3 or not 1<=int(value)<=100:
                print('Отменено.'); return 6
            RATE=int(value)
    if interactive and PROXY_IP and not OBSERVE and args.rate is None:
        print('Лимит общий для совпавших запросов, не для каждого посетителя. Возможны ложные срабатывания.')
        value=tty_choice('Введите лимит 1-100 запросов/сек (предложение %d; Enter = отмена): '%RATE)
        if not value.isdigit() or len(value)>3 or not 1<=int(value)<=100:
            print('Отменено.'); return
        RATE=int(value)
    plan=None
    try: plan=preflight(result['domain'],result['selected'],crawlers)
    except (GuardError,OSError,IOError) as e:
        show_plan(result,crawlers,None)
        RUN_RESULT='Защита не применена: безопасная интеграция не подтверждена.'
        print('Cannot apply safely:',e,'No changes.'); integration_hint(); return 5
    show_plan(result,crawlers,plan)
    if report_only or os.geteuid()!=0:
        print('PLAN ONLY; no changes.' if report_only else 'Root required to apply; no changes.'); return
    if AUTO_SCAN and not OBSERVE and POLICY=='rate': print('Будет ограничена частота только совпавших профилей; возможны ложные срабатывания. Для проверки без отклонения запросов используйте --apply --observe.')
    if aggregate and not OBSERVE:
        if tty_choice('Для подтверждения общего лимита введите домен '+domain+': ')!=domain:
            print('DECLINED; no configuration changed.'); return 6
    if not args.yes and not confirm():
        RUN_RESULT='Защита не применена: подтверждение не получено.'
        print('DECLINED; no configuration changed.')
        return 6
    if monotonic_now()-scan_completed>120:
        RUN_RESULT='Анализ устарел; запустите повторно. Изменения не внесены.'
        print(RUN_RESULT); return 6
    lock=state_setup()
    try: apply(result['domain'],result['selected'],crawlers,expected=plan,evidence=result)
    finally: os.close(lock)
    if guided:
        print('Снятие профиля через пункт 3 главного меню. Для точных маршрутов со снимком сравните HTTP через 7 минут в меню 2 → 7.')
if __name__=='__main__':
    for sig in (signal.SIGHUP,signal.SIGTERM): signal.signal(sig,interrupted)
    try: sys.exit(main() or 0)
    except KeyboardInterrupt:
        print('\nОперация прервана.',file=sys.stderr); sys.exit(130)
    except (GuardError,OSError,IOError) as e:
        print('ERROR:',e,file=sys.stderr); sys.exit(1)
    finally:
        if FINAL_REPORT: protection_status()
PY
