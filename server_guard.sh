#!/usr/bin/env bash
# Server Guard 0.9.0 — Linux / Bash 4.2+ / Python 2.7 or 3
set -o pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
if command -v python3 >/dev/null 2>&1; then PY=python3
elif command -v python2.7 >/dev/null 2>&1; then PY=python2.7
elif command -v python >/dev/null 2>&1 && python -c 'import sys; sys.exit(0 if sys.version_info[:2] >= (2,7) else 1)' ; then PY=python
else echo 'Server Guard needs Python 2.7 or 3 (no automatic package installs).' >&2; exit 1; fi
exec "$PY" - "$@" <<'PY'
# -*- coding: utf-8 -*-
from __future__ import print_function
import argparse, calendar, collections, datetime, errno, fcntl, glob, hashlib
import json, os, re, stat, subprocess, sys, tempfile, time, socket, fnmatch
VERSION = '0.9.0'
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
OBSERVE = False
HISTORY = None
HISTORY_MAX_BYTES = 128*1024*1024
HISTORY_MAX_LINES = 500000
SEARCH_LIMIT = 12
STATE = '/var/lib/server-guard'
GLOBAL = '/etc/nginx/conf.d'
MAX_FILES, MAX_BYTES, MAX_LINES, WINDOW = 12, 4*1024*1024, 10000, 300
DOMAIN = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z', re.I)
LOG = re.compile(r'^([0-9a-fA-F:.]+)\s+[^\[]*\[([^\]]+)\]\s+"(GET|HEAD|POST|OPTIONS|PUT|PATCH|DELETE) ([^\s"]+) HTTP/[^" ]+"\s+(\d{3})\s+\S+\s+"[^"\n]*"\s+"([^"\n]*)"')
UA = re.compile(r'^Mozilla/5\.0 \([A-Za-z0-9 ._;,+-]{1,140}\) AppleWebKit/537\.36 \(KHTML, like Gecko\) Chrome/[0-9]{2,3}(?:\.[0-9]{1,6}){3} Safari/537\.36$')
DYNAMIC = re.compile(r'\.php(?:/|$)', re.I)
# Explicit WordPress mode: classify original URLs, not the rewritten index.php.
# Exclude static assets and sensitive/admin routes from automated mitigation.
WP_PATTERN = r'^/(?!wp-admin(?:/|[?]|$)|wp-login[.]php(?:/|[?]|$)|wp-cron[.]php(?:/|[?]|$)|xmlrpc[.]php(?:/|[?]|$)|wp-json(?:/|[?]|$)|wp-content(?:/|[?]|$)|wp-includes(?:/|[?]|$)|[.]well-known(?:/|[?]|$))(?![^?]*[.](?:css|js|mjs|map|jpg|jpeg|png|gif|webp|avif|ico|svg|woff|woff2|ttf|otf|eot|mp4|webm|mp3|ogg|pdf|zip|gz|txt|xml)(?:[?]|$))[^?]*(?:[?].*)?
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
def read_bytes(p):
    with open(p, 'rb') as f: return f.read()
def command(args, seconds=15):
    try:
        p = subprocess.Popen(['timeout', '-k', '2s', str(seconds)+'s']+args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate()
        return p.returncode, decode(out), decode(err)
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

def sample_file(path):
    with open(path,'rb') as f:
        f.seek(0,2); size=f.tell(); start=max(0,size-MAX_BYTES); f.seek(start)
        if start: f.readline(MAX_BYTES)
        return decode(f.read(MAX_BYTES)).splitlines()[-MAX_LINES:]

def history_lines(path):
    # Stream a complete, explicitly supplied, uncompressed regular log.
    # Fail closed on the budget rather than silently presenting a partial interval.
    with open(path,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size>HISTORY_MAX_BYTES: fail('Historical log exceeds 128 MiB or is not regular; use a smaller local copy')
        if path.endswith('.gz') or f.read(2)==b'\x1f\x8b': fail('Decompress rotated log into a private local file first')
        f.seek(0)
        consumed=0
        for n,line in enumerate(f,1):
            consumed+=len(line)
            if n>HISTORY_MAX_LINES or consumed>HISTORY_MAX_BYTES: fail('Historical log exceeds scan budget; use a smaller local copy')
            yield decode(line)

def utc_arg(value):
    try:
        return calendar.timegm(datetime.datetime.strptime(value,'%Y-%m-%dT%H:%M:%SZ').timetuple())
    except ValueError:
        fail('Use UTC timestamps YYYY-MM-DDTHH:MM:SSZ')

def analyze(lines, now):
    total=0; dynamic=0; rejected=0; groups={}; named={}; codes=collections.Counter(); routes=collections.Counter(); cache={}; search_ips=collections.Counter(); hot_ips=collections.Counter(); methods=collections.Counter(); minute_codes=collections.Counter()
    start,end=HISTORY if HISTORY else (now-WINDOW,now+5)
    for line in lines:
        m=LOG.match(line)
        if not m: continue
        ip, stamp, method, raw, code, ua=m.groups()
        if stamp not in cache: cache[stamp]=timestamp(stamp)
        ts=cache[stamp]
        if ts is None or ts<start or ts>end: continue
        total+=1; codes[code]+=1; methods[method]+=1; minute_codes[(ts//60,'5xx' if code.startswith('5') else 'other')]+=1
        if SEARCH_CLAIM.search(ua):
            provider='google' if re.search('googlebot',ua,re.I) else 'yandex' if re.search('yandex',ua,re.I) else 'other'
            if provider!='other': search_ips[(provider,ip)]+=1
        path=raw.split('?',1)[0]
        dyn=is_dynamic(raw,method)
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
        if CRAWLER.search(ua) or not UA.match(ua): continue
        if ua not in groups: groups[ua]={'n':0,'ips':set(),'dyn':0,'errors':0,'minutes':collections.Counter(),'routes':collections.Counter()}
        g=groups[ua]; g['n']+=1; g['ips'].add(ip)
        if code.startswith('5'): g['errors']+=1
        if dyn and method in ('GET','HEAD'):
            g['dyn']+=1; g['minutes'][ts//60]+=1
            if WORDPRESS or ROUTE.match(path): g['routes'][path]+=1
    selected=[]
    for ua,g in groups.items():
        peak=max(g['minutes'].values() or [0]) if g['minutes'] else 0
        if (g['n']>=120 and len(g['ips'])>=60 and len(g['ips'])*2>=g['n'] and g['dyn']*10>=g['n']*9 and peak>=60 and g['n']*10>=total and g['routes']):
            selected.append({'ua':ua,'requests':g['n'],'ips':len(g['ips']),'dynamic':g['dyn'],'peak':peak,'errors':g['errors'],'route':'/' if WORDPRESS else g['routes'].most_common(1)[0][0]})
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
    return {'profiles':profiles[:12],'minutes':minutes,'total':total,'dynamic':dynamic,'rejected':rejected,'codes':dict(codes),'selected':selected[:12],'crawlers':crawlers,'search_ips':search_ips.most_common(SEARCH_LIMIT),'hot_ips':hot_ips.most_common(8),'methods':dict(methods)}

def discover_logs(domain, now):
    patterns=['/var/log/httpd/domains/*.log','/var/log/apache2/domains/*.log','/var/log/nginx/domains/*.log','/var/www/httpd-logs/*.access.log','/www/wwwlogs/*.log','/var/www/*/data/logs/*.access.log','/var/www/*/data/logs/*.log','/var/log/nginx/*.access.log','/var/log/nginx/*.log','/var/log/apache2/*.access.log','/var/log/httpd/*.access.log','/www/server/panel/vhost/logs/*.log','/var/log/fastpanel2/*.log']
    found=[]; seen=set()
    if EXTRA_LOG:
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
            if not valid_domain(d) or (domain and d.lower()!=domain): continue
            try:
                st=os.stat(p)
                if not stat.S_ISREG(st.st_mode) or st.st_mtime<now-WINDOW-60: continue
                if (st.st_dev,st.st_ino) in seen: continue
                seen.add((st.st_dev,st.st_ino)); found.append((st.st_mtime,d.lower(),p))
            except OSError: continue
    return sorted(found, reverse=True)[:MAX_FILES]

def inspect(domain):
    now=int(time.time()); best={}; dns_cache={}
    for _,d,p in discover_logs(domain,now):
        try: result=analyze(history_lines(p) if HISTORY else sample_file(p),now)
        except (OSError, IOError): print('Unreadable log:',p); continue
        result['domain']=d; result['log']=p
        score=sum(g['requests'] for g in result['selected'])+sum(g['requests'] for g in result['crawlers'])
        print('LOG %s requests=%d dynamic=%d already_rejected=%d suspicious=%d' % (p,result['total'],result['dynamic'],result['rejected'],score))
        for g in result['selected']:
            print('  PROFILE requests=%d unique_ips=%d peak/min=%d route=%s UA=%s' % (g['requests'],g['ips'],g['peak'],g['route'],g['ua']))
        for g in result['crawlers']:
            print('  CRAWLER name=%s requests=%d peak/min=%d'%(g['name'],g['requests'],g['peak']))
        if result['hot_ips']: print('  TOP_DYNAMIC_LOG_IPS (not a blocklist):',', '.join('%s=%d'%x for x in result['hot_ips']))
        print('  HTTP_STATUS',json.dumps(result['codes'],sort_keys=True),'METHODS',json.dumps(result['methods'],sort_keys=True))
        for g in result['profiles']:
            if g['requests']>=10 or g['errors']:
                print('  UA_EVIDENCE requests=%d unique_ips=%d dynamic=%d 5xx=%d peak_dynamic/min=%d UA=%s'%(g['requests'],g['ips'],g['dynamic'],g['errors'],g['peak'],g['ua']))
        if HISTORY:
            for stamp,n,errors in result['minutes']: print('  MINUTE_UTC %s requests=%d 5xx=%d'%(stamp,n,errors))
        if VERIFY_DNS:
            for (provider,ip),n in result['search_ips']:
                key=(provider,ip)
                if key not in dns_cache and len(dns_cache)<SEARCH_LIMIT: dns_cache[key]=verify_search(provider,ip)
                print('SEARCH_DNS provider=%s ip=%s requests=%d status=%s (logged address only)'%(provider,ip,n,dns_cache.get(key,'not-checked-budget')))
        if score and (d not in best or score>best[d][0]): best[d]=(score,result)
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

def atomic_new(path, data, mode=0o644):
    parent=os.path.dirname(path); trusted_dir(parent)
    if os.path.lexists(path): fail('Will not overwrite '+path)
    fd,tmp=tempfile.mkstemp(prefix='.sg-stage-',dir=parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); f.write(data); f.flush(); os.fsync(f.fileno())
        os.link(tmp,path) # Atomic, fails if destination already exists.
    finally: os.unlink(tmp)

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

def target_includes(dump,domain):
    de=re.escape(domain); user=r'[A-Za-z0-9_-]+'
    allowed=re.compile(r'^/home/'+user+r'/conf/web/(?:(?:s?nginx\.'+de+r'\.conf\*?)|(?:'+de+r'/nginx(?:\.ssl)?\.conf_?\*))$')
    results=[]; patterns=[]; possible=[]
    for file,body in sections(dump):
        # If a file contains only included fragment directives, parse those as
        # well to find overlap. Unknown syntax causes conservative refusal.
        blocks,inc=nginx_server_blocks(body); patterns.extend(inc)
        possible.extend((file,b) for b in blocks)
    for file,direct in possible:
        names=[x[1:] for x in direct if x[0]=='server_name']
        if not any(domain in n for n in names): continue
        if len(names)!=1 or not set(names[0]).issubset({domain,'www.'+domain}): fail('Shared or ambiguous vhost: '+file)
        declared=[x[1] for x in direct if x[0]=='include' and len(x)==2]
        matches=[p for p in declared if (p.endswith('*') and allowed.match(p)) or (EXTRA_INCLUDE and p==EXTRA_INCLUDE) or (not EXTRA_INCLUDE and p.endswith('/*.conf') and domain in p.split('/'))]
        if len(matches)!=1: fail('No unique supported vhost include: '+file)
        pattern=matches[0]
        dest=pattern[:-6]+'server_guard.conf' if pattern.endswith('/*.conf') else pattern[:-1]+('server_guard' if pattern.endswith('_*') else '_server_guard')
        if not os.path.isabs(dest) or patterns.count(pattern)!=1: fail('Shared or relative include: '+pattern)
        if any(other!=pattern and fnmatch.fnmatchcase(dest,other) for other in patterns): fail('Overlapping include patterns for '+dest)
        listeners=[]
        for x in direct:
            if x[0]!='listen' or len(x)<2: continue
            if 'default_server' in x[2:] or 'default' in x[2:]: fail('Default vhost requires manual integration')
            m=re.match(r'^(?:(\d{1,3}(?:\.\d{1,3}){3}|\*):)?(80|443)$',x[1])
            if m:
                ip,port=m.groups(); listeners.append((ip if ip not in (None,'*','0.0.0.0') else '127.0.0.1',int(port)))
        if not listeners: fail('No supported IPv4 HTTP(S) listener: '+file)
        results.append((dest,listeners[0]))
    if not results: fail('No supported active vhost for '+domain)
    if len(set(p for p,_ in results))!=len(results): fail('Duplicate vhost destination')
    return results

def safe_regex(ua):
    if not UA.match(ua): fail('Unsafe UA profile')
    return ''.join('['+c+']' if c in '.()+ ' and c!=' ' else c for c in ua)

def config_files(domain, profiles, targets, crawlers=()):
    key=hashlib.sha256(domain.encode('ascii')).hexdigest()[:16]
    tag='sg_'+key; global_path=os.path.join(GLOBAL,'server-guard-'+key+'.conf')
    # Regex entries bypass map hash size issues on old Nginx.
    rows=['# Managed by Server Guard '+VERSION,'map $http_user_agent $'+tag+'_ua {','    default 0;']
    for g in profiles: rows.append('    "~^'+safe_regex(g['ua'])+'$" 1;')
    rows+=['}']
    if WORDPRESS:
        rows+=['map "$request_method:$request_uri" 
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['map $http_user_agent $'+tag+'_crawler {','    default 0;','    "~*(Googlebot|Yandex|Bingbot|DuckDuckBot)" 0;','    "~*(?<![A-Za-z0-9_-])('+ '|'.join(crawlers) +')(?![A-Za-z0-9_-])" 1;','}']
    rows+=['geo $remote_addr $'+tag+'_allow {','    default 0;']
    for ip in ALLOW: rows.append('    '+ip+' 1;')
    rows+=['}']
    rows+=['map "$'+tag+'_allow:$'+tag+'_block" $'+tag+'_deny {','    default 0;','    "0:1" 1;','}']
    if crawlers:
        rows+=['map "$'+tag+'_allow:$'+tag+'_crawler" $'+tag+'_named {','    default 0;','    "0:1" 1;','}']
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
    files.extend((p,('\n'.join(snippet)+'\n').encode('ascii')) for p,_ in targets)
    return files

def http_probe(domain, listener, ua, route):
    ip,port=listener; url=('https' if port==443 else 'http')+'://'+domain+route
    rc,out,_=command(['curl','-q','--noproxy','*','-ksS','--connect-timeout','4','--max-time','12','-o','/dev/null','-w','%{http_code} %{time_total}','--resolve','%s:%d:%s'%(domain,port,ip),'-A',ua,url],15)
    return out.strip() if not rc and re.match(r'^\d{3} [0-9.]+$',out.strip()) else '000 timeout/error'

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
    fd=os.open(os.path.join(STATE,'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    return fd

def manifest(domain): return os.path.join(STATE,domain+'.json')
def rollback_files(files):
    for p,data in reversed(files):
        if os.path.lexists(p):
            trusted_dir(os.path.dirname(p)); st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=data: fail('Changed file, refusing to remove: '+p)
            os.unlink(p)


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
                if match:
                    ip,port=match.groups(); listeners.append((ip if ip not in ('*','0.0.0.0') else '127.0.0.1',int(port)))
            if len(listeners)!=1: fail('Apache adapter requires one explicit IPv4 HTTP(S) listener per vhost')
            targets.append((dest,listeners[0],pattern))
    if not targets: fail('No supported Apache vhost with dedicated include')
    for dest,_,pattern in targets:
        if all_patterns.count(pattern)!=1 or any(x!=pattern and fnmatch.fnmatchcase(dest,x) for x in all_patterns): fail('Shared or overlapping Apache include')
    if len(set(p for p,_,_ in targets))!=len(targets): fail('Duplicate Apache snippet')
    rows=['# Managed by Server Guard '+VERSION,'RewriteEngine On']
    for g in profiles:
        rows+=['RewriteCond %{HTTP_USER_AGENT} "^'+safe_regex(g['ua'])+'$"','RewriteCond %{REQUEST_URI} "[.]php(/|$)" [NC]','RewriteRule ^ - [F,L]']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['RewriteCond %{HTTP_USER_AGENT} !(Googlebot|Yandex|Bingbot|DuckDuckBot) [NC]','RewriteCond %{HTTP_USER_AGENT} "(?<![A-Za-z0-9_-])('+'|'.join(crawlers)+')(?![A-Za-z0-9_-])" [NC]','RewriteRule ^ - [F,L]']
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
    required(['systemctl','reload',svc])

def rollback(domain):
    path=manifest(domain)
    if not os.path.isfile(path): fail('No managed state for '+domain)
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe manifest')
    data=json.loads(decode(read_bytes(path)))
    if data.get('domain')!=domain: fail('Manifest domain mismatch')
    backend=data.get('backend','nginx')
    if backend not in ('nginx','apache'): fail('Invalid manifest backend')
    files=[(p,body.encode('ascii')) for p,body in data['files']]
    # Preflight all managed files before removing any.
    for p,body in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p):
            st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=body: fail('Changed file: '+p)
    existing=[(p,body) for p,body in files if os.path.exists(p)]
    try:
        rollback_files(files); backend_reload(backend)
    except (Exception, KeyboardInterrupt):
        for p,body in existing:
            if not os.path.lexists(p): atomic_new(p,body)
        try: backend_reload(backend)
        except (GuardError,OSError): print('WARNING: reload after restore failed; inspect manually.',file=sys.stderr)
        print('Rollback failed; original managed files restored where possible.',file=sys.stderr); raise
    os.unlink(path); print('ROLLED BACK',domain)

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
            if data.get('domain')!=name or data.get('backend','nginx') not in ('nginx','apache') or not isinstance(data.get('files'),list): fail('Invalid manifest')
            result.append((name,data,digest(raw)))
        except (GuardError,OSError,IOError,ValueError,TypeError) as e:
            print('WARNING: cannot list managed profile',name,':',e,file=sys.stderr)
    return result

def show_managed(profiles):
    if not profiles: print('No readable managed profiles.'); return
    for i,(name,data,_) in enumerate(profiles,1):
        expires=data.get('expires_at',0)
        expiry=time.strftime('%Y-%m-%d %H:%M:%S UTC',time.gmtime(expires)) if isinstance(expires,(int,float)) and 0<expires<4102444800 else 'persistent/unspecified'
        print('%d) %s backend=%s mode=%s expires=%s files=%d'%(i,name,data.get('backend','nginx'),data.get('mode','legacy'),expiry,len(data['files'])))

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
    if tty_choice('Remove this profile? [y/N]: ') not in ('y','yes'): return False
    lock=state_setup()
    try:
        current=managed_profiles(name)
        if not current or current[0][2]!=checksum: fail('Managed state changed since selection; rerun')
        rollback(name)
    finally: os.close(lock)
    return False

def preflight(domain,profiles,crawlers):
    if WORDPRESS and (BACKEND!='nginx' or POLICY!='rate' or crawlers): fail('WordPress automatic protection is Nginx rate-only, browser profiles only')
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
    dump=nginx_dump()
    if POLICY=='rate' and re.search(r'(?m)(?:^|[;{}])\s*limit_req(?:\s|_status\s|_dry_run\s)',dump):
        fail('Existing limit_req policy detected; refusing to override inheritance. Use explicit --policy block or integrate manually.')
    if ALLOW and re.search(r'(?im)(?:^|[;{}])\s*(?:real_ip_header|set_real_ip_from|real_ip_recursive)\s+',dump):
        fail('IP allowlist with a configured proxy chain requires manual trust review; no automatic changes')
    targets=target_includes(dump,domain); files=config_files(domain,profiles,targets,crawlers)
    for p,_ in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p): fail('Already exists: '+p+'; use --rollback first if managed')
    path=manifest(domain)
    if os.path.lexists(path): fail('Existing transaction: '+path+'; use --rollback first')
    return (digest(dump.encode('utf-8')),targets,files)

def estimate(result,crawlers):
    total=result.get('total',0); dynamic=result.get('dynamic',0)
    profiles=sum(g['dynamic'] for g in result['selected'])
    named=[g for g in result['crawlers'] if g['name'] in crawlers]
    matched=profiles+sum(g['requests'] for g in named)
    matched_dynamic=profiles+sum(g['dynamic'] for g in named)
    return (matched,total,matched_dynamic,dynamic)

def show_plan(result,crawlers,plan):
    print('\n=== PROPOSED CHANGES (nothing applied yet) ===')
    print('TARGET',result['domain'],'profiles='+str(len(result['selected'])),'crawlers='+','.join(crawlers))
    print('Source log:',result.get('log','none; explicitly requested crawler policy'))
    matched,total,matched_dynamic,dynamic=estimate(result,crawlers)
    if total: print('ESTIMATE sampled requests matching proposed protection: at least %d/%d (%.1f%%)'%(matched,total,100.0*matched/total))
    else: print('ESTIMATE no traffic sample available')
    if dynamic: print('ESTIMATE sampled dynamic PHP requests matching protection: at least %d/%d (%.1f%%)'%(matched_dynamic,dynamic,100.0*matched_dynamic/dynamic))
    print('This is sample coverage, not a CPU or latency forecast. Actual backend savings depend on traffic and request cost.')
    print('Current server load (short snapshot):'); cpu()
    if plan is not None:
        _,targets,files=plan
        for path,body in files:
            print('CREATE (no overwrite):',path); print(decode(body).rstrip())
        print('Origin probes:',', '.join('%s:%d'%listener for _,listener in targets))
    print('State file:',manifest(result['domain']))
    print('Actions after approval: verify configuration again, create managed files, test and reload '+BACKEND+', probe responses, compare CPU, rollback on failed checks.')
    print('POLICY:',POLICY,'shared matched-profile rate='+str(RATE)+'r/s' if POLICY=='rate' else 'HTTP 403','allowlist='+','.join(ALLOW),'ttl='+str(TTL)+'s')
    if TTL: print('Expiry: timer checked before apply; with --external-expiry operator must run --monitor --expire or --expire-only. Rules remain until cleanup succeeds.')
    print('Scope: one vhost; browser signatures only on classified dynamic routes; selected named crawlers on that vhost. Rollback: --rollback '+result['domain'])
    if OBSERVE: print('OBSERVE: Nginx records excess matches but does not reject them. This is a real configuration change.')
    if POLICY=='rate': print('Coverage estimates matched traffic, not rejected traffic; burst allowance and timing affect the result.')
    if ALLOW: print('Allowlist exclusions are not subtracted from sample coverage.')
    print('Risk: User-Agent can be spoofed; legitimate visitors may match. No firewall, SSH, SWAP, DNS or database configuration changes.')

def confirm():
    # Python source arrives via stdin in the shell heredoc. Never read approval
    # from stdin (curl pipe or redirected data); use the controlling terminal.
    try:
        with open('/dev/tty','r') as tty:
            print('Apply the proposed changes? [y/N]: ',end='',file=sys.stderr)
            sys.stderr.flush()
            return tty.readline().strip().lower() in ('y','yes')
    except (IOError,OSError,KeyboardInterrupt):
        print('No interactive confirmation available. No changes.',file=sys.stderr)
        return False

def apply(domain,profiles,crawlers,expected=None):
    plan=preflight(domain,profiles,crawlers)
    if expected is not None and plan!=expected: fail('Configuration changed after preview; run Server Guard again')
    _,targets,files=plan
    before={}
    for _,listener in targets:
        before[listener]=http_probe(domain,listener,'Mozilla/5.0','/')
        print('BEFORE',listener,before[listener])
    before_cpu=cpu()
    if preflight(domain,profiles,crawlers)!=plan: fail('Configuration changed during probes; no changes made')
    path=manifest(domain)
    atomic_new(path,json.dumps({'domain':domain,'expires_at':int(time.time())+TTL if TTL else 0,'backend':BACKEND,'mode':'observe' if OBSERVE else POLICY,'files':[(p,decode(body)) for p,body in files]}).encode('ascii'),0o600)
    created=[]; reload_attempted=False
    try:
        for p,body in files:
            atomic_new(p,body); created.append((p,body))
        if BACKEND=='apache':
            _,_,docs=apache_snapshot(); loaded=set(p for p,_ in docs)
        else:
            dump=nginx_dump(); loaded=set(p for p,_ in sections(dump))
        if not all(p in loaded for p,_ in files): fail('Generated include not loaded by selected web server')
        reload_attempted=True
        if BACKEND=='apache': backend_reload(BACKEND)
        else: required(['systemctl','reload','nginx'])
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
    except (Exception, KeyboardInterrupt):
        rollback_files(created)
        if reload_attempted:
            backend_reload(BACKEND)
        os.unlink(path); print('Changes rolled back.',file=sys.stderr); raise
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
    while True:
        print('=== MONITOR UTC '+time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime())+' ===')
        cpu(); inspect(domain)
        if expire: expire_managed()
        sys.stdout.flush(); time.sleep(interval)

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
    panels=[('VestaCP','/usr/local/vesta'),('HestiaCP','/usr/local/hestia'),('ISPmanager','/usr/local/mgr5'),('FastPanel','/usr/local/fastpanel2'),('aaPanel','/www/server/panel')]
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
    print('For Apache-only servers use --backend apache --policy block --domain DOMAIN and a dedicated IncludeOptional SITE/*.conf; unknown layouts are report-only.')
    print('Apache mod_ratelimit controls bandwidth, not request frequency.')
    print('Cloudflare: rules use UA/PHP matching, not CF-Connecting-IP. No real_ip trust settings are modified.')

def main():
    global BACKEND,POLICY,RATE,ALLOW,TTL,EXTRA_INCLUDE,EXTRA_LOG,VERIFY_DNS,CF_CHECK,EXTERNAL_EXPIRY,WORDPRESS,OBSERVE,HISTORY
    parser=argparse.ArgumentParser(description='Server Guard '+VERSION+' — bounded local HTTP flood mitigation')
    parser.add_argument('--version',action='version',version=VERSION)
    parser.add_argument('--domain',help='Limit inspection to one exact vhost')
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
    parser.add_argument('--rate',type=int,help='Shared matched-profile requests per second (1-100)')
    parser.add_argument('--allow',action='append',default=[],help='Explicit IP/CIDR exemption (repeatable)')
    parser.add_argument('--verify-search',action='store_true',help='Bounded reverse and forward DNS checks for logged Google/Yandex claims')
    parser.add_argument('--include',help='Exact absolute existing unique server-level wildcard include')
    parser.add_argument('--log',help='Explicit access-log path, requires --domain')
    mode.add_argument('--list',action='store_true',help='List managed profiles without changing configuration')
    parser.add_argument('--wordpress',action='store_true',help='Explicit WordPress pretty-permalink detection; Nginx rate-only protection')
    parser.add_argument('--since',help='Historical UTC start YYYY-MM-DDTHH:MM:SSZ; requires explicit domain/log')
    parser.add_argument('--until',help='Historical UTC end YYYY-MM-DDTHH:MM:SSZ; inclusive, report only')
    parser.add_argument('--observe',action='store_true',help='Nginx limit_req_dry_run; requires --apply or --dry-run')
    args=parser.parse_args()
    WORDPRESS=args.wordpress; OBSERVE=args.observe; HISTORY=None
    if WORDPRESS and not args.domain: parser.error('--wordpress requires explicit --domain')
    if args.since or args.until:
        if not (args.since and args.until and args.domain and args.log) or args.apply or args.monitor or args.rollback or args.expire_only or args.list or args.yes or args.observe or args.ttl or args.block_crawlers:
            parser.error('History requires --since --until --domain --log; report-only')
        HISTORY=(utc_arg(args.since),utc_arg(args.until))
        if not 0<=HISTORY[1]-HISTORY[0]<=86400: parser.error('Historical interval must be 0..24 hours')
    if OBSERVE and (not (args.apply or args.dry_run) or args.policy=='block'): parser.error('--observe requires --apply or --dry-run with rate policy')
    if WORDPRESS and args.block_crawlers: parser.error('--wordpress does not combine with broad crawler blocking')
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
    print('SERVER GUARD',VERSION,'mode='+('rollback' if args.rollback else 'expire' if args.expire_only else 'monitor' if args.monitor else 'dry-run' if args.dry_run else 'auto-approved' if args.yes else 'interactive'))
    if args.rollback:
        lock=state_setup()
        try: rollback(args.rollback.lower())
        finally: os.close(lock)
        return
    if args.list:
        show_managed(managed_profiles(domain)); return
    if HISTORY:
        print('HISTORICAL UTC interval',args.since,args.until,'classification='+('wordpress' if WORDPRESS else 'php'),'report only')
        inspect(domain)
        print('Historical report only; no current protection plan or configuration changes.')
        return
    report_only=args.dry_run
    if not (args.dry_run or args.apply or args.monitor or args.expire_only) and os.geteuid()==0:
        profiles=managed_profiles(domain)
        if profiles:
            if not repeat_menu(profiles): return
            report_only=True
    if args.expire_only: expire_managed(); return
    if args.monitor: monitor(domain,args.interval,args.expire); return
    if BACKEND=='auto': BACKEND=detect_backend()
    if args.policy is None: POLICY='block' if BACKEND=='apache' else 'rate'
    if args.rate is not None and POLICY!='rate': parser.error('--rate is only supported by Nginx')
    print('BACKEND',BACKEND,'POLICY',POLICY)
    print_platform()
    candidates=inspect(domain)
    if WORDPRESS: candidates=[(score,result) for score,result in candidates if result['selected']]
    if not candidates and not args.block_crawlers: print('No matching suspicious pattern in the bounded recent sample. No changes.'); cpu(); return
    result=candidates[0][1] if candidates else {'domain':domain,'selected':[],'crawlers':[]}
    crawlers=[] if WORDPRESS else KNOWN_CRAWLERS if args.block_crawlers else [g['name'] for g in result['crawlers']]
    if args.rate is None: RATE=adaptive_rate(result)
    plan=None
    try: plan=preflight(result['domain'],result['selected'],crawlers)
    except (GuardError,OSError,IOError) as e:
        show_plan(result,crawlers,None)
        print('Cannot apply safely:',e,'No changes.'); integration_hint(); return
    show_plan(result,crawlers,plan)
    if report_only or os.geteuid()!=0:
        print('PLAN ONLY; no changes.' if report_only else 'Root required to apply; no changes.'); return
    if not args.yes and not confirm(): print('DECLINED; no configuration changed.'); return
    lock=state_setup()
    try: apply(result['domain'],result['selected'],crawlers,expected=plan)
    finally: os.close(lock)
if __name__=='__main__':
    try: main()
    except (GuardError,OSError,IOError,KeyboardInterrupt) as e: print('ERROR:',e,file=sys.stderr); sys.exit(1)
PY

WP_DYNAMIC = re.compile(WP_PATTERN,re.I)

def is_dynamic(raw,method):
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
def read_bytes(p):
    with open(p, 'rb') as f: return f.read()
def command(args, seconds=15):
    try:
        p = subprocess.Popen(['timeout', '-k', '2s', str(seconds)+'s']+args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate()
        return p.returncode, decode(out), decode(err)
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

def sample_file(path):
    with open(path,'rb') as f:
        f.seek(0,2); size=f.tell(); start=max(0,size-MAX_BYTES); f.seek(start)
        if start: f.readline(MAX_BYTES)
        return decode(f.read(MAX_BYTES)).splitlines()[-MAX_LINES:]

def analyze(lines, now):
    total=0; dynamic=0; rejected=0; groups={}; named={}; codes=collections.Counter(); routes=collections.Counter(); cache={}; search_ips=collections.Counter(); hot_ips=collections.Counter(); methods=collections.Counter()
    for line in lines:
        m=LOG.match(line)
        if not m: continue
        ip, stamp, method, raw, code, ua=m.groups()
        if stamp not in cache: cache[stamp]=timestamp(stamp)
        ts=cache[stamp]
        if ts is None or ts<now-WINDOW or ts>now+5: continue
        total+=1; codes[code]+=1; methods[method]+=1
        if SEARCH_CLAIM.search(ua):
            provider='google' if re.search('googlebot',ua,re.I) else 'yandex' if re.search('yandex',ua,re.I) else 'other'
            if provider!='other': search_ips[(provider,ip)]+=1
        path=raw.split('?',1)[0]
        dyn=bool(DYNAMIC.search(path))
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
        if CRAWLER.search(ua) or not UA.match(ua): continue
        if ua not in groups: groups[ua]={'n':0,'ips':set(),'dyn':0,'minutes':collections.Counter(),'routes':collections.Counter()}
        g=groups[ua]; g['n']+=1; g['ips'].add(ip)
        if dyn and method in ('GET','HEAD'):
            g['dyn']+=1; g['minutes'][ts//60]+=1
            if ROUTE.match(path): g['routes'][path]+=1
            if ROUTE.match(path): routes[path]+=1
    selected=[]
    for ua,g in groups.items():
        peak=max(g['minutes'].values() or [0]) if g['minutes'] else 0
        if (g['n']>=120 and len(g['ips'])>=60 and len(g['ips'])*2>=g['n'] and g['dyn']*10>=g['n']*9 and peak>=60 and g['n']*10>=total and g['routes']):
            selected.append({'ua':ua,'requests':g['n'],'ips':len(g['ips']),'dynamic':g['dyn'],'peak':peak,'route':g['routes'].most_common(1)[0][0]})
    selected.sort(key=lambda g:(-g['requests'],g['ua']))
    crawlers=[]
    for name,g in named.items():
        peak=max(g['minutes'].values()) if g['minutes'] else 0
        if g['n']>=120 and g['dyn']*2>=g['n'] and peak>=60 and g['n']*10>=total:
            crawlers.append({'name':name,'requests':g['n'],'dynamic':g['dyn'],'peak':peak})
    crawlers.sort(key=lambda g:(-g['requests'],g['name']))
    return {'total':total,'dynamic':dynamic,'rejected':rejected,'codes':dict(codes),'selected':selected[:12],'crawlers':crawlers,'search_ips':search_ips.most_common(SEARCH_LIMIT),'hot_ips':hot_ips.most_common(8),'methods':dict(methods)}

def discover_logs(domain, now):
    patterns=['/var/log/httpd/domains/*.log','/var/log/apache2/domains/*.log','/var/log/nginx/domains/*.log','/var/www/httpd-logs/*.access.log','/www/wwwlogs/*.log','/var/www/*/data/logs/*.access.log','/var/www/*/data/logs/*.log','/var/log/nginx/*.access.log','/var/log/nginx/*.log','/var/log/apache2/*.access.log','/var/log/httpd/*.access.log','/www/server/panel/vhost/logs/*.log','/var/log/fastpanel2/*.log']
    found=[]; seen=set()
    if EXTRA_LOG:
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
            if not valid_domain(d) or (domain and d.lower()!=domain): continue
            try:
                st=os.stat(p)
                if not stat.S_ISREG(st.st_mode) or st.st_mtime<now-WINDOW-60: continue
                if (st.st_dev,st.st_ino) in seen: continue
                seen.add((st.st_dev,st.st_ino)); found.append((st.st_mtime,d.lower(),p))
            except OSError: continue
    return sorted(found, reverse=True)[:MAX_FILES]

def inspect(domain):
    now=int(time.time()); best={}; dns_cache={}
    for _,d,p in discover_logs(domain,now):
        try: result=analyze(sample_file(p),now)
        except (OSError, IOError): print('Unreadable log:',p); continue
        result['domain']=d; result['log']=p
        score=sum(g['requests'] for g in result['selected'])+sum(g['requests'] for g in result['crawlers'])
        print('LOG %s requests=%d dynamic=%d already_rejected=%d suspicious=%d' % (p,result['total'],result['dynamic'],result['rejected'],score))
        for g in result['selected']:
            print('  PROFILE requests=%d unique_ips=%d peak/min=%d route=%s UA=%s' % (g['requests'],g['ips'],g['peak'],g['route'],g['ua']))
        for g in result['crawlers']:
            print('  CRAWLER name=%s requests=%d peak/min=%d'%(g['name'],g['requests'],g['peak']))
        if result['hot_ips']: print('  TOP_DYNAMIC_LOG_IPS (not a blocklist):',', '.join('%s=%d'%x for x in result['hot_ips']))
        print('  HTTP_STATUS',json.dumps(result['codes'],sort_keys=True),'METHODS',json.dumps(result['methods'],sort_keys=True))
        if VERIFY_DNS:
            for (provider,ip),n in result['search_ips']:
                key=(provider,ip)
                if key not in dns_cache and len(dns_cache)<SEARCH_LIMIT: dns_cache[key]=verify_search(provider,ip)
                print('SEARCH_DNS provider=%s ip=%s requests=%d status=%s (logged address only)'%(provider,ip,n,dns_cache.get(key,'not-checked-budget')))
        if score and (d not in best or score>best[d][0]): best[d]=(score,result)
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

def atomic_new(path, data, mode=0o644):
    parent=os.path.dirname(path); trusted_dir(parent)
    if os.path.lexists(path): fail('Will not overwrite '+path)
    fd,tmp=tempfile.mkstemp(prefix='.sg-stage-',dir=parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); f.write(data); f.flush(); os.fsync(f.fileno())
        os.link(tmp,path) # Atomic, fails if destination already exists.
    finally: os.unlink(tmp)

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

def target_includes(dump,domain):
    de=re.escape(domain); user=r'[A-Za-z0-9_-]+'
    allowed=re.compile(r'^/home/'+user+r'/conf/web/(?:(?:s?nginx\.'+de+r'\.conf\*?)|(?:'+de+r'/nginx(?:\.ssl)?\.conf_?\*))$')
    results=[]; patterns=[]; possible=[]
    for file,body in sections(dump):
        # If a file contains only included fragment directives, parse those as
        # well to find overlap. Unknown syntax causes conservative refusal.
        blocks,inc=nginx_server_blocks(body); patterns.extend(inc)
        possible.extend((file,b) for b in blocks)
    for file,direct in possible:
        names=[x[1:] for x in direct if x[0]=='server_name']
        if not any(domain in n for n in names): continue
        if len(names)!=1 or not set(names[0]).issubset({domain,'www.'+domain}): fail('Shared or ambiguous vhost: '+file)
        declared=[x[1] for x in direct if x[0]=='include' and len(x)==2]
        matches=[p for p in declared if (p.endswith('*') and allowed.match(p)) or (EXTRA_INCLUDE and p==EXTRA_INCLUDE) or (not EXTRA_INCLUDE and p.endswith('/*.conf') and domain in p.split('/'))]
        if len(matches)!=1: fail('No unique supported vhost include: '+file)
        pattern=matches[0]
        dest=pattern[:-6]+'server_guard.conf' if pattern.endswith('/*.conf') else pattern[:-1]+('server_guard' if pattern.endswith('_*') else '_server_guard')
        if not os.path.isabs(dest) or patterns.count(pattern)!=1: fail('Shared or relative include: '+pattern)
        if any(other!=pattern and fnmatch.fnmatchcase(dest,other) for other in patterns): fail('Overlapping include patterns for '+dest)
        listeners=[]
        for x in direct:
            if x[0]!='listen' or len(x)<2: continue
            if 'default_server' in x[2:] or 'default' in x[2:]: fail('Default vhost requires manual integration')
            m=re.match(r'^(?:(\d{1,3}(?:\.\d{1,3}){3}|\*):)?(80|443)$',x[1])
            if m:
                ip,port=m.groups(); listeners.append((ip if ip not in (None,'*','0.0.0.0') else '127.0.0.1',int(port)))
        if not listeners: fail('No supported IPv4 HTTP(S) listener: '+file)
        results.append((dest,listeners[0]))
    if not results: fail('No supported active vhost for '+domain)
    if len(set(p for p,_ in results))!=len(results): fail('Duplicate vhost destination')
    return results

def safe_regex(ua):
    if not UA.match(ua): fail('Unsafe UA profile')
    return ''.join('['+c+']' if c in '.()+ ' and c!=' ' else c for c in ua)

def config_files(domain, profiles, targets, crawlers=()):
    key=hashlib.sha256(domain.encode('ascii')).hexdigest()[:16]
    tag='sg_'+key; global_path=os.path.join(GLOBAL,'server-guard-'+key+'.conf')
    # Regex entries bypass map hash size issues on old Nginx.
    rows=['# Managed by Server Guard '+VERSION,'map $http_user_agent $'+tag+'_ua {','    default 0;']
    for g in profiles: rows.append('    "~^'+safe_regex(g['ua'])+'$" 1;')
    rows+=['}', 'map $uri $'+tag+'_php {','    default 0;','    "~*[.]php(/|$)" 1;','}', 'map "$'+tag+'_ua:$'+tag+'_php" $'+tag+'_block {','    default 0;','    "1:1" 1;','}']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['map $http_user_agent $'+tag+'_crawler {','    default 0;','    "~*(Googlebot|Yandex|Bingbot|DuckDuckBot)" 0;','    "~*(?<![A-Za-z0-9_-])('+ '|'.join(crawlers) +')(?![A-Za-z0-9_-])" 1;','}']
    rows+=['geo $remote_addr $'+tag+'_allow {','    default 0;']
    for ip in ALLOW: rows.append('    '+ip+' 1;')
    rows+=['}']
    rows+=['map "$'+tag+'_allow:$'+tag+'_block" $'+tag+'_deny {','    default 0;','    "0:1" 1;','}']
    if crawlers:
        rows+=['map "$'+tag+'_allow:$'+tag+'_crawler" $'+tag+'_named {','    default 0;','    "0:1" 1;','}']
    if POLICY=='rate':
        if crawlers:
            rows+=['map "$'+tag+'_deny:$'+tag+'_named" $'+tag+'_key {','    default "";','    "1:0" flood;','    "0:1" flood;','    "1:1" flood;','}']
        else:
            rows+=['map $'+tag+'_deny $'+tag+'_key {','    default "";','    1 flood;','}']
        rows+=['limit_req_zone $'+tag+'_key zone='+tag+'_zone:1m rate='+str(RATE)+'r/s;']
        snippet=['# Managed by Server Guard '+VERSION,'limit_req zone='+tag+'_zone burst='+str(max(2,RATE*2))+' nodelay;','limit_req_status 429;']
    else:
        snippet=['# Managed by Server Guard '+VERSION,'if ($'+tag+'_deny = 1) { return 403; }']
    if crawlers and POLICY=='block': snippet.append('if ($'+tag+'_named = 1) { return 403; }')
    files=[(global_path, ('\n'.join(rows)+'\n').encode('ascii'))]
    files.extend((p,('\n'.join(snippet)+'\n').encode('ascii')) for p,_ in targets)
    return files

def http_probe(domain, listener, ua, route):
    ip,port=listener; url=('https' if port==443 else 'http')+'://'+domain+route
    rc,out,_=command(['curl','-q','--noproxy','*','-ksS','--connect-timeout','4','--max-time','12','-o','/dev/null','-w','%{http_code} %{time_total}','--resolve','%s:%d:%s'%(domain,port,ip),'-A',ua,url],15)
    return out.strip() if not rc and re.match(r'^\d{3} [0-9.]+$',out.strip()) else '000 timeout/error'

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
    fd=os.open(os.path.join(STATE,'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    return fd

def manifest(domain): return os.path.join(STATE,domain+'.json')
def rollback_files(files):
    for p,data in reversed(files):
        if os.path.lexists(p):
            trusted_dir(os.path.dirname(p)); st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=data: fail('Changed file, refusing to remove: '+p)
            os.unlink(p)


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
                if match:
                    ip,port=match.groups(); listeners.append((ip if ip not in ('*','0.0.0.0') else '127.0.0.1',int(port)))
            if len(listeners)!=1: fail('Apache adapter requires one explicit IPv4 HTTP(S) listener per vhost')
            targets.append((dest,listeners[0],pattern))
    if not targets: fail('No supported Apache vhost with dedicated include')
    for dest,_,pattern in targets:
        if all_patterns.count(pattern)!=1 or any(x!=pattern and fnmatch.fnmatchcase(dest,x) for x in all_patterns): fail('Shared or overlapping Apache include')
    if len(set(p for p,_,_ in targets))!=len(targets): fail('Duplicate Apache snippet')
    rows=['# Managed by Server Guard '+VERSION,'RewriteEngine On']
    for g in profiles:
        rows+=['RewriteCond %{HTTP_USER_AGENT} "^'+safe_regex(g['ua'])+'$"','RewriteCond %{REQUEST_URI} "[.]php(/|$)" [NC]','RewriteRule ^ - [F,L]']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['RewriteCond %{HTTP_USER_AGENT} !(Googlebot|Yandex|Bingbot|DuckDuckBot) [NC]','RewriteCond %{HTTP_USER_AGENT} "(?<![A-Za-z0-9_-])('+'|'.join(crawlers)+')(?![A-Za-z0-9_-])" [NC]','RewriteRule ^ - [F,L]']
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
    required(['systemctl','reload',svc])

def rollback(domain):
    path=manifest(domain)
    if not os.path.isfile(path): fail('No managed state for '+domain)
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe manifest')
    data=json.loads(decode(read_bytes(path)))
    if data.get('domain')!=domain: fail('Manifest domain mismatch')
    backend=data.get('backend','nginx')
    if backend not in ('nginx','apache'): fail('Invalid manifest backend')
    files=[(p,body.encode('ascii')) for p,body in data['files']]
    # Preflight all managed files before removing any.
    for p,body in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p):
            st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=body: fail('Changed file: '+p)
    existing=[(p,body) for p,body in files if os.path.exists(p)]
    try:
        rollback_files(files); backend_reload(backend)
    except Exception:
        for p,body in existing:
            if not os.path.lexists(p): atomic_new(p,body)
        try: backend_reload(backend)
        except (GuardError,OSError): print('WARNING: reload after restore failed; inspect manually.',file=sys.stderr)
        print('Rollback failed; original managed files restored where possible.',file=sys.stderr); raise
    os.unlink(path); print('ROLLED BACK',domain)

def preflight(domain,profiles,crawlers):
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
    dump=nginx_dump()
    if POLICY=='rate' and re.search(r'(?m)(?:^|[;{}])\s*limit_req(?:\s|_status\s|_dry_run\s)',dump):
        fail('Existing limit_req policy detected; refusing to override inheritance. Use explicit --policy block or integrate manually.')
    if ALLOW and re.search(r'(?im)(?:^|[;{}])\s*(?:real_ip_header|set_real_ip_from|real_ip_recursive)\s+',dump):
        fail('IP allowlist with a configured proxy chain requires manual trust review; no automatic changes')
    targets=target_includes(dump,domain); files=config_files(domain,profiles,targets,crawlers)
    for p,_ in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p): fail('Already exists: '+p+'; use --rollback first if managed')
    path=manifest(domain)
    if os.path.lexists(path): fail('Existing transaction: '+path+'; use --rollback first')
    return (digest(dump.encode('utf-8')),targets,files)

def estimate(result,crawlers):
    total=result.get('total',0); dynamic=result.get('dynamic',0)
    profiles=sum(g['dynamic'] for g in result['selected'])
    named=[g for g in result['crawlers'] if g['name'] in crawlers]
    matched=profiles+sum(g['requests'] for g in named)
    matched_dynamic=profiles+sum(g['dynamic'] for g in named)
    return (matched,total,matched_dynamic,dynamic)

def show_plan(result,crawlers,plan):
    print('\n=== PROPOSED CHANGES (nothing applied yet) ===')
    print('TARGET',result['domain'],'profiles='+str(len(result['selected'])),'crawlers='+','.join(crawlers))
    print('Source log:',result.get('log','none; explicitly requested crawler policy'))
    matched,total,matched_dynamic,dynamic=estimate(result,crawlers)
    if total: print('ESTIMATE sampled requests matching proposed protection: at least %d/%d (%.1f%%)'%(matched,total,100.0*matched/total))
    else: print('ESTIMATE no traffic sample available')
    if dynamic: print('ESTIMATE sampled dynamic PHP requests matching protection: at least %d/%d (%.1f%%)'%(matched_dynamic,dynamic,100.0*matched_dynamic/dynamic))
    print('This is sample coverage, not a CPU or latency forecast. Actual backend savings depend on traffic and request cost.')
    print('Current server load (short snapshot):'); cpu()
    if plan is not None:
        _,targets,files=plan
        for path,body in files:
            print('CREATE (no overwrite):',path); print(decode(body).rstrip())
        print('Origin probes:',', '.join('%s:%d'%listener for _,listener in targets))
    print('State file:',manifest(result['domain']))
    print('Actions after approval: verify configuration again, create managed files, test and reload '+BACKEND+', probe responses, compare CPU, rollback on failed checks.')
    print('POLICY:',POLICY,'shared matched-profile rate='+str(RATE)+'r/s' if POLICY=='rate' else 'HTTP 403','allowlist='+','.join(ALLOW),'ttl='+str(TTL)+'s')
    if TTL: print('Expiry: timer checked before apply; with --external-expiry operator must run --monitor --expire or --expire-only. Rules remain until cleanup succeeds.')
    print('Scope: one vhost; browser signatures only on PHP routes; selected named crawlers on that vhost. Rollback: --rollback '+result['domain'])
    if POLICY=='rate': print('Coverage estimates matched traffic, not rejected traffic; burst allowance and timing affect the result.')
    if ALLOW: print('Allowlist exclusions are not subtracted from sample coverage.')
    print('Risk: User-Agent can be spoofed; legitimate visitors may match. No firewall, SSH, SWAP, DNS or database configuration changes.')

def confirm():
    # Python source arrives via stdin in the shell heredoc. Never read approval
    # from stdin (curl pipe or redirected data); use the controlling terminal.
    try:
        with open('/dev/tty','r') as tty:
            print('Apply the proposed changes? [y/N]: ',end='',file=sys.stderr)
            sys.stderr.flush()
            return tty.readline().strip().lower() in ('y','yes')
    except (IOError,OSError,KeyboardInterrupt):
        print('No interactive confirmation available. No changes.',file=sys.stderr)
        return False

def apply(domain,profiles,crawlers,expected=None):
    plan=preflight(domain,profiles,crawlers)
    if expected is not None and plan!=expected: fail('Configuration changed after preview; run Server Guard again')
    _,targets,files=plan
    before={}
    for _,listener in targets:
        before[listener]=http_probe(domain,listener,'Mozilla/5.0','/')
        print('BEFORE',listener,before[listener])
    before_cpu=cpu()
    if preflight(domain,profiles,crawlers)!=plan: fail('Configuration changed during probes; no changes made')
    path=manifest(domain)
    atomic_new(path,json.dumps({'domain':domain,'expires_at':int(time.time())+TTL if TTL else 0,'backend':BACKEND,'files':[(p,decode(body)) for p,body in files]}).encode('ascii'),0o600)
    created=[]; reload_attempted=False
    try:
        for p,body in files:
            atomic_new(p,body); created.append((p,body))
        if BACKEND=='apache':
            _,_,docs=apache_snapshot(); loaded=set(p for p,_ in docs)
        else:
            dump=nginx_dump(); loaded=set(p for p,_ in sections(dump))
        if not all(p in loaded for p,_ in files): fail('Generated include not loaded by selected web server')
        reload_attempted=True
        if BACKEND=='apache': backend_reload(BACKEND)
        else: required(['systemctl','reload','nginx'])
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
    except (Exception, KeyboardInterrupt):
        rollback_files(created)
        if reload_attempted:
            backend_reload(BACKEND)
        os.unlink(path); print('Changes rolled back.',file=sys.stderr); raise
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
    while True:
        print('=== MONITOR UTC '+time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime())+' ===')
        cpu(); inspect(domain)
        if expire: expire_managed()
        sys.stdout.flush(); time.sleep(interval)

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
    panels=[('VestaCP','/usr/local/vesta'),('HestiaCP','/usr/local/hestia'),('ISPmanager','/usr/local/mgr5'),('FastPanel','/usr/local/fastpanel2'),('aaPanel','/www/server/panel')]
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
    print('For Apache-only servers use --backend apache --policy block --domain DOMAIN and a dedicated IncludeOptional SITE/*.conf; unknown layouts are report-only.')
    print('Apache mod_ratelimit controls bandwidth, not request frequency.')
    print('Cloudflare: rules use UA/PHP matching, not CF-Connecting-IP. No real_ip trust settings are modified.')

def main():
    global BACKEND,POLICY,RATE,ALLOW,TTL,EXTRA_INCLUDE,EXTRA_LOG,VERIFY_DNS,CF_CHECK,EXTERNAL_EXPIRY
    parser=argparse.ArgumentParser(description='Server Guard '+VERSION+' — bounded local HTTP flood mitigation')
    parser.add_argument('--version',action='version',version=VERSION)
    parser.add_argument('--domain',help='Limit inspection to one exact vhost')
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
    parser.add_argument('--rate',type=int,help='Shared matched-profile requests per second (1-100)')
    parser.add_argument('--allow',action='append',default=[],help='Explicit IP/CIDR exemption (repeatable)')
    parser.add_argument('--verify-search',action='store_true',help='Bounded reverse and forward DNS checks for logged Google/Yandex claims')
    parser.add_argument('--include',help='Exact absolute existing unique server-level wildcard include')
    parser.add_argument('--log',help='Explicit access-log path, requires --domain')
    args=parser.parse_args()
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
    print('SERVER GUARD',VERSION,'mode='+('rollback' if args.rollback else 'expire' if args.expire_only else 'monitor' if args.monitor else 'dry-run' if args.dry_run else 'auto-approved' if args.yes else 'interactive'))
    if args.rollback:
        lock=state_setup(); rollback(args.rollback.lower()); os.close(lock); return
    if args.expire_only: expire_managed(); return
    if args.monitor: monitor(domain,args.interval,args.expire); return
    if BACKEND=='auto': BACKEND=detect_backend()
    if args.policy is None: POLICY='block' if BACKEND=='apache' else 'rate'
    if args.rate is not None and POLICY!='rate': parser.error('--rate is only supported by Nginx')
    print('BACKEND',BACKEND,'POLICY',POLICY)
    print_platform()
    candidates=inspect(domain)
    if not candidates and not args.block_crawlers: print('No matching suspicious pattern in the bounded recent sample. No changes.'); cpu(); return
    result=candidates[0][1] if candidates else {'domain':domain,'selected':[],'crawlers':[]}
    crawlers=KNOWN_CRAWLERS if args.block_crawlers else [g['name'] for g in result['crawlers']]
    if args.rate is None: RATE=adaptive_rate(result)
    plan=None
    try: plan=preflight(result['domain'],result['selected'],crawlers)
    except (GuardError,OSError,IOError) as e:
        show_plan(result,crawlers,None)
        print('Cannot apply safely:',e,'No changes.'); integration_hint(); return
    show_plan(result,crawlers,plan)
    if args.dry_run or os.geteuid()!=0:
        print('PLAN ONLY; no changes.' if args.dry_run else 'Root required to apply; no changes.'); return
    if not args.yes and not confirm(): print('DECLINED; no configuration changed.'); return
    lock=state_setup()
    try: apply(result['domain'],result['selected'],crawlers,expected=plan)
    finally: os.close(lock)
if __name__=='__main__':
    try: main()
    except (GuardError,OSError,IOError,KeyboardInterrupt) as e: print('ERROR:',e,file=sys.stderr); sys.exit(1)
PY
+tag+'_php {','    default 0;','    "~*[?&]rest_route=" 0;','    "~*^(GET|HEAD):'+WP_PATTERN[1:]+'" 1;','}']
    else:
        rows+=['map $uri 
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['map $http_user_agent $'+tag+'_crawler {','    default 0;','    "~*(Googlebot|Yandex|Bingbot|DuckDuckBot)" 0;','    "~*(?<![A-Za-z0-9_-])('+ '|'.join(crawlers) +')(?![A-Za-z0-9_-])" 1;','}']
    rows+=['geo $remote_addr $'+tag+'_allow {','    default 0;']
    for ip in ALLOW: rows.append('    '+ip+' 1;')
    rows+=['}']
    rows+=['map "$'+tag+'_allow:$'+tag+'_block" $'+tag+'_deny {','    default 0;','    "0:1" 1;','}']
    if crawlers:
        rows+=['map "$'+tag+'_allow:$'+tag+'_crawler" $'+tag+'_named {','    default 0;','    "0:1" 1;','}']
    if POLICY=='rate':
        if crawlers:
            rows+=['map "$'+tag+'_deny:$'+tag+'_named" $'+tag+'_key {','    default "";','    "1:0" flood;','    "0:1" flood;','    "1:1" flood;','}']
        else:
            rows+=['map $'+tag+'_deny $'+tag+'_key {','    default "";','    1 flood;','}']
        rows+=['limit_req_zone $'+tag+'_key zone='+tag+'_zone:1m rate='+str(RATE)+'r/s;']
        snippet=['# Managed by Server Guard '+VERSION,'limit_req zone='+tag+'_zone burst='+str(max(2,RATE*2))+' nodelay;','limit_req_status 429;']
    else:
        snippet=['# Managed by Server Guard '+VERSION,'if ($'+tag+'_deny = 1) { return 403; }']
    if crawlers and POLICY=='block': snippet.append('if ($'+tag+'_named = 1) { return 403; }')
    files=[(global_path, ('\n'.join(rows)+'\n').encode('ascii'))]
    files.extend((p,('\n'.join(snippet)+'\n').encode('ascii')) for p,_ in targets)
    return files

def http_probe(domain, listener, ua, route):
    ip,port=listener; url=('https' if port==443 else 'http')+'://'+domain+route
    rc,out,_=command(['curl','-q','--noproxy','*','-ksS','--connect-timeout','4','--max-time','12','-o','/dev/null','-w','%{http_code} %{time_total}','--resolve','%s:%d:%s'%(domain,port,ip),'-A',ua,url],15)
    return out.strip() if not rc and re.match(r'^\d{3} [0-9.]+$',out.strip()) else '000 timeout/error'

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
    fd=os.open(os.path.join(STATE,'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    return fd

def manifest(domain): return os.path.join(STATE,domain+'.json')
def rollback_files(files):
    for p,data in reversed(files):
        if os.path.lexists(p):
            trusted_dir(os.path.dirname(p)); st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=data: fail('Changed file, refusing to remove: '+p)
            os.unlink(p)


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
                if match:
                    ip,port=match.groups(); listeners.append((ip if ip not in ('*','0.0.0.0') else '127.0.0.1',int(port)))
            if len(listeners)!=1: fail('Apache adapter requires one explicit IPv4 HTTP(S) listener per vhost')
            targets.append((dest,listeners[0],pattern))
    if not targets: fail('No supported Apache vhost with dedicated include')
    for dest,_,pattern in targets:
        if all_patterns.count(pattern)!=1 or any(x!=pattern and fnmatch.fnmatchcase(dest,x) for x in all_patterns): fail('Shared or overlapping Apache include')
    if len(set(p for p,_,_ in targets))!=len(targets): fail('Duplicate Apache snippet')
    rows=['# Managed by Server Guard '+VERSION,'RewriteEngine On']
    for g in profiles:
        rows+=['RewriteCond %{HTTP_USER_AGENT} "^'+safe_regex(g['ua'])+'$"','RewriteCond %{REQUEST_URI} "[.]php(/|$)" [NC]','RewriteRule ^ - [F,L]']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['RewriteCond %{HTTP_USER_AGENT} !(Googlebot|Yandex|Bingbot|DuckDuckBot) [NC]','RewriteCond %{HTTP_USER_AGENT} "(?<![A-Za-z0-9_-])('+'|'.join(crawlers)+')(?![A-Za-z0-9_-])" [NC]','RewriteRule ^ - [F,L]']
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
    required(['systemctl','reload',svc])

def rollback(domain):
    path=manifest(domain)
    if not os.path.isfile(path): fail('No managed state for '+domain)
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe manifest')
    data=json.loads(decode(read_bytes(path)))
    if data.get('domain')!=domain: fail('Manifest domain mismatch')
    backend=data.get('backend','nginx')
    if backend not in ('nginx','apache'): fail('Invalid manifest backend')
    files=[(p,body.encode('ascii')) for p,body in data['files']]
    # Preflight all managed files before removing any.
    for p,body in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p):
            st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=body: fail('Changed file: '+p)
    existing=[(p,body) for p,body in files if os.path.exists(p)]
    try:
        rollback_files(files); backend_reload(backend)
    except Exception:
        for p,body in existing:
            if not os.path.lexists(p): atomic_new(p,body)
        try: backend_reload(backend)
        except (GuardError,OSError): print('WARNING: reload after restore failed; inspect manually.',file=sys.stderr)
        print('Rollback failed; original managed files restored where possible.',file=sys.stderr); raise
    os.unlink(path); print('ROLLED BACK',domain)

def preflight(domain,profiles,crawlers):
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
    dump=nginx_dump()
    if POLICY=='rate' and re.search(r'(?m)(?:^|[;{}])\s*limit_req(?:\s|_status\s|_dry_run\s)',dump):
        fail('Existing limit_req policy detected; refusing to override inheritance. Use explicit --policy block or integrate manually.')
    if ALLOW and re.search(r'(?im)(?:^|[;{}])\s*(?:real_ip_header|set_real_ip_from|real_ip_recursive)\s+',dump):
        fail('IP allowlist with a configured proxy chain requires manual trust review; no automatic changes')
    targets=target_includes(dump,domain); files=config_files(domain,profiles,targets,crawlers)
    for p,_ in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p): fail('Already exists: '+p+'; use --rollback first if managed')
    path=manifest(domain)
    if os.path.lexists(path): fail('Existing transaction: '+path+'; use --rollback first')
    return (digest(dump.encode('utf-8')),targets,files)

def estimate(result,crawlers):
    total=result.get('total',0); dynamic=result.get('dynamic',0)
    profiles=sum(g['dynamic'] for g in result['selected'])
    named=[g for g in result['crawlers'] if g['name'] in crawlers]
    matched=profiles+sum(g['requests'] for g in named)
    matched_dynamic=profiles+sum(g['dynamic'] for g in named)
    return (matched,total,matched_dynamic,dynamic)

def show_plan(result,crawlers,plan):
    print('\n=== PROPOSED CHANGES (nothing applied yet) ===')
    print('TARGET',result['domain'],'profiles='+str(len(result['selected'])),'crawlers='+','.join(crawlers))
    print('Source log:',result.get('log','none; explicitly requested crawler policy'))
    matched,total,matched_dynamic,dynamic=estimate(result,crawlers)
    if total: print('ESTIMATE sampled requests matching proposed protection: at least %d/%d (%.1f%%)'%(matched,total,100.0*matched/total))
    else: print('ESTIMATE no traffic sample available')
    if dynamic: print('ESTIMATE sampled dynamic PHP requests matching protection: at least %d/%d (%.1f%%)'%(matched_dynamic,dynamic,100.0*matched_dynamic/dynamic))
    print('This is sample coverage, not a CPU or latency forecast. Actual backend savings depend on traffic and request cost.')
    print('Current server load (short snapshot):'); cpu()
    if plan is not None:
        _,targets,files=plan
        for path,body in files:
            print('CREATE (no overwrite):',path); print(decode(body).rstrip())
        print('Origin probes:',', '.join('%s:%d'%listener for _,listener in targets))
    print('State file:',manifest(result['domain']))
    print('Actions after approval: verify configuration again, create managed files, test and reload '+BACKEND+', probe responses, compare CPU, rollback on failed checks.')
    print('POLICY:',POLICY,'shared matched-profile rate='+str(RATE)+'r/s' if POLICY=='rate' else 'HTTP 403','allowlist='+','.join(ALLOW),'ttl='+str(TTL)+'s')
    if TTL: print('Expiry: timer checked before apply; with --external-expiry operator must run --monitor --expire or --expire-only. Rules remain until cleanup succeeds.')
    print('Scope: one vhost; browser signatures only on PHP routes; selected named crawlers on that vhost. Rollback: --rollback '+result['domain'])
    if POLICY=='rate': print('Coverage estimates matched traffic, not rejected traffic; burst allowance and timing affect the result.')
    if ALLOW: print('Allowlist exclusions are not subtracted from sample coverage.')
    print('Risk: User-Agent can be spoofed; legitimate visitors may match. No firewall, SSH, SWAP, DNS or database configuration changes.')

def confirm():
    # Python source arrives via stdin in the shell heredoc. Never read approval
    # from stdin (curl pipe or redirected data); use the controlling terminal.
    try:
        with open('/dev/tty','r') as tty:
            print('Apply the proposed changes? [y/N]: ',end='',file=sys.stderr)
            sys.stderr.flush()
            return tty.readline().strip().lower() in ('y','yes')
    except (IOError,OSError,KeyboardInterrupt):
        print('No interactive confirmation available. No changes.',file=sys.stderr)
        return False

def apply(domain,profiles,crawlers,expected=None):
    plan=preflight(domain,profiles,crawlers)
    if expected is not None and plan!=expected: fail('Configuration changed after preview; run Server Guard again')
    _,targets,files=plan
    before={}
    for _,listener in targets:
        before[listener]=http_probe(domain,listener,'Mozilla/5.0','/')
        print('BEFORE',listener,before[listener])
    before_cpu=cpu()
    if preflight(domain,profiles,crawlers)!=plan: fail('Configuration changed during probes; no changes made')
    path=manifest(domain)
    atomic_new(path,json.dumps({'domain':domain,'expires_at':int(time.time())+TTL if TTL else 0,'backend':BACKEND,'files':[(p,decode(body)) for p,body in files]}).encode('ascii'),0o600)
    created=[]; reload_attempted=False
    try:
        for p,body in files:
            atomic_new(p,body); created.append((p,body))
        if BACKEND=='apache':
            _,_,docs=apache_snapshot(); loaded=set(p for p,_ in docs)
        else:
            dump=nginx_dump(); loaded=set(p for p,_ in sections(dump))
        if not all(p in loaded for p,_ in files): fail('Generated include not loaded by selected web server')
        reload_attempted=True
        if BACKEND=='apache': backend_reload(BACKEND)
        else: required(['systemctl','reload','nginx'])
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
    except (Exception, KeyboardInterrupt):
        rollback_files(created)
        if reload_attempted:
            backend_reload(BACKEND)
        os.unlink(path); print('Changes rolled back.',file=sys.stderr); raise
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
    while True:
        print('=== MONITOR UTC '+time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime())+' ===')
        cpu(); inspect(domain)
        if expire: expire_managed()
        sys.stdout.flush(); time.sleep(interval)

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
    panels=[('VestaCP','/usr/local/vesta'),('HestiaCP','/usr/local/hestia'),('ISPmanager','/usr/local/mgr5'),('FastPanel','/usr/local/fastpanel2'),('aaPanel','/www/server/panel')]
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
    print('For Apache-only servers use --backend apache --policy block --domain DOMAIN and a dedicated IncludeOptional SITE/*.conf; unknown layouts are report-only.')
    print('Apache mod_ratelimit controls bandwidth, not request frequency.')
    print('Cloudflare: rules use UA/PHP matching, not CF-Connecting-IP. No real_ip trust settings are modified.')

def main():
    global BACKEND,POLICY,RATE,ALLOW,TTL,EXTRA_INCLUDE,EXTRA_LOG,VERIFY_DNS,CF_CHECK,EXTERNAL_EXPIRY
    parser=argparse.ArgumentParser(description='Server Guard '+VERSION+' — bounded local HTTP flood mitigation')
    parser.add_argument('--version',action='version',version=VERSION)
    parser.add_argument('--domain',help='Limit inspection to one exact vhost')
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
    parser.add_argument('--rate',type=int,help='Shared matched-profile requests per second (1-100)')
    parser.add_argument('--allow',action='append',default=[],help='Explicit IP/CIDR exemption (repeatable)')
    parser.add_argument('--verify-search',action='store_true',help='Bounded reverse and forward DNS checks for logged Google/Yandex claims')
    parser.add_argument('--include',help='Exact absolute existing unique server-level wildcard include')
    parser.add_argument('--log',help='Explicit access-log path, requires --domain')
    args=parser.parse_args()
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
    print('SERVER GUARD',VERSION,'mode='+('rollback' if args.rollback else 'expire' if args.expire_only else 'monitor' if args.monitor else 'dry-run' if args.dry_run else 'auto-approved' if args.yes else 'interactive'))
    if args.rollback:
        lock=state_setup(); rollback(args.rollback.lower()); os.close(lock); return
    if args.expire_only: expire_managed(); return
    if args.monitor: monitor(domain,args.interval,args.expire); return
    if BACKEND=='auto': BACKEND=detect_backend()
    if args.policy is None: POLICY='block' if BACKEND=='apache' else 'rate'
    if args.rate is not None and POLICY!='rate': parser.error('--rate is only supported by Nginx')
    print('BACKEND',BACKEND,'POLICY',POLICY)
    print_platform()
    candidates=inspect(domain)
    if not candidates and not args.block_crawlers: print('No matching suspicious pattern in the bounded recent sample. No changes.'); cpu(); return
    result=candidates[0][1] if candidates else {'domain':domain,'selected':[],'crawlers':[]}
    crawlers=KNOWN_CRAWLERS if args.block_crawlers else [g['name'] for g in result['crawlers']]
    if args.rate is None: RATE=adaptive_rate(result)
    plan=None
    try: plan=preflight(result['domain'],result['selected'],crawlers)
    except (GuardError,OSError,IOError) as e:
        show_plan(result,crawlers,None)
        print('Cannot apply safely:',e,'No changes.'); integration_hint(); return
    show_plan(result,crawlers,plan)
    if args.dry_run or os.geteuid()!=0:
        print('PLAN ONLY; no changes.' if args.dry_run else 'Root required to apply; no changes.'); return
    if not args.yes and not confirm(): print('DECLINED; no configuration changed.'); return
    lock=state_setup()
    try: apply(result['domain'],result['selected'],crawlers,expected=plan)
    finally: os.close(lock)
if __name__=='__main__':
    try: main()
    except (GuardError,OSError,IOError,KeyboardInterrupt) as e: print('ERROR:',e,file=sys.stderr); sys.exit(1)
PY

WP_DYNAMIC = re.compile(WP_PATTERN,re.I)

def is_dynamic(raw,method):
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
def read_bytes(p):
    with open(p, 'rb') as f: return f.read()
def command(args, seconds=15):
    try:
        p = subprocess.Popen(['timeout', '-k', '2s', str(seconds)+'s']+args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate()
        return p.returncode, decode(out), decode(err)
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

def sample_file(path):
    with open(path,'rb') as f:
        f.seek(0,2); size=f.tell(); start=max(0,size-MAX_BYTES); f.seek(start)
        if start: f.readline(MAX_BYTES)
        return decode(f.read(MAX_BYTES)).splitlines()[-MAX_LINES:]

def analyze(lines, now):
    total=0; dynamic=0; rejected=0; groups={}; named={}; codes=collections.Counter(); routes=collections.Counter(); cache={}; search_ips=collections.Counter(); hot_ips=collections.Counter(); methods=collections.Counter()
    for line in lines:
        m=LOG.match(line)
        if not m: continue
        ip, stamp, method, raw, code, ua=m.groups()
        if stamp not in cache: cache[stamp]=timestamp(stamp)
        ts=cache[stamp]
        if ts is None or ts<now-WINDOW or ts>now+5: continue
        total+=1; codes[code]+=1; methods[method]+=1
        if SEARCH_CLAIM.search(ua):
            provider='google' if re.search('googlebot',ua,re.I) else 'yandex' if re.search('yandex',ua,re.I) else 'other'
            if provider!='other': search_ips[(provider,ip)]+=1
        path=raw.split('?',1)[0]
        dyn=bool(DYNAMIC.search(path))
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
        if CRAWLER.search(ua) or not UA.match(ua): continue
        if ua not in groups: groups[ua]={'n':0,'ips':set(),'dyn':0,'minutes':collections.Counter(),'routes':collections.Counter()}
        g=groups[ua]; g['n']+=1; g['ips'].add(ip)
        if dyn and method in ('GET','HEAD'):
            g['dyn']+=1; g['minutes'][ts//60]+=1
            if ROUTE.match(path): g['routes'][path]+=1
            if ROUTE.match(path): routes[path]+=1
    selected=[]
    for ua,g in groups.items():
        peak=max(g['minutes'].values() or [0]) if g['minutes'] else 0
        if (g['n']>=120 and len(g['ips'])>=60 and len(g['ips'])*2>=g['n'] and g['dyn']*10>=g['n']*9 and peak>=60 and g['n']*10>=total and g['routes']):
            selected.append({'ua':ua,'requests':g['n'],'ips':len(g['ips']),'dynamic':g['dyn'],'peak':peak,'route':g['routes'].most_common(1)[0][0]})
    selected.sort(key=lambda g:(-g['requests'],g['ua']))
    crawlers=[]
    for name,g in named.items():
        peak=max(g['minutes'].values()) if g['minutes'] else 0
        if g['n']>=120 and g['dyn']*2>=g['n'] and peak>=60 and g['n']*10>=total:
            crawlers.append({'name':name,'requests':g['n'],'dynamic':g['dyn'],'peak':peak})
    crawlers.sort(key=lambda g:(-g['requests'],g['name']))
    return {'total':total,'dynamic':dynamic,'rejected':rejected,'codes':dict(codes),'selected':selected[:12],'crawlers':crawlers,'search_ips':search_ips.most_common(SEARCH_LIMIT),'hot_ips':hot_ips.most_common(8),'methods':dict(methods)}

def discover_logs(domain, now):
    patterns=['/var/log/httpd/domains/*.log','/var/log/apache2/domains/*.log','/var/log/nginx/domains/*.log','/var/www/httpd-logs/*.access.log','/www/wwwlogs/*.log','/var/www/*/data/logs/*.access.log','/var/www/*/data/logs/*.log','/var/log/nginx/*.access.log','/var/log/nginx/*.log','/var/log/apache2/*.access.log','/var/log/httpd/*.access.log','/www/server/panel/vhost/logs/*.log','/var/log/fastpanel2/*.log']
    found=[]; seen=set()
    if EXTRA_LOG:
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
            if not valid_domain(d) or (domain and d.lower()!=domain): continue
            try:
                st=os.stat(p)
                if not stat.S_ISREG(st.st_mode) or st.st_mtime<now-WINDOW-60: continue
                if (st.st_dev,st.st_ino) in seen: continue
                seen.add((st.st_dev,st.st_ino)); found.append((st.st_mtime,d.lower(),p))
            except OSError: continue
    return sorted(found, reverse=True)[:MAX_FILES]

def inspect(domain):
    now=int(time.time()); best={}; dns_cache={}
    for _,d,p in discover_logs(domain,now):
        try: result=analyze(sample_file(p),now)
        except (OSError, IOError): print('Unreadable log:',p); continue
        result['domain']=d; result['log']=p
        score=sum(g['requests'] for g in result['selected'])+sum(g['requests'] for g in result['crawlers'])
        print('LOG %s requests=%d dynamic=%d already_rejected=%d suspicious=%d' % (p,result['total'],result['dynamic'],result['rejected'],score))
        for g in result['selected']:
            print('  PROFILE requests=%d unique_ips=%d peak/min=%d route=%s UA=%s' % (g['requests'],g['ips'],g['peak'],g['route'],g['ua']))
        for g in result['crawlers']:
            print('  CRAWLER name=%s requests=%d peak/min=%d'%(g['name'],g['requests'],g['peak']))
        if result['hot_ips']: print('  TOP_DYNAMIC_LOG_IPS (not a blocklist):',', '.join('%s=%d'%x for x in result['hot_ips']))
        print('  HTTP_STATUS',json.dumps(result['codes'],sort_keys=True),'METHODS',json.dumps(result['methods'],sort_keys=True))
        if VERIFY_DNS:
            for (provider,ip),n in result['search_ips']:
                key=(provider,ip)
                if key not in dns_cache and len(dns_cache)<SEARCH_LIMIT: dns_cache[key]=verify_search(provider,ip)
                print('SEARCH_DNS provider=%s ip=%s requests=%d status=%s (logged address only)'%(provider,ip,n,dns_cache.get(key,'not-checked-budget')))
        if score and (d not in best or score>best[d][0]): best[d]=(score,result)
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

def atomic_new(path, data, mode=0o644):
    parent=os.path.dirname(path); trusted_dir(parent)
    if os.path.lexists(path): fail('Will not overwrite '+path)
    fd,tmp=tempfile.mkstemp(prefix='.sg-stage-',dir=parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); f.write(data); f.flush(); os.fsync(f.fileno())
        os.link(tmp,path) # Atomic, fails if destination already exists.
    finally: os.unlink(tmp)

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

def target_includes(dump,domain):
    de=re.escape(domain); user=r'[A-Za-z0-9_-]+'
    allowed=re.compile(r'^/home/'+user+r'/conf/web/(?:(?:s?nginx\.'+de+r'\.conf\*?)|(?:'+de+r'/nginx(?:\.ssl)?\.conf_?\*))$')
    results=[]; patterns=[]; possible=[]
    for file,body in sections(dump):
        # If a file contains only included fragment directives, parse those as
        # well to find overlap. Unknown syntax causes conservative refusal.
        blocks,inc=nginx_server_blocks(body); patterns.extend(inc)
        possible.extend((file,b) for b in blocks)
    for file,direct in possible:
        names=[x[1:] for x in direct if x[0]=='server_name']
        if not any(domain in n for n in names): continue
        if len(names)!=1 or not set(names[0]).issubset({domain,'www.'+domain}): fail('Shared or ambiguous vhost: '+file)
        declared=[x[1] for x in direct if x[0]=='include' and len(x)==2]
        matches=[p for p in declared if (p.endswith('*') and allowed.match(p)) or (EXTRA_INCLUDE and p==EXTRA_INCLUDE) or (not EXTRA_INCLUDE and p.endswith('/*.conf') and domain in p.split('/'))]
        if len(matches)!=1: fail('No unique supported vhost include: '+file)
        pattern=matches[0]
        dest=pattern[:-6]+'server_guard.conf' if pattern.endswith('/*.conf') else pattern[:-1]+('server_guard' if pattern.endswith('_*') else '_server_guard')
        if not os.path.isabs(dest) or patterns.count(pattern)!=1: fail('Shared or relative include: '+pattern)
        if any(other!=pattern and fnmatch.fnmatchcase(dest,other) for other in patterns): fail('Overlapping include patterns for '+dest)
        listeners=[]
        for x in direct:
            if x[0]!='listen' or len(x)<2: continue
            if 'default_server' in x[2:] or 'default' in x[2:]: fail('Default vhost requires manual integration')
            m=re.match(r'^(?:(\d{1,3}(?:\.\d{1,3}){3}|\*):)?(80|443)$',x[1])
            if m:
                ip,port=m.groups(); listeners.append((ip if ip not in (None,'*','0.0.0.0') else '127.0.0.1',int(port)))
        if not listeners: fail('No supported IPv4 HTTP(S) listener: '+file)
        results.append((dest,listeners[0]))
    if not results: fail('No supported active vhost for '+domain)
    if len(set(p for p,_ in results))!=len(results): fail('Duplicate vhost destination')
    return results

def safe_regex(ua):
    if not UA.match(ua): fail('Unsafe UA profile')
    return ''.join('['+c+']' if c in '.()+ ' and c!=' ' else c for c in ua)

def config_files(domain, profiles, targets, crawlers=()):
    key=hashlib.sha256(domain.encode('ascii')).hexdigest()[:16]
    tag='sg_'+key; global_path=os.path.join(GLOBAL,'server-guard-'+key+'.conf')
    # Regex entries bypass map hash size issues on old Nginx.
    rows=['# Managed by Server Guard '+VERSION,'map $http_user_agent $'+tag+'_ua {','    default 0;']
    for g in profiles: rows.append('    "~^'+safe_regex(g['ua'])+'$" 1;')
    rows+=['}', 'map $uri $'+tag+'_php {','    default 0;','    "~*[.]php(/|$)" 1;','}', 'map "$'+tag+'_ua:$'+tag+'_php" $'+tag+'_block {','    default 0;','    "1:1" 1;','}']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['map $http_user_agent $'+tag+'_crawler {','    default 0;','    "~*(Googlebot|Yandex|Bingbot|DuckDuckBot)" 0;','    "~*(?<![A-Za-z0-9_-])('+ '|'.join(crawlers) +')(?![A-Za-z0-9_-])" 1;','}']
    rows+=['geo $remote_addr $'+tag+'_allow {','    default 0;']
    for ip in ALLOW: rows.append('    '+ip+' 1;')
    rows+=['}']
    rows+=['map "$'+tag+'_allow:$'+tag+'_block" $'+tag+'_deny {','    default 0;','    "0:1" 1;','}']
    if crawlers:
        rows+=['map "$'+tag+'_allow:$'+tag+'_crawler" $'+tag+'_named {','    default 0;','    "0:1" 1;','}']
    if POLICY=='rate':
        if crawlers:
            rows+=['map "$'+tag+'_deny:$'+tag+'_named" $'+tag+'_key {','    default "";','    "1:0" flood;','    "0:1" flood;','    "1:1" flood;','}']
        else:
            rows+=['map $'+tag+'_deny $'+tag+'_key {','    default "";','    1 flood;','}']
        rows+=['limit_req_zone $'+tag+'_key zone='+tag+'_zone:1m rate='+str(RATE)+'r/s;']
        snippet=['# Managed by Server Guard '+VERSION,'limit_req zone='+tag+'_zone burst='+str(max(2,RATE*2))+' nodelay;','limit_req_status 429;']
    else:
        snippet=['# Managed by Server Guard '+VERSION,'if ($'+tag+'_deny = 1) { return 403; }']
    if crawlers and POLICY=='block': snippet.append('if ($'+tag+'_named = 1) { return 403; }')
    files=[(global_path, ('\n'.join(rows)+'\n').encode('ascii'))]
    files.extend((p,('\n'.join(snippet)+'\n').encode('ascii')) for p,_ in targets)
    return files

def http_probe(domain, listener, ua, route):
    ip,port=listener; url=('https' if port==443 else 'http')+'://'+domain+route
    rc,out,_=command(['curl','-q','--noproxy','*','-ksS','--connect-timeout','4','--max-time','12','-o','/dev/null','-w','%{http_code} %{time_total}','--resolve','%s:%d:%s'%(domain,port,ip),'-A',ua,url],15)
    return out.strip() if not rc and re.match(r'^\d{3} [0-9.]+$',out.strip()) else '000 timeout/error'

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
    fd=os.open(os.path.join(STATE,'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    return fd

def manifest(domain): return os.path.join(STATE,domain+'.json')
def rollback_files(files):
    for p,data in reversed(files):
        if os.path.lexists(p):
            trusted_dir(os.path.dirname(p)); st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=data: fail('Changed file, refusing to remove: '+p)
            os.unlink(p)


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
                if match:
                    ip,port=match.groups(); listeners.append((ip if ip not in ('*','0.0.0.0') else '127.0.0.1',int(port)))
            if len(listeners)!=1: fail('Apache adapter requires one explicit IPv4 HTTP(S) listener per vhost')
            targets.append((dest,listeners[0],pattern))
    if not targets: fail('No supported Apache vhost with dedicated include')
    for dest,_,pattern in targets:
        if all_patterns.count(pattern)!=1 or any(x!=pattern and fnmatch.fnmatchcase(dest,x) for x in all_patterns): fail('Shared or overlapping Apache include')
    if len(set(p for p,_,_ in targets))!=len(targets): fail('Duplicate Apache snippet')
    rows=['# Managed by Server Guard '+VERSION,'RewriteEngine On']
    for g in profiles:
        rows+=['RewriteCond %{HTTP_USER_AGENT} "^'+safe_regex(g['ua'])+'$"','RewriteCond %{REQUEST_URI} "[.]php(/|$)" [NC]','RewriteRule ^ - [F,L]']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['RewriteCond %{HTTP_USER_AGENT} !(Googlebot|Yandex|Bingbot|DuckDuckBot) [NC]','RewriteCond %{HTTP_USER_AGENT} "(?<![A-Za-z0-9_-])('+'|'.join(crawlers)+')(?![A-Za-z0-9_-])" [NC]','RewriteRule ^ - [F,L]']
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
    required(['systemctl','reload',svc])

def rollback(domain):
    path=manifest(domain)
    if not os.path.isfile(path): fail('No managed state for '+domain)
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe manifest')
    data=json.loads(decode(read_bytes(path)))
    if data.get('domain')!=domain: fail('Manifest domain mismatch')
    backend=data.get('backend','nginx')
    if backend not in ('nginx','apache'): fail('Invalid manifest backend')
    files=[(p,body.encode('ascii')) for p,body in data['files']]
    # Preflight all managed files before removing any.
    for p,body in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p):
            st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=body: fail('Changed file: '+p)
    existing=[(p,body) for p,body in files if os.path.exists(p)]
    try:
        rollback_files(files); backend_reload(backend)
    except Exception:
        for p,body in existing:
            if not os.path.lexists(p): atomic_new(p,body)
        try: backend_reload(backend)
        except (GuardError,OSError): print('WARNING: reload after restore failed; inspect manually.',file=sys.stderr)
        print('Rollback failed; original managed files restored where possible.',file=sys.stderr); raise
    os.unlink(path); print('ROLLED BACK',domain)

def preflight(domain,profiles,crawlers):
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
    dump=nginx_dump()
    if POLICY=='rate' and re.search(r'(?m)(?:^|[;{}])\s*limit_req(?:\s|_status\s|_dry_run\s)',dump):
        fail('Existing limit_req policy detected; refusing to override inheritance. Use explicit --policy block or integrate manually.')
    if ALLOW and re.search(r'(?im)(?:^|[;{}])\s*(?:real_ip_header|set_real_ip_from|real_ip_recursive)\s+',dump):
        fail('IP allowlist with a configured proxy chain requires manual trust review; no automatic changes')
    targets=target_includes(dump,domain); files=config_files(domain,profiles,targets,crawlers)
    for p,_ in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p): fail('Already exists: '+p+'; use --rollback first if managed')
    path=manifest(domain)
    if os.path.lexists(path): fail('Existing transaction: '+path+'; use --rollback first')
    return (digest(dump.encode('utf-8')),targets,files)

def estimate(result,crawlers):
    total=result.get('total',0); dynamic=result.get('dynamic',0)
    profiles=sum(g['dynamic'] for g in result['selected'])
    named=[g for g in result['crawlers'] if g['name'] in crawlers]
    matched=profiles+sum(g['requests'] for g in named)
    matched_dynamic=profiles+sum(g['dynamic'] for g in named)
    return (matched,total,matched_dynamic,dynamic)

def show_plan(result,crawlers,plan):
    print('\n=== PROPOSED CHANGES (nothing applied yet) ===')
    print('TARGET',result['domain'],'profiles='+str(len(result['selected'])),'crawlers='+','.join(crawlers))
    print('Source log:',result.get('log','none; explicitly requested crawler policy'))
    matched,total,matched_dynamic,dynamic=estimate(result,crawlers)
    if total: print('ESTIMATE sampled requests matching proposed protection: at least %d/%d (%.1f%%)'%(matched,total,100.0*matched/total))
    else: print('ESTIMATE no traffic sample available')
    if dynamic: print('ESTIMATE sampled dynamic PHP requests matching protection: at least %d/%d (%.1f%%)'%(matched_dynamic,dynamic,100.0*matched_dynamic/dynamic))
    print('This is sample coverage, not a CPU or latency forecast. Actual backend savings depend on traffic and request cost.')
    print('Current server load (short snapshot):'); cpu()
    if plan is not None:
        _,targets,files=plan
        for path,body in files:
            print('CREATE (no overwrite):',path); print(decode(body).rstrip())
        print('Origin probes:',', '.join('%s:%d'%listener for _,listener in targets))
    print('State file:',manifest(result['domain']))
    print('Actions after approval: verify configuration again, create managed files, test and reload '+BACKEND+', probe responses, compare CPU, rollback on failed checks.')
    print('POLICY:',POLICY,'shared matched-profile rate='+str(RATE)+'r/s' if POLICY=='rate' else 'HTTP 403','allowlist='+','.join(ALLOW),'ttl='+str(TTL)+'s')
    if TTL: print('Expiry: timer checked before apply; with --external-expiry operator must run --monitor --expire or --expire-only. Rules remain until cleanup succeeds.')
    print('Scope: one vhost; browser signatures only on PHP routes; selected named crawlers on that vhost. Rollback: --rollback '+result['domain'])
    if POLICY=='rate': print('Coverage estimates matched traffic, not rejected traffic; burst allowance and timing affect the result.')
    if ALLOW: print('Allowlist exclusions are not subtracted from sample coverage.')
    print('Risk: User-Agent can be spoofed; legitimate visitors may match. No firewall, SSH, SWAP, DNS or database configuration changes.')

def confirm():
    # Python source arrives via stdin in the shell heredoc. Never read approval
    # from stdin (curl pipe or redirected data); use the controlling terminal.
    try:
        with open('/dev/tty','r') as tty:
            print('Apply the proposed changes? [y/N]: ',end='',file=sys.stderr)
            sys.stderr.flush()
            return tty.readline().strip().lower() in ('y','yes')
    except (IOError,OSError,KeyboardInterrupt):
        print('No interactive confirmation available. No changes.',file=sys.stderr)
        return False

def apply(domain,profiles,crawlers,expected=None):
    plan=preflight(domain,profiles,crawlers)
    if expected is not None and plan!=expected: fail('Configuration changed after preview; run Server Guard again')
    _,targets,files=plan
    before={}
    for _,listener in targets:
        before[listener]=http_probe(domain,listener,'Mozilla/5.0','/')
        print('BEFORE',listener,before[listener])
    before_cpu=cpu()
    if preflight(domain,profiles,crawlers)!=plan: fail('Configuration changed during probes; no changes made')
    path=manifest(domain)
    atomic_new(path,json.dumps({'domain':domain,'expires_at':int(time.time())+TTL if TTL else 0,'backend':BACKEND,'files':[(p,decode(body)) for p,body in files]}).encode('ascii'),0o600)
    created=[]; reload_attempted=False
    try:
        for p,body in files:
            atomic_new(p,body); created.append((p,body))
        if BACKEND=='apache':
            _,_,docs=apache_snapshot(); loaded=set(p for p,_ in docs)
        else:
            dump=nginx_dump(); loaded=set(p for p,_ in sections(dump))
        if not all(p in loaded for p,_ in files): fail('Generated include not loaded by selected web server')
        reload_attempted=True
        if BACKEND=='apache': backend_reload(BACKEND)
        else: required(['systemctl','reload','nginx'])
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
    except (Exception, KeyboardInterrupt):
        rollback_files(created)
        if reload_attempted:
            backend_reload(BACKEND)
        os.unlink(path); print('Changes rolled back.',file=sys.stderr); raise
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
    while True:
        print('=== MONITOR UTC '+time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime())+' ===')
        cpu(); inspect(domain)
        if expire: expire_managed()
        sys.stdout.flush(); time.sleep(interval)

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
    panels=[('VestaCP','/usr/local/vesta'),('HestiaCP','/usr/local/hestia'),('ISPmanager','/usr/local/mgr5'),('FastPanel','/usr/local/fastpanel2'),('aaPanel','/www/server/panel')]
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
    print('For Apache-only servers use --backend apache --policy block --domain DOMAIN and a dedicated IncludeOptional SITE/*.conf; unknown layouts are report-only.')
    print('Apache mod_ratelimit controls bandwidth, not request frequency.')
    print('Cloudflare: rules use UA/PHP matching, not CF-Connecting-IP. No real_ip trust settings are modified.')

def main():
    global BACKEND,POLICY,RATE,ALLOW,TTL,EXTRA_INCLUDE,EXTRA_LOG,VERIFY_DNS,CF_CHECK,EXTERNAL_EXPIRY
    parser=argparse.ArgumentParser(description='Server Guard '+VERSION+' — bounded local HTTP flood mitigation')
    parser.add_argument('--version',action='version',version=VERSION)
    parser.add_argument('--domain',help='Limit inspection to one exact vhost')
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
    parser.add_argument('--rate',type=int,help='Shared matched-profile requests per second (1-100)')
    parser.add_argument('--allow',action='append',default=[],help='Explicit IP/CIDR exemption (repeatable)')
    parser.add_argument('--verify-search',action='store_true',help='Bounded reverse and forward DNS checks for logged Google/Yandex claims')
    parser.add_argument('--include',help='Exact absolute existing unique server-level wildcard include')
    parser.add_argument('--log',help='Explicit access-log path, requires --domain')
    args=parser.parse_args()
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
    print('SERVER GUARD',VERSION,'mode='+('rollback' if args.rollback else 'expire' if args.expire_only else 'monitor' if args.monitor else 'dry-run' if args.dry_run else 'auto-approved' if args.yes else 'interactive'))
    if args.rollback:
        lock=state_setup(); rollback(args.rollback.lower()); os.close(lock); return
    if args.expire_only: expire_managed(); return
    if args.monitor: monitor(domain,args.interval,args.expire); return
    if BACKEND=='auto': BACKEND=detect_backend()
    if args.policy is None: POLICY='block' if BACKEND=='apache' else 'rate'
    if args.rate is not None and POLICY!='rate': parser.error('--rate is only supported by Nginx')
    print('BACKEND',BACKEND,'POLICY',POLICY)
    print_platform()
    candidates=inspect(domain)
    if not candidates and not args.block_crawlers: print('No matching suspicious pattern in the bounded recent sample. No changes.'); cpu(); return
    result=candidates[0][1] if candidates else {'domain':domain,'selected':[],'crawlers':[]}
    crawlers=KNOWN_CRAWLERS if args.block_crawlers else [g['name'] for g in result['crawlers']]
    if args.rate is None: RATE=adaptive_rate(result)
    plan=None
    try: plan=preflight(result['domain'],result['selected'],crawlers)
    except (GuardError,OSError,IOError) as e:
        show_plan(result,crawlers,None)
        print('Cannot apply safely:',e,'No changes.'); integration_hint(); return
    show_plan(result,crawlers,plan)
    if args.dry_run or os.geteuid()!=0:
        print('PLAN ONLY; no changes.' if args.dry_run else 'Root required to apply; no changes.'); return
    if not args.yes and not confirm(): print('DECLINED; no configuration changed.'); return
    lock=state_setup()
    try: apply(result['domain'],result['selected'],crawlers,expected=plan)
    finally: os.close(lock)
if __name__=='__main__':
    try: main()
    except (GuardError,OSError,IOError,KeyboardInterrupt) as e: print('ERROR:',e,file=sys.stderr); sys.exit(1)
PY
+tag+'_php {','    default 0;','    "~*[.]php(/|$)" 1;','}']
    rows+=['map "
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['map $http_user_agent $'+tag+'_crawler {','    default 0;','    "~*(Googlebot|Yandex|Bingbot|DuckDuckBot)" 0;','    "~*(?<![A-Za-z0-9_-])('+ '|'.join(crawlers) +')(?![A-Za-z0-9_-])" 1;','}']
    rows+=['geo $remote_addr $'+tag+'_allow {','    default 0;']
    for ip in ALLOW: rows.append('    '+ip+' 1;')
    rows+=['}']
    rows+=['map "$'+tag+'_allow:$'+tag+'_block" $'+tag+'_deny {','    default 0;','    "0:1" 1;','}']
    if crawlers:
        rows+=['map "$'+tag+'_allow:$'+tag+'_crawler" $'+tag+'_named {','    default 0;','    "0:1" 1;','}']
    if POLICY=='rate':
        if crawlers:
            rows+=['map "$'+tag+'_deny:$'+tag+'_named" $'+tag+'_key {','    default "";','    "1:0" flood;','    "0:1" flood;','    "1:1" flood;','}']
        else:
            rows+=['map $'+tag+'_deny $'+tag+'_key {','    default "";','    1 flood;','}']
        rows+=['limit_req_zone $'+tag+'_key zone='+tag+'_zone:1m rate='+str(RATE)+'r/s;']
        snippet=['# Managed by Server Guard '+VERSION,'limit_req zone='+tag+'_zone burst='+str(max(2,RATE*2))+' nodelay;','limit_req_status 429;']
    else:
        snippet=['# Managed by Server Guard '+VERSION,'if ($'+tag+'_deny = 1) { return 403; }']
    if crawlers and POLICY=='block': snippet.append('if ($'+tag+'_named = 1) { return 403; }')
    files=[(global_path, ('\n'.join(rows)+'\n').encode('ascii'))]
    files.extend((p,('\n'.join(snippet)+'\n').encode('ascii')) for p,_ in targets)
    return files

def http_probe(domain, listener, ua, route):
    ip,port=listener; url=('https' if port==443 else 'http')+'://'+domain+route
    rc,out,_=command(['curl','-q','--noproxy','*','-ksS','--connect-timeout','4','--max-time','12','-o','/dev/null','-w','%{http_code} %{time_total}','--resolve','%s:%d:%s'%(domain,port,ip),'-A',ua,url],15)
    return out.strip() if not rc and re.match(r'^\d{3} [0-9.]+$',out.strip()) else '000 timeout/error'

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
    fd=os.open(os.path.join(STATE,'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    return fd

def manifest(domain): return os.path.join(STATE,domain+'.json')
def rollback_files(files):
    for p,data in reversed(files):
        if os.path.lexists(p):
            trusted_dir(os.path.dirname(p)); st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=data: fail('Changed file, refusing to remove: '+p)
            os.unlink(p)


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
                if match:
                    ip,port=match.groups(); listeners.append((ip if ip not in ('*','0.0.0.0') else '127.0.0.1',int(port)))
            if len(listeners)!=1: fail('Apache adapter requires one explicit IPv4 HTTP(S) listener per vhost')
            targets.append((dest,listeners[0],pattern))
    if not targets: fail('No supported Apache vhost with dedicated include')
    for dest,_,pattern in targets:
        if all_patterns.count(pattern)!=1 or any(x!=pattern and fnmatch.fnmatchcase(dest,x) for x in all_patterns): fail('Shared or overlapping Apache include')
    if len(set(p for p,_,_ in targets))!=len(targets): fail('Duplicate Apache snippet')
    rows=['# Managed by Server Guard '+VERSION,'RewriteEngine On']
    for g in profiles:
        rows+=['RewriteCond %{HTTP_USER_AGENT} "^'+safe_regex(g['ua'])+'$"','RewriteCond %{REQUEST_URI} "[.]php(/|$)" [NC]','RewriteRule ^ - [F,L]']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['RewriteCond %{HTTP_USER_AGENT} !(Googlebot|Yandex|Bingbot|DuckDuckBot) [NC]','RewriteCond %{HTTP_USER_AGENT} "(?<![A-Za-z0-9_-])('+'|'.join(crawlers)+')(?![A-Za-z0-9_-])" [NC]','RewriteRule ^ - [F,L]']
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
    required(['systemctl','reload',svc])

def rollback(domain):
    path=manifest(domain)
    if not os.path.isfile(path): fail('No managed state for '+domain)
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe manifest')
    data=json.loads(decode(read_bytes(path)))
    if data.get('domain')!=domain: fail('Manifest domain mismatch')
    backend=data.get('backend','nginx')
    if backend not in ('nginx','apache'): fail('Invalid manifest backend')
    files=[(p,body.encode('ascii')) for p,body in data['files']]
    # Preflight all managed files before removing any.
    for p,body in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p):
            st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=body: fail('Changed file: '+p)
    existing=[(p,body) for p,body in files if os.path.exists(p)]
    try:
        rollback_files(files); backend_reload(backend)
    except Exception:
        for p,body in existing:
            if not os.path.lexists(p): atomic_new(p,body)
        try: backend_reload(backend)
        except (GuardError,OSError): print('WARNING: reload after restore failed; inspect manually.',file=sys.stderr)
        print('Rollback failed; original managed files restored where possible.',file=sys.stderr); raise
    os.unlink(path); print('ROLLED BACK',domain)

def preflight(domain,profiles,crawlers):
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
    dump=nginx_dump()
    if POLICY=='rate' and re.search(r'(?m)(?:^|[;{}])\s*limit_req(?:\s|_status\s|_dry_run\s)',dump):
        fail('Existing limit_req policy detected; refusing to override inheritance. Use explicit --policy block or integrate manually.')
    if ALLOW and re.search(r'(?im)(?:^|[;{}])\s*(?:real_ip_header|set_real_ip_from|real_ip_recursive)\s+',dump):
        fail('IP allowlist with a configured proxy chain requires manual trust review; no automatic changes')
    targets=target_includes(dump,domain); files=config_files(domain,profiles,targets,crawlers)
    for p,_ in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p): fail('Already exists: '+p+'; use --rollback first if managed')
    path=manifest(domain)
    if os.path.lexists(path): fail('Existing transaction: '+path+'; use --rollback first')
    return (digest(dump.encode('utf-8')),targets,files)

def estimate(result,crawlers):
    total=result.get('total',0); dynamic=result.get('dynamic',0)
    profiles=sum(g['dynamic'] for g in result['selected'])
    named=[g for g in result['crawlers'] if g['name'] in crawlers]
    matched=profiles+sum(g['requests'] for g in named)
    matched_dynamic=profiles+sum(g['dynamic'] for g in named)
    return (matched,total,matched_dynamic,dynamic)

def show_plan(result,crawlers,plan):
    print('\n=== PROPOSED CHANGES (nothing applied yet) ===')
    print('TARGET',result['domain'],'profiles='+str(len(result['selected'])),'crawlers='+','.join(crawlers))
    print('Source log:',result.get('log','none; explicitly requested crawler policy'))
    matched,total,matched_dynamic,dynamic=estimate(result,crawlers)
    if total: print('ESTIMATE sampled requests matching proposed protection: at least %d/%d (%.1f%%)'%(matched,total,100.0*matched/total))
    else: print('ESTIMATE no traffic sample available')
    if dynamic: print('ESTIMATE sampled dynamic PHP requests matching protection: at least %d/%d (%.1f%%)'%(matched_dynamic,dynamic,100.0*matched_dynamic/dynamic))
    print('This is sample coverage, not a CPU or latency forecast. Actual backend savings depend on traffic and request cost.')
    print('Current server load (short snapshot):'); cpu()
    if plan is not None:
        _,targets,files=plan
        for path,body in files:
            print('CREATE (no overwrite):',path); print(decode(body).rstrip())
        print('Origin probes:',', '.join('%s:%d'%listener for _,listener in targets))
    print('State file:',manifest(result['domain']))
    print('Actions after approval: verify configuration again, create managed files, test and reload '+BACKEND+', probe responses, compare CPU, rollback on failed checks.')
    print('POLICY:',POLICY,'shared matched-profile rate='+str(RATE)+'r/s' if POLICY=='rate' else 'HTTP 403','allowlist='+','.join(ALLOW),'ttl='+str(TTL)+'s')
    if TTL: print('Expiry: timer checked before apply; with --external-expiry operator must run --monitor --expire or --expire-only. Rules remain until cleanup succeeds.')
    print('Scope: one vhost; browser signatures only on PHP routes; selected named crawlers on that vhost. Rollback: --rollback '+result['domain'])
    if POLICY=='rate': print('Coverage estimates matched traffic, not rejected traffic; burst allowance and timing affect the result.')
    if ALLOW: print('Allowlist exclusions are not subtracted from sample coverage.')
    print('Risk: User-Agent can be spoofed; legitimate visitors may match. No firewall, SSH, SWAP, DNS or database configuration changes.')

def confirm():
    # Python source arrives via stdin in the shell heredoc. Never read approval
    # from stdin (curl pipe or redirected data); use the controlling terminal.
    try:
        with open('/dev/tty','r') as tty:
            print('Apply the proposed changes? [y/N]: ',end='',file=sys.stderr)
            sys.stderr.flush()
            return tty.readline().strip().lower() in ('y','yes')
    except (IOError,OSError,KeyboardInterrupt):
        print('No interactive confirmation available. No changes.',file=sys.stderr)
        return False

def apply(domain,profiles,crawlers,expected=None):
    plan=preflight(domain,profiles,crawlers)
    if expected is not None and plan!=expected: fail('Configuration changed after preview; run Server Guard again')
    _,targets,files=plan
    before={}
    for _,listener in targets:
        before[listener]=http_probe(domain,listener,'Mozilla/5.0','/')
        print('BEFORE',listener,before[listener])
    before_cpu=cpu()
    if preflight(domain,profiles,crawlers)!=plan: fail('Configuration changed during probes; no changes made')
    path=manifest(domain)
    atomic_new(path,json.dumps({'domain':domain,'expires_at':int(time.time())+TTL if TTL else 0,'backend':BACKEND,'files':[(p,decode(body)) for p,body in files]}).encode('ascii'),0o600)
    created=[]; reload_attempted=False
    try:
        for p,body in files:
            atomic_new(p,body); created.append((p,body))
        if BACKEND=='apache':
            _,_,docs=apache_snapshot(); loaded=set(p for p,_ in docs)
        else:
            dump=nginx_dump(); loaded=set(p for p,_ in sections(dump))
        if not all(p in loaded for p,_ in files): fail('Generated include not loaded by selected web server')
        reload_attempted=True
        if BACKEND=='apache': backend_reload(BACKEND)
        else: required(['systemctl','reload','nginx'])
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
    except (Exception, KeyboardInterrupt):
        rollback_files(created)
        if reload_attempted:
            backend_reload(BACKEND)
        os.unlink(path); print('Changes rolled back.',file=sys.stderr); raise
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
    while True:
        print('=== MONITOR UTC '+time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime())+' ===')
        cpu(); inspect(domain)
        if expire: expire_managed()
        sys.stdout.flush(); time.sleep(interval)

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
    panels=[('VestaCP','/usr/local/vesta'),('HestiaCP','/usr/local/hestia'),('ISPmanager','/usr/local/mgr5'),('FastPanel','/usr/local/fastpanel2'),('aaPanel','/www/server/panel')]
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
    print('For Apache-only servers use --backend apache --policy block --domain DOMAIN and a dedicated IncludeOptional SITE/*.conf; unknown layouts are report-only.')
    print('Apache mod_ratelimit controls bandwidth, not request frequency.')
    print('Cloudflare: rules use UA/PHP matching, not CF-Connecting-IP. No real_ip trust settings are modified.')

def main():
    global BACKEND,POLICY,RATE,ALLOW,TTL,EXTRA_INCLUDE,EXTRA_LOG,VERIFY_DNS,CF_CHECK,EXTERNAL_EXPIRY
    parser=argparse.ArgumentParser(description='Server Guard '+VERSION+' — bounded local HTTP flood mitigation')
    parser.add_argument('--version',action='version',version=VERSION)
    parser.add_argument('--domain',help='Limit inspection to one exact vhost')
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
    parser.add_argument('--rate',type=int,help='Shared matched-profile requests per second (1-100)')
    parser.add_argument('--allow',action='append',default=[],help='Explicit IP/CIDR exemption (repeatable)')
    parser.add_argument('--verify-search',action='store_true',help='Bounded reverse and forward DNS checks for logged Google/Yandex claims')
    parser.add_argument('--include',help='Exact absolute existing unique server-level wildcard include')
    parser.add_argument('--log',help='Explicit access-log path, requires --domain')
    args=parser.parse_args()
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
    print('SERVER GUARD',VERSION,'mode='+('rollback' if args.rollback else 'expire' if args.expire_only else 'monitor' if args.monitor else 'dry-run' if args.dry_run else 'auto-approved' if args.yes else 'interactive'))
    if args.rollback:
        lock=state_setup(); rollback(args.rollback.lower()); os.close(lock); return
    if args.expire_only: expire_managed(); return
    if args.monitor: monitor(domain,args.interval,args.expire); return
    if BACKEND=='auto': BACKEND=detect_backend()
    if args.policy is None: POLICY='block' if BACKEND=='apache' else 'rate'
    if args.rate is not None and POLICY!='rate': parser.error('--rate is only supported by Nginx')
    print('BACKEND',BACKEND,'POLICY',POLICY)
    print_platform()
    candidates=inspect(domain)
    if not candidates and not args.block_crawlers: print('No matching suspicious pattern in the bounded recent sample. No changes.'); cpu(); return
    result=candidates[0][1] if candidates else {'domain':domain,'selected':[],'crawlers':[]}
    crawlers=KNOWN_CRAWLERS if args.block_crawlers else [g['name'] for g in result['crawlers']]
    if args.rate is None: RATE=adaptive_rate(result)
    plan=None
    try: plan=preflight(result['domain'],result['selected'],crawlers)
    except (GuardError,OSError,IOError) as e:
        show_plan(result,crawlers,None)
        print('Cannot apply safely:',e,'No changes.'); integration_hint(); return
    show_plan(result,crawlers,plan)
    if args.dry_run or os.geteuid()!=0:
        print('PLAN ONLY; no changes.' if args.dry_run else 'Root required to apply; no changes.'); return
    if not args.yes and not confirm(): print('DECLINED; no configuration changed.'); return
    lock=state_setup()
    try: apply(result['domain'],result['selected'],crawlers,expected=plan)
    finally: os.close(lock)
if __name__=='__main__':
    try: main()
    except (GuardError,OSError,IOError,KeyboardInterrupt) as e: print('ERROR:',e,file=sys.stderr); sys.exit(1)
PY

WP_DYNAMIC = re.compile(WP_PATTERN,re.I)

def is_dynamic(raw,method):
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
def read_bytes(p):
    with open(p, 'rb') as f: return f.read()
def command(args, seconds=15):
    try:
        p = subprocess.Popen(['timeout', '-k', '2s', str(seconds)+'s']+args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate()
        return p.returncode, decode(out), decode(err)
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

def sample_file(path):
    with open(path,'rb') as f:
        f.seek(0,2); size=f.tell(); start=max(0,size-MAX_BYTES); f.seek(start)
        if start: f.readline(MAX_BYTES)
        return decode(f.read(MAX_BYTES)).splitlines()[-MAX_LINES:]

def analyze(lines, now):
    total=0; dynamic=0; rejected=0; groups={}; named={}; codes=collections.Counter(); routes=collections.Counter(); cache={}; search_ips=collections.Counter(); hot_ips=collections.Counter(); methods=collections.Counter()
    for line in lines:
        m=LOG.match(line)
        if not m: continue
        ip, stamp, method, raw, code, ua=m.groups()
        if stamp not in cache: cache[stamp]=timestamp(stamp)
        ts=cache[stamp]
        if ts is None or ts<now-WINDOW or ts>now+5: continue
        total+=1; codes[code]+=1; methods[method]+=1
        if SEARCH_CLAIM.search(ua):
            provider='google' if re.search('googlebot',ua,re.I) else 'yandex' if re.search('yandex',ua,re.I) else 'other'
            if provider!='other': search_ips[(provider,ip)]+=1
        path=raw.split('?',1)[0]
        dyn=bool(DYNAMIC.search(path))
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
        if CRAWLER.search(ua) or not UA.match(ua): continue
        if ua not in groups: groups[ua]={'n':0,'ips':set(),'dyn':0,'minutes':collections.Counter(),'routes':collections.Counter()}
        g=groups[ua]; g['n']+=1; g['ips'].add(ip)
        if dyn and method in ('GET','HEAD'):
            g['dyn']+=1; g['minutes'][ts//60]+=1
            if ROUTE.match(path): g['routes'][path]+=1
            if ROUTE.match(path): routes[path]+=1
    selected=[]
    for ua,g in groups.items():
        peak=max(g['minutes'].values() or [0]) if g['minutes'] else 0
        if (g['n']>=120 and len(g['ips'])>=60 and len(g['ips'])*2>=g['n'] and g['dyn']*10>=g['n']*9 and peak>=60 and g['n']*10>=total and g['routes']):
            selected.append({'ua':ua,'requests':g['n'],'ips':len(g['ips']),'dynamic':g['dyn'],'peak':peak,'route':g['routes'].most_common(1)[0][0]})
    selected.sort(key=lambda g:(-g['requests'],g['ua']))
    crawlers=[]
    for name,g in named.items():
        peak=max(g['minutes'].values()) if g['minutes'] else 0
        if g['n']>=120 and g['dyn']*2>=g['n'] and peak>=60 and g['n']*10>=total:
            crawlers.append({'name':name,'requests':g['n'],'dynamic':g['dyn'],'peak':peak})
    crawlers.sort(key=lambda g:(-g['requests'],g['name']))
    return {'total':total,'dynamic':dynamic,'rejected':rejected,'codes':dict(codes),'selected':selected[:12],'crawlers':crawlers,'search_ips':search_ips.most_common(SEARCH_LIMIT),'hot_ips':hot_ips.most_common(8),'methods':dict(methods)}

def discover_logs(domain, now):
    patterns=['/var/log/httpd/domains/*.log','/var/log/apache2/domains/*.log','/var/log/nginx/domains/*.log','/var/www/httpd-logs/*.access.log','/www/wwwlogs/*.log','/var/www/*/data/logs/*.access.log','/var/www/*/data/logs/*.log','/var/log/nginx/*.access.log','/var/log/nginx/*.log','/var/log/apache2/*.access.log','/var/log/httpd/*.access.log','/www/server/panel/vhost/logs/*.log','/var/log/fastpanel2/*.log']
    found=[]; seen=set()
    if EXTRA_LOG:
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
            if not valid_domain(d) or (domain and d.lower()!=domain): continue
            try:
                st=os.stat(p)
                if not stat.S_ISREG(st.st_mode) or st.st_mtime<now-WINDOW-60: continue
                if (st.st_dev,st.st_ino) in seen: continue
                seen.add((st.st_dev,st.st_ino)); found.append((st.st_mtime,d.lower(),p))
            except OSError: continue
    return sorted(found, reverse=True)[:MAX_FILES]

def inspect(domain):
    now=int(time.time()); best={}; dns_cache={}
    for _,d,p in discover_logs(domain,now):
        try: result=analyze(sample_file(p),now)
        except (OSError, IOError): print('Unreadable log:',p); continue
        result['domain']=d; result['log']=p
        score=sum(g['requests'] for g in result['selected'])+sum(g['requests'] for g in result['crawlers'])
        print('LOG %s requests=%d dynamic=%d already_rejected=%d suspicious=%d' % (p,result['total'],result['dynamic'],result['rejected'],score))
        for g in result['selected']:
            print('  PROFILE requests=%d unique_ips=%d peak/min=%d route=%s UA=%s' % (g['requests'],g['ips'],g['peak'],g['route'],g['ua']))
        for g in result['crawlers']:
            print('  CRAWLER name=%s requests=%d peak/min=%d'%(g['name'],g['requests'],g['peak']))
        if result['hot_ips']: print('  TOP_DYNAMIC_LOG_IPS (not a blocklist):',', '.join('%s=%d'%x for x in result['hot_ips']))
        print('  HTTP_STATUS',json.dumps(result['codes'],sort_keys=True),'METHODS',json.dumps(result['methods'],sort_keys=True))
        if VERIFY_DNS:
            for (provider,ip),n in result['search_ips']:
                key=(provider,ip)
                if key not in dns_cache and len(dns_cache)<SEARCH_LIMIT: dns_cache[key]=verify_search(provider,ip)
                print('SEARCH_DNS provider=%s ip=%s requests=%d status=%s (logged address only)'%(provider,ip,n,dns_cache.get(key,'not-checked-budget')))
        if score and (d not in best or score>best[d][0]): best[d]=(score,result)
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

def atomic_new(path, data, mode=0o644):
    parent=os.path.dirname(path); trusted_dir(parent)
    if os.path.lexists(path): fail('Will not overwrite '+path)
    fd,tmp=tempfile.mkstemp(prefix='.sg-stage-',dir=parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); f.write(data); f.flush(); os.fsync(f.fileno())
        os.link(tmp,path) # Atomic, fails if destination already exists.
    finally: os.unlink(tmp)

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

def target_includes(dump,domain):
    de=re.escape(domain); user=r'[A-Za-z0-9_-]+'
    allowed=re.compile(r'^/home/'+user+r'/conf/web/(?:(?:s?nginx\.'+de+r'\.conf\*?)|(?:'+de+r'/nginx(?:\.ssl)?\.conf_?\*))$')
    results=[]; patterns=[]; possible=[]
    for file,body in sections(dump):
        # If a file contains only included fragment directives, parse those as
        # well to find overlap. Unknown syntax causes conservative refusal.
        blocks,inc=nginx_server_blocks(body); patterns.extend(inc)
        possible.extend((file,b) for b in blocks)
    for file,direct in possible:
        names=[x[1:] for x in direct if x[0]=='server_name']
        if not any(domain in n for n in names): continue
        if len(names)!=1 or not set(names[0]).issubset({domain,'www.'+domain}): fail('Shared or ambiguous vhost: '+file)
        declared=[x[1] for x in direct if x[0]=='include' and len(x)==2]
        matches=[p for p in declared if (p.endswith('*') and allowed.match(p)) or (EXTRA_INCLUDE and p==EXTRA_INCLUDE) or (not EXTRA_INCLUDE and p.endswith('/*.conf') and domain in p.split('/'))]
        if len(matches)!=1: fail('No unique supported vhost include: '+file)
        pattern=matches[0]
        dest=pattern[:-6]+'server_guard.conf' if pattern.endswith('/*.conf') else pattern[:-1]+('server_guard' if pattern.endswith('_*') else '_server_guard')
        if not os.path.isabs(dest) or patterns.count(pattern)!=1: fail('Shared or relative include: '+pattern)
        if any(other!=pattern and fnmatch.fnmatchcase(dest,other) for other in patterns): fail('Overlapping include patterns for '+dest)
        listeners=[]
        for x in direct:
            if x[0]!='listen' or len(x)<2: continue
            if 'default_server' in x[2:] or 'default' in x[2:]: fail('Default vhost requires manual integration')
            m=re.match(r'^(?:(\d{1,3}(?:\.\d{1,3}){3}|\*):)?(80|443)$',x[1])
            if m:
                ip,port=m.groups(); listeners.append((ip if ip not in (None,'*','0.0.0.0') else '127.0.0.1',int(port)))
        if not listeners: fail('No supported IPv4 HTTP(S) listener: '+file)
        results.append((dest,listeners[0]))
    if not results: fail('No supported active vhost for '+domain)
    if len(set(p for p,_ in results))!=len(results): fail('Duplicate vhost destination')
    return results

def safe_regex(ua):
    if not UA.match(ua): fail('Unsafe UA profile')
    return ''.join('['+c+']' if c in '.()+ ' and c!=' ' else c for c in ua)

def config_files(domain, profiles, targets, crawlers=()):
    key=hashlib.sha256(domain.encode('ascii')).hexdigest()[:16]
    tag='sg_'+key; global_path=os.path.join(GLOBAL,'server-guard-'+key+'.conf')
    # Regex entries bypass map hash size issues on old Nginx.
    rows=['# Managed by Server Guard '+VERSION,'map $http_user_agent $'+tag+'_ua {','    default 0;']
    for g in profiles: rows.append('    "~^'+safe_regex(g['ua'])+'$" 1;')
    rows+=['}', 'map $uri $'+tag+'_php {','    default 0;','    "~*[.]php(/|$)" 1;','}', 'map "$'+tag+'_ua:$'+tag+'_php" $'+tag+'_block {','    default 0;','    "1:1" 1;','}']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['map $http_user_agent $'+tag+'_crawler {','    default 0;','    "~*(Googlebot|Yandex|Bingbot|DuckDuckBot)" 0;','    "~*(?<![A-Za-z0-9_-])('+ '|'.join(crawlers) +')(?![A-Za-z0-9_-])" 1;','}']
    rows+=['geo $remote_addr $'+tag+'_allow {','    default 0;']
    for ip in ALLOW: rows.append('    '+ip+' 1;')
    rows+=['}']
    rows+=['map "$'+tag+'_allow:$'+tag+'_block" $'+tag+'_deny {','    default 0;','    "0:1" 1;','}']
    if crawlers:
        rows+=['map "$'+tag+'_allow:$'+tag+'_crawler" $'+tag+'_named {','    default 0;','    "0:1" 1;','}']
    if POLICY=='rate':
        if crawlers:
            rows+=['map "$'+tag+'_deny:$'+tag+'_named" $'+tag+'_key {','    default "";','    "1:0" flood;','    "0:1" flood;','    "1:1" flood;','}']
        else:
            rows+=['map $'+tag+'_deny $'+tag+'_key {','    default "";','    1 flood;','}']
        rows+=['limit_req_zone $'+tag+'_key zone='+tag+'_zone:1m rate='+str(RATE)+'r/s;']
        snippet=['# Managed by Server Guard '+VERSION,'limit_req zone='+tag+'_zone burst='+str(max(2,RATE*2))+' nodelay;','limit_req_status 429;']
    else:
        snippet=['# Managed by Server Guard '+VERSION,'if ($'+tag+'_deny = 1) { return 403; }']
    if crawlers and POLICY=='block': snippet.append('if ($'+tag+'_named = 1) { return 403; }')
    files=[(global_path, ('\n'.join(rows)+'\n').encode('ascii'))]
    files.extend((p,('\n'.join(snippet)+'\n').encode('ascii')) for p,_ in targets)
    return files

def http_probe(domain, listener, ua, route):
    ip,port=listener; url=('https' if port==443 else 'http')+'://'+domain+route
    rc,out,_=command(['curl','-q','--noproxy','*','-ksS','--connect-timeout','4','--max-time','12','-o','/dev/null','-w','%{http_code} %{time_total}','--resolve','%s:%d:%s'%(domain,port,ip),'-A',ua,url],15)
    return out.strip() if not rc and re.match(r'^\d{3} [0-9.]+$',out.strip()) else '000 timeout/error'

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
    fd=os.open(os.path.join(STATE,'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    return fd

def manifest(domain): return os.path.join(STATE,domain+'.json')
def rollback_files(files):
    for p,data in reversed(files):
        if os.path.lexists(p):
            trusted_dir(os.path.dirname(p)); st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=data: fail('Changed file, refusing to remove: '+p)
            os.unlink(p)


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
                if match:
                    ip,port=match.groups(); listeners.append((ip if ip not in ('*','0.0.0.0') else '127.0.0.1',int(port)))
            if len(listeners)!=1: fail('Apache adapter requires one explicit IPv4 HTTP(S) listener per vhost')
            targets.append((dest,listeners[0],pattern))
    if not targets: fail('No supported Apache vhost with dedicated include')
    for dest,_,pattern in targets:
        if all_patterns.count(pattern)!=1 or any(x!=pattern and fnmatch.fnmatchcase(dest,x) for x in all_patterns): fail('Shared or overlapping Apache include')
    if len(set(p for p,_,_ in targets))!=len(targets): fail('Duplicate Apache snippet')
    rows=['# Managed by Server Guard '+VERSION,'RewriteEngine On']
    for g in profiles:
        rows+=['RewriteCond %{HTTP_USER_AGENT} "^'+safe_regex(g['ua'])+'$"','RewriteCond %{REQUEST_URI} "[.]php(/|$)" [NC]','RewriteRule ^ - [F,L]']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['RewriteCond %{HTTP_USER_AGENT} !(Googlebot|Yandex|Bingbot|DuckDuckBot) [NC]','RewriteCond %{HTTP_USER_AGENT} "(?<![A-Za-z0-9_-])('+'|'.join(crawlers)+')(?![A-Za-z0-9_-])" [NC]','RewriteRule ^ - [F,L]']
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
    required(['systemctl','reload',svc])

def rollback(domain):
    path=manifest(domain)
    if not os.path.isfile(path): fail('No managed state for '+domain)
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe manifest')
    data=json.loads(decode(read_bytes(path)))
    if data.get('domain')!=domain: fail('Manifest domain mismatch')
    backend=data.get('backend','nginx')
    if backend not in ('nginx','apache'): fail('Invalid manifest backend')
    files=[(p,body.encode('ascii')) for p,body in data['files']]
    # Preflight all managed files before removing any.
    for p,body in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p):
            st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=body: fail('Changed file: '+p)
    existing=[(p,body) for p,body in files if os.path.exists(p)]
    try:
        rollback_files(files); backend_reload(backend)
    except Exception:
        for p,body in existing:
            if not os.path.lexists(p): atomic_new(p,body)
        try: backend_reload(backend)
        except (GuardError,OSError): print('WARNING: reload after restore failed; inspect manually.',file=sys.stderr)
        print('Rollback failed; original managed files restored where possible.',file=sys.stderr); raise
    os.unlink(path); print('ROLLED BACK',domain)

def preflight(domain,profiles,crawlers):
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
    dump=nginx_dump()
    if POLICY=='rate' and re.search(r'(?m)(?:^|[;{}])\s*limit_req(?:\s|_status\s|_dry_run\s)',dump):
        fail('Existing limit_req policy detected; refusing to override inheritance. Use explicit --policy block or integrate manually.')
    if ALLOW and re.search(r'(?im)(?:^|[;{}])\s*(?:real_ip_header|set_real_ip_from|real_ip_recursive)\s+',dump):
        fail('IP allowlist with a configured proxy chain requires manual trust review; no automatic changes')
    targets=target_includes(dump,domain); files=config_files(domain,profiles,targets,crawlers)
    for p,_ in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p): fail('Already exists: '+p+'; use --rollback first if managed')
    path=manifest(domain)
    if os.path.lexists(path): fail('Existing transaction: '+path+'; use --rollback first')
    return (digest(dump.encode('utf-8')),targets,files)

def estimate(result,crawlers):
    total=result.get('total',0); dynamic=result.get('dynamic',0)
    profiles=sum(g['dynamic'] for g in result['selected'])
    named=[g for g in result['crawlers'] if g['name'] in crawlers]
    matched=profiles+sum(g['requests'] for g in named)
    matched_dynamic=profiles+sum(g['dynamic'] for g in named)
    return (matched,total,matched_dynamic,dynamic)

def show_plan(result,crawlers,plan):
    print('\n=== PROPOSED CHANGES (nothing applied yet) ===')
    print('TARGET',result['domain'],'profiles='+str(len(result['selected'])),'crawlers='+','.join(crawlers))
    print('Source log:',result.get('log','none; explicitly requested crawler policy'))
    matched,total,matched_dynamic,dynamic=estimate(result,crawlers)
    if total: print('ESTIMATE sampled requests matching proposed protection: at least %d/%d (%.1f%%)'%(matched,total,100.0*matched/total))
    else: print('ESTIMATE no traffic sample available')
    if dynamic: print('ESTIMATE sampled dynamic PHP requests matching protection: at least %d/%d (%.1f%%)'%(matched_dynamic,dynamic,100.0*matched_dynamic/dynamic))
    print('This is sample coverage, not a CPU or latency forecast. Actual backend savings depend on traffic and request cost.')
    print('Current server load (short snapshot):'); cpu()
    if plan is not None:
        _,targets,files=plan
        for path,body in files:
            print('CREATE (no overwrite):',path); print(decode(body).rstrip())
        print('Origin probes:',', '.join('%s:%d'%listener for _,listener in targets))
    print('State file:',manifest(result['domain']))
    print('Actions after approval: verify configuration again, create managed files, test and reload '+BACKEND+', probe responses, compare CPU, rollback on failed checks.')
    print('POLICY:',POLICY,'shared matched-profile rate='+str(RATE)+'r/s' if POLICY=='rate' else 'HTTP 403','allowlist='+','.join(ALLOW),'ttl='+str(TTL)+'s')
    if TTL: print('Expiry: timer checked before apply; with --external-expiry operator must run --monitor --expire or --expire-only. Rules remain until cleanup succeeds.')
    print('Scope: one vhost; browser signatures only on PHP routes; selected named crawlers on that vhost. Rollback: --rollback '+result['domain'])
    if POLICY=='rate': print('Coverage estimates matched traffic, not rejected traffic; burst allowance and timing affect the result.')
    if ALLOW: print('Allowlist exclusions are not subtracted from sample coverage.')
    print('Risk: User-Agent can be spoofed; legitimate visitors may match. No firewall, SSH, SWAP, DNS or database configuration changes.')

def confirm():
    # Python source arrives via stdin in the shell heredoc. Never read approval
    # from stdin (curl pipe or redirected data); use the controlling terminal.
    try:
        with open('/dev/tty','r') as tty:
            print('Apply the proposed changes? [y/N]: ',end='',file=sys.stderr)
            sys.stderr.flush()
            return tty.readline().strip().lower() in ('y','yes')
    except (IOError,OSError,KeyboardInterrupt):
        print('No interactive confirmation available. No changes.',file=sys.stderr)
        return False

def apply(domain,profiles,crawlers,expected=None):
    plan=preflight(domain,profiles,crawlers)
    if expected is not None and plan!=expected: fail('Configuration changed after preview; run Server Guard again')
    _,targets,files=plan
    before={}
    for _,listener in targets:
        before[listener]=http_probe(domain,listener,'Mozilla/5.0','/')
        print('BEFORE',listener,before[listener])
    before_cpu=cpu()
    if preflight(domain,profiles,crawlers)!=plan: fail('Configuration changed during probes; no changes made')
    path=manifest(domain)
    atomic_new(path,json.dumps({'domain':domain,'expires_at':int(time.time())+TTL if TTL else 0,'backend':BACKEND,'files':[(p,decode(body)) for p,body in files]}).encode('ascii'),0o600)
    created=[]; reload_attempted=False
    try:
        for p,body in files:
            atomic_new(p,body); created.append((p,body))
        if BACKEND=='apache':
            _,_,docs=apache_snapshot(); loaded=set(p for p,_ in docs)
        else:
            dump=nginx_dump(); loaded=set(p for p,_ in sections(dump))
        if not all(p in loaded for p,_ in files): fail('Generated include not loaded by selected web server')
        reload_attempted=True
        if BACKEND=='apache': backend_reload(BACKEND)
        else: required(['systemctl','reload','nginx'])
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
    except (Exception, KeyboardInterrupt):
        rollback_files(created)
        if reload_attempted:
            backend_reload(BACKEND)
        os.unlink(path); print('Changes rolled back.',file=sys.stderr); raise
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
    while True:
        print('=== MONITOR UTC '+time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime())+' ===')
        cpu(); inspect(domain)
        if expire: expire_managed()
        sys.stdout.flush(); time.sleep(interval)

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
    panels=[('VestaCP','/usr/local/vesta'),('HestiaCP','/usr/local/hestia'),('ISPmanager','/usr/local/mgr5'),('FastPanel','/usr/local/fastpanel2'),('aaPanel','/www/server/panel')]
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
    print('For Apache-only servers use --backend apache --policy block --domain DOMAIN and a dedicated IncludeOptional SITE/*.conf; unknown layouts are report-only.')
    print('Apache mod_ratelimit controls bandwidth, not request frequency.')
    print('Cloudflare: rules use UA/PHP matching, not CF-Connecting-IP. No real_ip trust settings are modified.')

def main():
    global BACKEND,POLICY,RATE,ALLOW,TTL,EXTRA_INCLUDE,EXTRA_LOG,VERIFY_DNS,CF_CHECK,EXTERNAL_EXPIRY
    parser=argparse.ArgumentParser(description='Server Guard '+VERSION+' — bounded local HTTP flood mitigation')
    parser.add_argument('--version',action='version',version=VERSION)
    parser.add_argument('--domain',help='Limit inspection to one exact vhost')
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
    parser.add_argument('--rate',type=int,help='Shared matched-profile requests per second (1-100)')
    parser.add_argument('--allow',action='append',default=[],help='Explicit IP/CIDR exemption (repeatable)')
    parser.add_argument('--verify-search',action='store_true',help='Bounded reverse and forward DNS checks for logged Google/Yandex claims')
    parser.add_argument('--include',help='Exact absolute existing unique server-level wildcard include')
    parser.add_argument('--log',help='Explicit access-log path, requires --domain')
    args=parser.parse_args()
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
    print('SERVER GUARD',VERSION,'mode='+('rollback' if args.rollback else 'expire' if args.expire_only else 'monitor' if args.monitor else 'dry-run' if args.dry_run else 'auto-approved' if args.yes else 'interactive'))
    if args.rollback:
        lock=state_setup(); rollback(args.rollback.lower()); os.close(lock); return
    if args.expire_only: expire_managed(); return
    if args.monitor: monitor(domain,args.interval,args.expire); return
    if BACKEND=='auto': BACKEND=detect_backend()
    if args.policy is None: POLICY='block' if BACKEND=='apache' else 'rate'
    if args.rate is not None and POLICY!='rate': parser.error('--rate is only supported by Nginx')
    print('BACKEND',BACKEND,'POLICY',POLICY)
    print_platform()
    candidates=inspect(domain)
    if not candidates and not args.block_crawlers: print('No matching suspicious pattern in the bounded recent sample. No changes.'); cpu(); return
    result=candidates[0][1] if candidates else {'domain':domain,'selected':[],'crawlers':[]}
    crawlers=KNOWN_CRAWLERS if args.block_crawlers else [g['name'] for g in result['crawlers']]
    if args.rate is None: RATE=adaptive_rate(result)
    plan=None
    try: plan=preflight(result['domain'],result['selected'],crawlers)
    except (GuardError,OSError,IOError) as e:
        show_plan(result,crawlers,None)
        print('Cannot apply safely:',e,'No changes.'); integration_hint(); return
    show_plan(result,crawlers,plan)
    if args.dry_run or os.geteuid()!=0:
        print('PLAN ONLY; no changes.' if args.dry_run else 'Root required to apply; no changes.'); return
    if not args.yes and not confirm(): print('DECLINED; no configuration changed.'); return
    lock=state_setup()
    try: apply(result['domain'],result['selected'],crawlers,expected=plan)
    finally: os.close(lock)
if __name__=='__main__':
    try: main()
    except (GuardError,OSError,IOError,KeyboardInterrupt) as e: print('ERROR:',e,file=sys.stderr); sys.exit(1)
PY
+tag+'_ua:
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['map $http_user_agent $'+tag+'_crawler {','    default 0;','    "~*(Googlebot|Yandex|Bingbot|DuckDuckBot)" 0;','    "~*(?<![A-Za-z0-9_-])('+ '|'.join(crawlers) +')(?![A-Za-z0-9_-])" 1;','}']
    rows+=['geo $remote_addr $'+tag+'_allow {','    default 0;']
    for ip in ALLOW: rows.append('    '+ip+' 1;')
    rows+=['}']
    rows+=['map "$'+tag+'_allow:$'+tag+'_block" $'+tag+'_deny {','    default 0;','    "0:1" 1;','}']
    if crawlers:
        rows+=['map "$'+tag+'_allow:$'+tag+'_crawler" $'+tag+'_named {','    default 0;','    "0:1" 1;','}']
    if POLICY=='rate':
        if crawlers:
            rows+=['map "$'+tag+'_deny:$'+tag+'_named" $'+tag+'_key {','    default "";','    "1:0" flood;','    "0:1" flood;','    "1:1" flood;','}']
        else:
            rows+=['map $'+tag+'_deny $'+tag+'_key {','    default "";','    1 flood;','}']
        rows+=['limit_req_zone $'+tag+'_key zone='+tag+'_zone:1m rate='+str(RATE)+'r/s;']
        snippet=['# Managed by Server Guard '+VERSION,'limit_req zone='+tag+'_zone burst='+str(max(2,RATE*2))+' nodelay;','limit_req_status 429;']
    else:
        snippet=['# Managed by Server Guard '+VERSION,'if ($'+tag+'_deny = 1) { return 403; }']
    if crawlers and POLICY=='block': snippet.append('if ($'+tag+'_named = 1) { return 403; }')
    files=[(global_path, ('\n'.join(rows)+'\n').encode('ascii'))]
    files.extend((p,('\n'.join(snippet)+'\n').encode('ascii')) for p,_ in targets)
    return files

def http_probe(domain, listener, ua, route):
    ip,port=listener; url=('https' if port==443 else 'http')+'://'+domain+route
    rc,out,_=command(['curl','-q','--noproxy','*','-ksS','--connect-timeout','4','--max-time','12','-o','/dev/null','-w','%{http_code} %{time_total}','--resolve','%s:%d:%s'%(domain,port,ip),'-A',ua,url],15)
    return out.strip() if not rc and re.match(r'^\d{3} [0-9.]+$',out.strip()) else '000 timeout/error'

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
    fd=os.open(os.path.join(STATE,'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    return fd

def manifest(domain): return os.path.join(STATE,domain+'.json')
def rollback_files(files):
    for p,data in reversed(files):
        if os.path.lexists(p):
            trusted_dir(os.path.dirname(p)); st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=data: fail('Changed file, refusing to remove: '+p)
            os.unlink(p)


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
                if match:
                    ip,port=match.groups(); listeners.append((ip if ip not in ('*','0.0.0.0') else '127.0.0.1',int(port)))
            if len(listeners)!=1: fail('Apache adapter requires one explicit IPv4 HTTP(S) listener per vhost')
            targets.append((dest,listeners[0],pattern))
    if not targets: fail('No supported Apache vhost with dedicated include')
    for dest,_,pattern in targets:
        if all_patterns.count(pattern)!=1 or any(x!=pattern and fnmatch.fnmatchcase(dest,x) for x in all_patterns): fail('Shared or overlapping Apache include')
    if len(set(p for p,_,_ in targets))!=len(targets): fail('Duplicate Apache snippet')
    rows=['# Managed by Server Guard '+VERSION,'RewriteEngine On']
    for g in profiles:
        rows+=['RewriteCond %{HTTP_USER_AGENT} "^'+safe_regex(g['ua'])+'$"','RewriteCond %{REQUEST_URI} "[.]php(/|$)" [NC]','RewriteRule ^ - [F,L]']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['RewriteCond %{HTTP_USER_AGENT} !(Googlebot|Yandex|Bingbot|DuckDuckBot) [NC]','RewriteCond %{HTTP_USER_AGENT} "(?<![A-Za-z0-9_-])('+'|'.join(crawlers)+')(?![A-Za-z0-9_-])" [NC]','RewriteRule ^ - [F,L]']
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
    required(['systemctl','reload',svc])

def rollback(domain):
    path=manifest(domain)
    if not os.path.isfile(path): fail('No managed state for '+domain)
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe manifest')
    data=json.loads(decode(read_bytes(path)))
    if data.get('domain')!=domain: fail('Manifest domain mismatch')
    backend=data.get('backend','nginx')
    if backend not in ('nginx','apache'): fail('Invalid manifest backend')
    files=[(p,body.encode('ascii')) for p,body in data['files']]
    # Preflight all managed files before removing any.
    for p,body in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p):
            st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=body: fail('Changed file: '+p)
    existing=[(p,body) for p,body in files if os.path.exists(p)]
    try:
        rollback_files(files); backend_reload(backend)
    except Exception:
        for p,body in existing:
            if not os.path.lexists(p): atomic_new(p,body)
        try: backend_reload(backend)
        except (GuardError,OSError): print('WARNING: reload after restore failed; inspect manually.',file=sys.stderr)
        print('Rollback failed; original managed files restored where possible.',file=sys.stderr); raise
    os.unlink(path); print('ROLLED BACK',domain)

def preflight(domain,profiles,crawlers):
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
    dump=nginx_dump()
    if POLICY=='rate' and re.search(r'(?m)(?:^|[;{}])\s*limit_req(?:\s|_status\s|_dry_run\s)',dump):
        fail('Existing limit_req policy detected; refusing to override inheritance. Use explicit --policy block or integrate manually.')
    if ALLOW and re.search(r'(?im)(?:^|[;{}])\s*(?:real_ip_header|set_real_ip_from|real_ip_recursive)\s+',dump):
        fail('IP allowlist with a configured proxy chain requires manual trust review; no automatic changes')
    targets=target_includes(dump,domain); files=config_files(domain,profiles,targets,crawlers)
    for p,_ in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p): fail('Already exists: '+p+'; use --rollback first if managed')
    path=manifest(domain)
    if os.path.lexists(path): fail('Existing transaction: '+path+'; use --rollback first')
    return (digest(dump.encode('utf-8')),targets,files)

def estimate(result,crawlers):
    total=result.get('total',0); dynamic=result.get('dynamic',0)
    profiles=sum(g['dynamic'] for g in result['selected'])
    named=[g for g in result['crawlers'] if g['name'] in crawlers]
    matched=profiles+sum(g['requests'] for g in named)
    matched_dynamic=profiles+sum(g['dynamic'] for g in named)
    return (matched,total,matched_dynamic,dynamic)

def show_plan(result,crawlers,plan):
    print('\n=== PROPOSED CHANGES (nothing applied yet) ===')
    print('TARGET',result['domain'],'profiles='+str(len(result['selected'])),'crawlers='+','.join(crawlers))
    print('Source log:',result.get('log','none; explicitly requested crawler policy'))
    matched,total,matched_dynamic,dynamic=estimate(result,crawlers)
    if total: print('ESTIMATE sampled requests matching proposed protection: at least %d/%d (%.1f%%)'%(matched,total,100.0*matched/total))
    else: print('ESTIMATE no traffic sample available')
    if dynamic: print('ESTIMATE sampled dynamic PHP requests matching protection: at least %d/%d (%.1f%%)'%(matched_dynamic,dynamic,100.0*matched_dynamic/dynamic))
    print('This is sample coverage, not a CPU or latency forecast. Actual backend savings depend on traffic and request cost.')
    print('Current server load (short snapshot):'); cpu()
    if plan is not None:
        _,targets,files=plan
        for path,body in files:
            print('CREATE (no overwrite):',path); print(decode(body).rstrip())
        print('Origin probes:',', '.join('%s:%d'%listener for _,listener in targets))
    print('State file:',manifest(result['domain']))
    print('Actions after approval: verify configuration again, create managed files, test and reload '+BACKEND+', probe responses, compare CPU, rollback on failed checks.')
    print('POLICY:',POLICY,'shared matched-profile rate='+str(RATE)+'r/s' if POLICY=='rate' else 'HTTP 403','allowlist='+','.join(ALLOW),'ttl='+str(TTL)+'s')
    if TTL: print('Expiry: timer checked before apply; with --external-expiry operator must run --monitor --expire or --expire-only. Rules remain until cleanup succeeds.')
    print('Scope: one vhost; browser signatures only on PHP routes; selected named crawlers on that vhost. Rollback: --rollback '+result['domain'])
    if POLICY=='rate': print('Coverage estimates matched traffic, not rejected traffic; burst allowance and timing affect the result.')
    if ALLOW: print('Allowlist exclusions are not subtracted from sample coverage.')
    print('Risk: User-Agent can be spoofed; legitimate visitors may match. No firewall, SSH, SWAP, DNS or database configuration changes.')

def confirm():
    # Python source arrives via stdin in the shell heredoc. Never read approval
    # from stdin (curl pipe or redirected data); use the controlling terminal.
    try:
        with open('/dev/tty','r') as tty:
            print('Apply the proposed changes? [y/N]: ',end='',file=sys.stderr)
            sys.stderr.flush()
            return tty.readline().strip().lower() in ('y','yes')
    except (IOError,OSError,KeyboardInterrupt):
        print('No interactive confirmation available. No changes.',file=sys.stderr)
        return False

def apply(domain,profiles,crawlers,expected=None):
    plan=preflight(domain,profiles,crawlers)
    if expected is not None and plan!=expected: fail('Configuration changed after preview; run Server Guard again')
    _,targets,files=plan
    before={}
    for _,listener in targets:
        before[listener]=http_probe(domain,listener,'Mozilla/5.0','/')
        print('BEFORE',listener,before[listener])
    before_cpu=cpu()
    if preflight(domain,profiles,crawlers)!=plan: fail('Configuration changed during probes; no changes made')
    path=manifest(domain)
    atomic_new(path,json.dumps({'domain':domain,'expires_at':int(time.time())+TTL if TTL else 0,'backend':BACKEND,'files':[(p,decode(body)) for p,body in files]}).encode('ascii'),0o600)
    created=[]; reload_attempted=False
    try:
        for p,body in files:
            atomic_new(p,body); created.append((p,body))
        if BACKEND=='apache':
            _,_,docs=apache_snapshot(); loaded=set(p for p,_ in docs)
        else:
            dump=nginx_dump(); loaded=set(p for p,_ in sections(dump))
        if not all(p in loaded for p,_ in files): fail('Generated include not loaded by selected web server')
        reload_attempted=True
        if BACKEND=='apache': backend_reload(BACKEND)
        else: required(['systemctl','reload','nginx'])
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
    except (Exception, KeyboardInterrupt):
        rollback_files(created)
        if reload_attempted:
            backend_reload(BACKEND)
        os.unlink(path); print('Changes rolled back.',file=sys.stderr); raise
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
    while True:
        print('=== MONITOR UTC '+time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime())+' ===')
        cpu(); inspect(domain)
        if expire: expire_managed()
        sys.stdout.flush(); time.sleep(interval)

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
    panels=[('VestaCP','/usr/local/vesta'),('HestiaCP','/usr/local/hestia'),('ISPmanager','/usr/local/mgr5'),('FastPanel','/usr/local/fastpanel2'),('aaPanel','/www/server/panel')]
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
    print('For Apache-only servers use --backend apache --policy block --domain DOMAIN and a dedicated IncludeOptional SITE/*.conf; unknown layouts are report-only.')
    print('Apache mod_ratelimit controls bandwidth, not request frequency.')
    print('Cloudflare: rules use UA/PHP matching, not CF-Connecting-IP. No real_ip trust settings are modified.')

def main():
    global BACKEND,POLICY,RATE,ALLOW,TTL,EXTRA_INCLUDE,EXTRA_LOG,VERIFY_DNS,CF_CHECK,EXTERNAL_EXPIRY
    parser=argparse.ArgumentParser(description='Server Guard '+VERSION+' — bounded local HTTP flood mitigation')
    parser.add_argument('--version',action='version',version=VERSION)
    parser.add_argument('--domain',help='Limit inspection to one exact vhost')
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
    parser.add_argument('--rate',type=int,help='Shared matched-profile requests per second (1-100)')
    parser.add_argument('--allow',action='append',default=[],help='Explicit IP/CIDR exemption (repeatable)')
    parser.add_argument('--verify-search',action='store_true',help='Bounded reverse and forward DNS checks for logged Google/Yandex claims')
    parser.add_argument('--include',help='Exact absolute existing unique server-level wildcard include')
    parser.add_argument('--log',help='Explicit access-log path, requires --domain')
    args=parser.parse_args()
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
    print('SERVER GUARD',VERSION,'mode='+('rollback' if args.rollback else 'expire' if args.expire_only else 'monitor' if args.monitor else 'dry-run' if args.dry_run else 'auto-approved' if args.yes else 'interactive'))
    if args.rollback:
        lock=state_setup(); rollback(args.rollback.lower()); os.close(lock); return
    if args.expire_only: expire_managed(); return
    if args.monitor: monitor(domain,args.interval,args.expire); return
    if BACKEND=='auto': BACKEND=detect_backend()
    if args.policy is None: POLICY='block' if BACKEND=='apache' else 'rate'
    if args.rate is not None and POLICY!='rate': parser.error('--rate is only supported by Nginx')
    print('BACKEND',BACKEND,'POLICY',POLICY)
    print_platform()
    candidates=inspect(domain)
    if not candidates and not args.block_crawlers: print('No matching suspicious pattern in the bounded recent sample. No changes.'); cpu(); return
    result=candidates[0][1] if candidates else {'domain':domain,'selected':[],'crawlers':[]}
    crawlers=KNOWN_CRAWLERS if args.block_crawlers else [g['name'] for g in result['crawlers']]
    if args.rate is None: RATE=adaptive_rate(result)
    plan=None
    try: plan=preflight(result['domain'],result['selected'],crawlers)
    except (GuardError,OSError,IOError) as e:
        show_plan(result,crawlers,None)
        print('Cannot apply safely:',e,'No changes.'); integration_hint(); return
    show_plan(result,crawlers,plan)
    if args.dry_run or os.geteuid()!=0:
        print('PLAN ONLY; no changes.' if args.dry_run else 'Root required to apply; no changes.'); return
    if not args.yes and not confirm(): print('DECLINED; no configuration changed.'); return
    lock=state_setup()
    try: apply(result['domain'],result['selected'],crawlers,expected=plan)
    finally: os.close(lock)
if __name__=='__main__':
    try: main()
    except (GuardError,OSError,IOError,KeyboardInterrupt) as e: print('ERROR:',e,file=sys.stderr); sys.exit(1)
PY

WP_DYNAMIC = re.compile(WP_PATTERN,re.I)

def is_dynamic(raw,method):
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
def read_bytes(p):
    with open(p, 'rb') as f: return f.read()
def command(args, seconds=15):
    try:
        p = subprocess.Popen(['timeout', '-k', '2s', str(seconds)+'s']+args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate()
        return p.returncode, decode(out), decode(err)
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

def sample_file(path):
    with open(path,'rb') as f:
        f.seek(0,2); size=f.tell(); start=max(0,size-MAX_BYTES); f.seek(start)
        if start: f.readline(MAX_BYTES)
        return decode(f.read(MAX_BYTES)).splitlines()[-MAX_LINES:]

def analyze(lines, now):
    total=0; dynamic=0; rejected=0; groups={}; named={}; codes=collections.Counter(); routes=collections.Counter(); cache={}; search_ips=collections.Counter(); hot_ips=collections.Counter(); methods=collections.Counter()
    for line in lines:
        m=LOG.match(line)
        if not m: continue
        ip, stamp, method, raw, code, ua=m.groups()
        if stamp not in cache: cache[stamp]=timestamp(stamp)
        ts=cache[stamp]
        if ts is None or ts<now-WINDOW or ts>now+5: continue
        total+=1; codes[code]+=1; methods[method]+=1
        if SEARCH_CLAIM.search(ua):
            provider='google' if re.search('googlebot',ua,re.I) else 'yandex' if re.search('yandex',ua,re.I) else 'other'
            if provider!='other': search_ips[(provider,ip)]+=1
        path=raw.split('?',1)[0]
        dyn=bool(DYNAMIC.search(path))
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
        if CRAWLER.search(ua) or not UA.match(ua): continue
        if ua not in groups: groups[ua]={'n':0,'ips':set(),'dyn':0,'minutes':collections.Counter(),'routes':collections.Counter()}
        g=groups[ua]; g['n']+=1; g['ips'].add(ip)
        if dyn and method in ('GET','HEAD'):
            g['dyn']+=1; g['minutes'][ts//60]+=1
            if ROUTE.match(path): g['routes'][path]+=1
            if ROUTE.match(path): routes[path]+=1
    selected=[]
    for ua,g in groups.items():
        peak=max(g['minutes'].values() or [0]) if g['minutes'] else 0
        if (g['n']>=120 and len(g['ips'])>=60 and len(g['ips'])*2>=g['n'] and g['dyn']*10>=g['n']*9 and peak>=60 and g['n']*10>=total and g['routes']):
            selected.append({'ua':ua,'requests':g['n'],'ips':len(g['ips']),'dynamic':g['dyn'],'peak':peak,'route':g['routes'].most_common(1)[0][0]})
    selected.sort(key=lambda g:(-g['requests'],g['ua']))
    crawlers=[]
    for name,g in named.items():
        peak=max(g['minutes'].values()) if g['minutes'] else 0
        if g['n']>=120 and g['dyn']*2>=g['n'] and peak>=60 and g['n']*10>=total:
            crawlers.append({'name':name,'requests':g['n'],'dynamic':g['dyn'],'peak':peak})
    crawlers.sort(key=lambda g:(-g['requests'],g['name']))
    return {'total':total,'dynamic':dynamic,'rejected':rejected,'codes':dict(codes),'selected':selected[:12],'crawlers':crawlers,'search_ips':search_ips.most_common(SEARCH_LIMIT),'hot_ips':hot_ips.most_common(8),'methods':dict(methods)}

def discover_logs(domain, now):
    patterns=['/var/log/httpd/domains/*.log','/var/log/apache2/domains/*.log','/var/log/nginx/domains/*.log','/var/www/httpd-logs/*.access.log','/www/wwwlogs/*.log','/var/www/*/data/logs/*.access.log','/var/www/*/data/logs/*.log','/var/log/nginx/*.access.log','/var/log/nginx/*.log','/var/log/apache2/*.access.log','/var/log/httpd/*.access.log','/www/server/panel/vhost/logs/*.log','/var/log/fastpanel2/*.log']
    found=[]; seen=set()
    if EXTRA_LOG:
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
            if not valid_domain(d) or (domain and d.lower()!=domain): continue
            try:
                st=os.stat(p)
                if not stat.S_ISREG(st.st_mode) or st.st_mtime<now-WINDOW-60: continue
                if (st.st_dev,st.st_ino) in seen: continue
                seen.add((st.st_dev,st.st_ino)); found.append((st.st_mtime,d.lower(),p))
            except OSError: continue
    return sorted(found, reverse=True)[:MAX_FILES]

def inspect(domain):
    now=int(time.time()); best={}; dns_cache={}
    for _,d,p in discover_logs(domain,now):
        try: result=analyze(sample_file(p),now)
        except (OSError, IOError): print('Unreadable log:',p); continue
        result['domain']=d; result['log']=p
        score=sum(g['requests'] for g in result['selected'])+sum(g['requests'] for g in result['crawlers'])
        print('LOG %s requests=%d dynamic=%d already_rejected=%d suspicious=%d' % (p,result['total'],result['dynamic'],result['rejected'],score))
        for g in result['selected']:
            print('  PROFILE requests=%d unique_ips=%d peak/min=%d route=%s UA=%s' % (g['requests'],g['ips'],g['peak'],g['route'],g['ua']))
        for g in result['crawlers']:
            print('  CRAWLER name=%s requests=%d peak/min=%d'%(g['name'],g['requests'],g['peak']))
        if result['hot_ips']: print('  TOP_DYNAMIC_LOG_IPS (not a blocklist):',', '.join('%s=%d'%x for x in result['hot_ips']))
        print('  HTTP_STATUS',json.dumps(result['codes'],sort_keys=True),'METHODS',json.dumps(result['methods'],sort_keys=True))
        if VERIFY_DNS:
            for (provider,ip),n in result['search_ips']:
                key=(provider,ip)
                if key not in dns_cache and len(dns_cache)<SEARCH_LIMIT: dns_cache[key]=verify_search(provider,ip)
                print('SEARCH_DNS provider=%s ip=%s requests=%d status=%s (logged address only)'%(provider,ip,n,dns_cache.get(key,'not-checked-budget')))
        if score and (d not in best or score>best[d][0]): best[d]=(score,result)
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

def atomic_new(path, data, mode=0o644):
    parent=os.path.dirname(path); trusted_dir(parent)
    if os.path.lexists(path): fail('Will not overwrite '+path)
    fd,tmp=tempfile.mkstemp(prefix='.sg-stage-',dir=parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); f.write(data); f.flush(); os.fsync(f.fileno())
        os.link(tmp,path) # Atomic, fails if destination already exists.
    finally: os.unlink(tmp)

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

def target_includes(dump,domain):
    de=re.escape(domain); user=r'[A-Za-z0-9_-]+'
    allowed=re.compile(r'^/home/'+user+r'/conf/web/(?:(?:s?nginx\.'+de+r'\.conf\*?)|(?:'+de+r'/nginx(?:\.ssl)?\.conf_?\*))$')
    results=[]; patterns=[]; possible=[]
    for file,body in sections(dump):
        # If a file contains only included fragment directives, parse those as
        # well to find overlap. Unknown syntax causes conservative refusal.
        blocks,inc=nginx_server_blocks(body); patterns.extend(inc)
        possible.extend((file,b) for b in blocks)
    for file,direct in possible:
        names=[x[1:] for x in direct if x[0]=='server_name']
        if not any(domain in n for n in names): continue
        if len(names)!=1 or not set(names[0]).issubset({domain,'www.'+domain}): fail('Shared or ambiguous vhost: '+file)
        declared=[x[1] for x in direct if x[0]=='include' and len(x)==2]
        matches=[p for p in declared if (p.endswith('*') and allowed.match(p)) or (EXTRA_INCLUDE and p==EXTRA_INCLUDE) or (not EXTRA_INCLUDE and p.endswith('/*.conf') and domain in p.split('/'))]
        if len(matches)!=1: fail('No unique supported vhost include: '+file)
        pattern=matches[0]
        dest=pattern[:-6]+'server_guard.conf' if pattern.endswith('/*.conf') else pattern[:-1]+('server_guard' if pattern.endswith('_*') else '_server_guard')
        if not os.path.isabs(dest) or patterns.count(pattern)!=1: fail('Shared or relative include: '+pattern)
        if any(other!=pattern and fnmatch.fnmatchcase(dest,other) for other in patterns): fail('Overlapping include patterns for '+dest)
        listeners=[]
        for x in direct:
            if x[0]!='listen' or len(x)<2: continue
            if 'default_server' in x[2:] or 'default' in x[2:]: fail('Default vhost requires manual integration')
            m=re.match(r'^(?:(\d{1,3}(?:\.\d{1,3}){3}|\*):)?(80|443)$',x[1])
            if m:
                ip,port=m.groups(); listeners.append((ip if ip not in (None,'*','0.0.0.0') else '127.0.0.1',int(port)))
        if not listeners: fail('No supported IPv4 HTTP(S) listener: '+file)
        results.append((dest,listeners[0]))
    if not results: fail('No supported active vhost for '+domain)
    if len(set(p for p,_ in results))!=len(results): fail('Duplicate vhost destination')
    return results

def safe_regex(ua):
    if not UA.match(ua): fail('Unsafe UA profile')
    return ''.join('['+c+']' if c in '.()+ ' and c!=' ' else c for c in ua)

def config_files(domain, profiles, targets, crawlers=()):
    key=hashlib.sha256(domain.encode('ascii')).hexdigest()[:16]
    tag='sg_'+key; global_path=os.path.join(GLOBAL,'server-guard-'+key+'.conf')
    # Regex entries bypass map hash size issues on old Nginx.
    rows=['# Managed by Server Guard '+VERSION,'map $http_user_agent $'+tag+'_ua {','    default 0;']
    for g in profiles: rows.append('    "~^'+safe_regex(g['ua'])+'$" 1;')
    rows+=['}', 'map $uri $'+tag+'_php {','    default 0;','    "~*[.]php(/|$)" 1;','}', 'map "$'+tag+'_ua:$'+tag+'_php" $'+tag+'_block {','    default 0;','    "1:1" 1;','}']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['map $http_user_agent $'+tag+'_crawler {','    default 0;','    "~*(Googlebot|Yandex|Bingbot|DuckDuckBot)" 0;','    "~*(?<![A-Za-z0-9_-])('+ '|'.join(crawlers) +')(?![A-Za-z0-9_-])" 1;','}']
    rows+=['geo $remote_addr $'+tag+'_allow {','    default 0;']
    for ip in ALLOW: rows.append('    '+ip+' 1;')
    rows+=['}']
    rows+=['map "$'+tag+'_allow:$'+tag+'_block" $'+tag+'_deny {','    default 0;','    "0:1" 1;','}']
    if crawlers:
        rows+=['map "$'+tag+'_allow:$'+tag+'_crawler" $'+tag+'_named {','    default 0;','    "0:1" 1;','}']
    if POLICY=='rate':
        if crawlers:
            rows+=['map "$'+tag+'_deny:$'+tag+'_named" $'+tag+'_key {','    default "";','    "1:0" flood;','    "0:1" flood;','    "1:1" flood;','}']
        else:
            rows+=['map $'+tag+'_deny $'+tag+'_key {','    default "";','    1 flood;','}']
        rows+=['limit_req_zone $'+tag+'_key zone='+tag+'_zone:1m rate='+str(RATE)+'r/s;']
        snippet=['# Managed by Server Guard '+VERSION,'limit_req zone='+tag+'_zone burst='+str(max(2,RATE*2))+' nodelay;','limit_req_status 429;']
    else:
        snippet=['# Managed by Server Guard '+VERSION,'if ($'+tag+'_deny = 1) { return 403; }']
    if crawlers and POLICY=='block': snippet.append('if ($'+tag+'_named = 1) { return 403; }')
    files=[(global_path, ('\n'.join(rows)+'\n').encode('ascii'))]
    files.extend((p,('\n'.join(snippet)+'\n').encode('ascii')) for p,_ in targets)
    return files

def http_probe(domain, listener, ua, route):
    ip,port=listener; url=('https' if port==443 else 'http')+'://'+domain+route
    rc,out,_=command(['curl','-q','--noproxy','*','-ksS','--connect-timeout','4','--max-time','12','-o','/dev/null','-w','%{http_code} %{time_total}','--resolve','%s:%d:%s'%(domain,port,ip),'-A',ua,url],15)
    return out.strip() if not rc and re.match(r'^\d{3} [0-9.]+$',out.strip()) else '000 timeout/error'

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
    fd=os.open(os.path.join(STATE,'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    return fd

def manifest(domain): return os.path.join(STATE,domain+'.json')
def rollback_files(files):
    for p,data in reversed(files):
        if os.path.lexists(p):
            trusted_dir(os.path.dirname(p)); st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=data: fail('Changed file, refusing to remove: '+p)
            os.unlink(p)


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
                if match:
                    ip,port=match.groups(); listeners.append((ip if ip not in ('*','0.0.0.0') else '127.0.0.1',int(port)))
            if len(listeners)!=1: fail('Apache adapter requires one explicit IPv4 HTTP(S) listener per vhost')
            targets.append((dest,listeners[0],pattern))
    if not targets: fail('No supported Apache vhost with dedicated include')
    for dest,_,pattern in targets:
        if all_patterns.count(pattern)!=1 or any(x!=pattern and fnmatch.fnmatchcase(dest,x) for x in all_patterns): fail('Shared or overlapping Apache include')
    if len(set(p for p,_,_ in targets))!=len(targets): fail('Duplicate Apache snippet')
    rows=['# Managed by Server Guard '+VERSION,'RewriteEngine On']
    for g in profiles:
        rows+=['RewriteCond %{HTTP_USER_AGENT} "^'+safe_regex(g['ua'])+'$"','RewriteCond %{REQUEST_URI} "[.]php(/|$)" [NC]','RewriteRule ^ - [F,L]']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['RewriteCond %{HTTP_USER_AGENT} !(Googlebot|Yandex|Bingbot|DuckDuckBot) [NC]','RewriteCond %{HTTP_USER_AGENT} "(?<![A-Za-z0-9_-])('+'|'.join(crawlers)+')(?![A-Za-z0-9_-])" [NC]','RewriteRule ^ - [F,L]']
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
    required(['systemctl','reload',svc])

def rollback(domain):
    path=manifest(domain)
    if not os.path.isfile(path): fail('No managed state for '+domain)
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe manifest')
    data=json.loads(decode(read_bytes(path)))
    if data.get('domain')!=domain: fail('Manifest domain mismatch')
    backend=data.get('backend','nginx')
    if backend not in ('nginx','apache'): fail('Invalid manifest backend')
    files=[(p,body.encode('ascii')) for p,body in data['files']]
    # Preflight all managed files before removing any.
    for p,body in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p):
            st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=body: fail('Changed file: '+p)
    existing=[(p,body) for p,body in files if os.path.exists(p)]
    try:
        rollback_files(files); backend_reload(backend)
    except Exception:
        for p,body in existing:
            if not os.path.lexists(p): atomic_new(p,body)
        try: backend_reload(backend)
        except (GuardError,OSError): print('WARNING: reload after restore failed; inspect manually.',file=sys.stderr)
        print('Rollback failed; original managed files restored where possible.',file=sys.stderr); raise
    os.unlink(path); print('ROLLED BACK',domain)

def preflight(domain,profiles,crawlers):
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
    dump=nginx_dump()
    if POLICY=='rate' and re.search(r'(?m)(?:^|[;{}])\s*limit_req(?:\s|_status\s|_dry_run\s)',dump):
        fail('Existing limit_req policy detected; refusing to override inheritance. Use explicit --policy block or integrate manually.')
    if ALLOW and re.search(r'(?im)(?:^|[;{}])\s*(?:real_ip_header|set_real_ip_from|real_ip_recursive)\s+',dump):
        fail('IP allowlist with a configured proxy chain requires manual trust review; no automatic changes')
    targets=target_includes(dump,domain); files=config_files(domain,profiles,targets,crawlers)
    for p,_ in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p): fail('Already exists: '+p+'; use --rollback first if managed')
    path=manifest(domain)
    if os.path.lexists(path): fail('Existing transaction: '+path+'; use --rollback first')
    return (digest(dump.encode('utf-8')),targets,files)

def estimate(result,crawlers):
    total=result.get('total',0); dynamic=result.get('dynamic',0)
    profiles=sum(g['dynamic'] for g in result['selected'])
    named=[g for g in result['crawlers'] if g['name'] in crawlers]
    matched=profiles+sum(g['requests'] for g in named)
    matched_dynamic=profiles+sum(g['dynamic'] for g in named)
    return (matched,total,matched_dynamic,dynamic)

def show_plan(result,crawlers,plan):
    print('\n=== PROPOSED CHANGES (nothing applied yet) ===')
    print('TARGET',result['domain'],'profiles='+str(len(result['selected'])),'crawlers='+','.join(crawlers))
    print('Source log:',result.get('log','none; explicitly requested crawler policy'))
    matched,total,matched_dynamic,dynamic=estimate(result,crawlers)
    if total: print('ESTIMATE sampled requests matching proposed protection: at least %d/%d (%.1f%%)'%(matched,total,100.0*matched/total))
    else: print('ESTIMATE no traffic sample available')
    if dynamic: print('ESTIMATE sampled dynamic PHP requests matching protection: at least %d/%d (%.1f%%)'%(matched_dynamic,dynamic,100.0*matched_dynamic/dynamic))
    print('This is sample coverage, not a CPU or latency forecast. Actual backend savings depend on traffic and request cost.')
    print('Current server load (short snapshot):'); cpu()
    if plan is not None:
        _,targets,files=plan
        for path,body in files:
            print('CREATE (no overwrite):',path); print(decode(body).rstrip())
        print('Origin probes:',', '.join('%s:%d'%listener for _,listener in targets))
    print('State file:',manifest(result['domain']))
    print('Actions after approval: verify configuration again, create managed files, test and reload '+BACKEND+', probe responses, compare CPU, rollback on failed checks.')
    print('POLICY:',POLICY,'shared matched-profile rate='+str(RATE)+'r/s' if POLICY=='rate' else 'HTTP 403','allowlist='+','.join(ALLOW),'ttl='+str(TTL)+'s')
    if TTL: print('Expiry: timer checked before apply; with --external-expiry operator must run --monitor --expire or --expire-only. Rules remain until cleanup succeeds.')
    print('Scope: one vhost; browser signatures only on PHP routes; selected named crawlers on that vhost. Rollback: --rollback '+result['domain'])
    if POLICY=='rate': print('Coverage estimates matched traffic, not rejected traffic; burst allowance and timing affect the result.')
    if ALLOW: print('Allowlist exclusions are not subtracted from sample coverage.')
    print('Risk: User-Agent can be spoofed; legitimate visitors may match. No firewall, SSH, SWAP, DNS or database configuration changes.')

def confirm():
    # Python source arrives via stdin in the shell heredoc. Never read approval
    # from stdin (curl pipe or redirected data); use the controlling terminal.
    try:
        with open('/dev/tty','r') as tty:
            print('Apply the proposed changes? [y/N]: ',end='',file=sys.stderr)
            sys.stderr.flush()
            return tty.readline().strip().lower() in ('y','yes')
    except (IOError,OSError,KeyboardInterrupt):
        print('No interactive confirmation available. No changes.',file=sys.stderr)
        return False

def apply(domain,profiles,crawlers,expected=None):
    plan=preflight(domain,profiles,crawlers)
    if expected is not None and plan!=expected: fail('Configuration changed after preview; run Server Guard again')
    _,targets,files=plan
    before={}
    for _,listener in targets:
        before[listener]=http_probe(domain,listener,'Mozilla/5.0','/')
        print('BEFORE',listener,before[listener])
    before_cpu=cpu()
    if preflight(domain,profiles,crawlers)!=plan: fail('Configuration changed during probes; no changes made')
    path=manifest(domain)
    atomic_new(path,json.dumps({'domain':domain,'expires_at':int(time.time())+TTL if TTL else 0,'backend':BACKEND,'files':[(p,decode(body)) for p,body in files]}).encode('ascii'),0o600)
    created=[]; reload_attempted=False
    try:
        for p,body in files:
            atomic_new(p,body); created.append((p,body))
        if BACKEND=='apache':
            _,_,docs=apache_snapshot(); loaded=set(p for p,_ in docs)
        else:
            dump=nginx_dump(); loaded=set(p for p,_ in sections(dump))
        if not all(p in loaded for p,_ in files): fail('Generated include not loaded by selected web server')
        reload_attempted=True
        if BACKEND=='apache': backend_reload(BACKEND)
        else: required(['systemctl','reload','nginx'])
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
    except (Exception, KeyboardInterrupt):
        rollback_files(created)
        if reload_attempted:
            backend_reload(BACKEND)
        os.unlink(path); print('Changes rolled back.',file=sys.stderr); raise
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
    while True:
        print('=== MONITOR UTC '+time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime())+' ===')
        cpu(); inspect(domain)
        if expire: expire_managed()
        sys.stdout.flush(); time.sleep(interval)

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
    panels=[('VestaCP','/usr/local/vesta'),('HestiaCP','/usr/local/hestia'),('ISPmanager','/usr/local/mgr5'),('FastPanel','/usr/local/fastpanel2'),('aaPanel','/www/server/panel')]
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
    print('For Apache-only servers use --backend apache --policy block --domain DOMAIN and a dedicated IncludeOptional SITE/*.conf; unknown layouts are report-only.')
    print('Apache mod_ratelimit controls bandwidth, not request frequency.')
    print('Cloudflare: rules use UA/PHP matching, not CF-Connecting-IP. No real_ip trust settings are modified.')

def main():
    global BACKEND,POLICY,RATE,ALLOW,TTL,EXTRA_INCLUDE,EXTRA_LOG,VERIFY_DNS,CF_CHECK,EXTERNAL_EXPIRY
    parser=argparse.ArgumentParser(description='Server Guard '+VERSION+' — bounded local HTTP flood mitigation')
    parser.add_argument('--version',action='version',version=VERSION)
    parser.add_argument('--domain',help='Limit inspection to one exact vhost')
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
    parser.add_argument('--rate',type=int,help='Shared matched-profile requests per second (1-100)')
    parser.add_argument('--allow',action='append',default=[],help='Explicit IP/CIDR exemption (repeatable)')
    parser.add_argument('--verify-search',action='store_true',help='Bounded reverse and forward DNS checks for logged Google/Yandex claims')
    parser.add_argument('--include',help='Exact absolute existing unique server-level wildcard include')
    parser.add_argument('--log',help='Explicit access-log path, requires --domain')
    args=parser.parse_args()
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
    print('SERVER GUARD',VERSION,'mode='+('rollback' if args.rollback else 'expire' if args.expire_only else 'monitor' if args.monitor else 'dry-run' if args.dry_run else 'auto-approved' if args.yes else 'interactive'))
    if args.rollback:
        lock=state_setup(); rollback(args.rollback.lower()); os.close(lock); return
    if args.expire_only: expire_managed(); return
    if args.monitor: monitor(domain,args.interval,args.expire); return
    if BACKEND=='auto': BACKEND=detect_backend()
    if args.policy is None: POLICY='block' if BACKEND=='apache' else 'rate'
    if args.rate is not None and POLICY!='rate': parser.error('--rate is only supported by Nginx')
    print('BACKEND',BACKEND,'POLICY',POLICY)
    print_platform()
    candidates=inspect(domain)
    if not candidates and not args.block_crawlers: print('No matching suspicious pattern in the bounded recent sample. No changes.'); cpu(); return
    result=candidates[0][1] if candidates else {'domain':domain,'selected':[],'crawlers':[]}
    crawlers=KNOWN_CRAWLERS if args.block_crawlers else [g['name'] for g in result['crawlers']]
    if args.rate is None: RATE=adaptive_rate(result)
    plan=None
    try: plan=preflight(result['domain'],result['selected'],crawlers)
    except (GuardError,OSError,IOError) as e:
        show_plan(result,crawlers,None)
        print('Cannot apply safely:',e,'No changes.'); integration_hint(); return
    show_plan(result,crawlers,plan)
    if args.dry_run or os.geteuid()!=0:
        print('PLAN ONLY; no changes.' if args.dry_run else 'Root required to apply; no changes.'); return
    if not args.yes and not confirm(): print('DECLINED; no configuration changed.'); return
    lock=state_setup()
    try: apply(result['domain'],result['selected'],crawlers,expected=plan)
    finally: os.close(lock)
if __name__=='__main__':
    try: main()
    except (GuardError,OSError,IOError,KeyboardInterrupt) as e: print('ERROR:',e,file=sys.stderr); sys.exit(1)
PY
+tag+'_php" 
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['map $http_user_agent $'+tag+'_crawler {','    default 0;','    "~*(Googlebot|Yandex|Bingbot|DuckDuckBot)" 0;','    "~*(?<![A-Za-z0-9_-])('+ '|'.join(crawlers) +')(?![A-Za-z0-9_-])" 1;','}']
    rows+=['geo $remote_addr $'+tag+'_allow {','    default 0;']
    for ip in ALLOW: rows.append('    '+ip+' 1;')
    rows+=['}']
    rows+=['map "$'+tag+'_allow:$'+tag+'_block" $'+tag+'_deny {','    default 0;','    "0:1" 1;','}']
    if crawlers:
        rows+=['map "$'+tag+'_allow:$'+tag+'_crawler" $'+tag+'_named {','    default 0;','    "0:1" 1;','}']
    if POLICY=='rate':
        if crawlers:
            rows+=['map "$'+tag+'_deny:$'+tag+'_named" $'+tag+'_key {','    default "";','    "1:0" flood;','    "0:1" flood;','    "1:1" flood;','}']
        else:
            rows+=['map $'+tag+'_deny $'+tag+'_key {','    default "";','    1 flood;','}']
        rows+=['limit_req_zone $'+tag+'_key zone='+tag+'_zone:1m rate='+str(RATE)+'r/s;']
        snippet=['# Managed by Server Guard '+VERSION,'limit_req zone='+tag+'_zone burst='+str(max(2,RATE*2))+' nodelay;','limit_req_status 429;']
    else:
        snippet=['# Managed by Server Guard '+VERSION,'if ($'+tag+'_deny = 1) { return 403; }']
    if crawlers and POLICY=='block': snippet.append('if ($'+tag+'_named = 1) { return 403; }')
    files=[(global_path, ('\n'.join(rows)+'\n').encode('ascii'))]
    files.extend((p,('\n'.join(snippet)+'\n').encode('ascii')) for p,_ in targets)
    return files

def http_probe(domain, listener, ua, route):
    ip,port=listener; url=('https' if port==443 else 'http')+'://'+domain+route
    rc,out,_=command(['curl','-q','--noproxy','*','-ksS','--connect-timeout','4','--max-time','12','-o','/dev/null','-w','%{http_code} %{time_total}','--resolve','%s:%d:%s'%(domain,port,ip),'-A',ua,url],15)
    return out.strip() if not rc and re.match(r'^\d{3} [0-9.]+$',out.strip()) else '000 timeout/error'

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
    fd=os.open(os.path.join(STATE,'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    return fd

def manifest(domain): return os.path.join(STATE,domain+'.json')
def rollback_files(files):
    for p,data in reversed(files):
        if os.path.lexists(p):
            trusted_dir(os.path.dirname(p)); st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=data: fail('Changed file, refusing to remove: '+p)
            os.unlink(p)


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
                if match:
                    ip,port=match.groups(); listeners.append((ip if ip not in ('*','0.0.0.0') else '127.0.0.1',int(port)))
            if len(listeners)!=1: fail('Apache adapter requires one explicit IPv4 HTTP(S) listener per vhost')
            targets.append((dest,listeners[0],pattern))
    if not targets: fail('No supported Apache vhost with dedicated include')
    for dest,_,pattern in targets:
        if all_patterns.count(pattern)!=1 or any(x!=pattern and fnmatch.fnmatchcase(dest,x) for x in all_patterns): fail('Shared or overlapping Apache include')
    if len(set(p for p,_,_ in targets))!=len(targets): fail('Duplicate Apache snippet')
    rows=['# Managed by Server Guard '+VERSION,'RewriteEngine On']
    for g in profiles:
        rows+=['RewriteCond %{HTTP_USER_AGENT} "^'+safe_regex(g['ua'])+'$"','RewriteCond %{REQUEST_URI} "[.]php(/|$)" [NC]','RewriteRule ^ - [F,L]']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['RewriteCond %{HTTP_USER_AGENT} !(Googlebot|Yandex|Bingbot|DuckDuckBot) [NC]','RewriteCond %{HTTP_USER_AGENT} "(?<![A-Za-z0-9_-])('+'|'.join(crawlers)+')(?![A-Za-z0-9_-])" [NC]','RewriteRule ^ - [F,L]']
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
    required(['systemctl','reload',svc])

def rollback(domain):
    path=manifest(domain)
    if not os.path.isfile(path): fail('No managed state for '+domain)
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe manifest')
    data=json.loads(decode(read_bytes(path)))
    if data.get('domain')!=domain: fail('Manifest domain mismatch')
    backend=data.get('backend','nginx')
    if backend not in ('nginx','apache'): fail('Invalid manifest backend')
    files=[(p,body.encode('ascii')) for p,body in data['files']]
    # Preflight all managed files before removing any.
    for p,body in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p):
            st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=body: fail('Changed file: '+p)
    existing=[(p,body) for p,body in files if os.path.exists(p)]
    try:
        rollback_files(files); backend_reload(backend)
    except Exception:
        for p,body in existing:
            if not os.path.lexists(p): atomic_new(p,body)
        try: backend_reload(backend)
        except (GuardError,OSError): print('WARNING: reload after restore failed; inspect manually.',file=sys.stderr)
        print('Rollback failed; original managed files restored where possible.',file=sys.stderr); raise
    os.unlink(path); print('ROLLED BACK',domain)

def preflight(domain,profiles,crawlers):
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
    dump=nginx_dump()
    if POLICY=='rate' and re.search(r'(?m)(?:^|[;{}])\s*limit_req(?:\s|_status\s|_dry_run\s)',dump):
        fail('Existing limit_req policy detected; refusing to override inheritance. Use explicit --policy block or integrate manually.')
    if ALLOW and re.search(r'(?im)(?:^|[;{}])\s*(?:real_ip_header|set_real_ip_from|real_ip_recursive)\s+',dump):
        fail('IP allowlist with a configured proxy chain requires manual trust review; no automatic changes')
    targets=target_includes(dump,domain); files=config_files(domain,profiles,targets,crawlers)
    for p,_ in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p): fail('Already exists: '+p+'; use --rollback first if managed')
    path=manifest(domain)
    if os.path.lexists(path): fail('Existing transaction: '+path+'; use --rollback first')
    return (digest(dump.encode('utf-8')),targets,files)

def estimate(result,crawlers):
    total=result.get('total',0); dynamic=result.get('dynamic',0)
    profiles=sum(g['dynamic'] for g in result['selected'])
    named=[g for g in result['crawlers'] if g['name'] in crawlers]
    matched=profiles+sum(g['requests'] for g in named)
    matched_dynamic=profiles+sum(g['dynamic'] for g in named)
    return (matched,total,matched_dynamic,dynamic)

def show_plan(result,crawlers,plan):
    print('\n=== PROPOSED CHANGES (nothing applied yet) ===')
    print('TARGET',result['domain'],'profiles='+str(len(result['selected'])),'crawlers='+','.join(crawlers))
    print('Source log:',result.get('log','none; explicitly requested crawler policy'))
    matched,total,matched_dynamic,dynamic=estimate(result,crawlers)
    if total: print('ESTIMATE sampled requests matching proposed protection: at least %d/%d (%.1f%%)'%(matched,total,100.0*matched/total))
    else: print('ESTIMATE no traffic sample available')
    if dynamic: print('ESTIMATE sampled dynamic PHP requests matching protection: at least %d/%d (%.1f%%)'%(matched_dynamic,dynamic,100.0*matched_dynamic/dynamic))
    print('This is sample coverage, not a CPU or latency forecast. Actual backend savings depend on traffic and request cost.')
    print('Current server load (short snapshot):'); cpu()
    if plan is not None:
        _,targets,files=plan
        for path,body in files:
            print('CREATE (no overwrite):',path); print(decode(body).rstrip())
        print('Origin probes:',', '.join('%s:%d'%listener for _,listener in targets))
    print('State file:',manifest(result['domain']))
    print('Actions after approval: verify configuration again, create managed files, test and reload '+BACKEND+', probe responses, compare CPU, rollback on failed checks.')
    print('POLICY:',POLICY,'shared matched-profile rate='+str(RATE)+'r/s' if POLICY=='rate' else 'HTTP 403','allowlist='+','.join(ALLOW),'ttl='+str(TTL)+'s')
    if TTL: print('Expiry: timer checked before apply; with --external-expiry operator must run --monitor --expire or --expire-only. Rules remain until cleanup succeeds.')
    print('Scope: one vhost; browser signatures only on PHP routes; selected named crawlers on that vhost. Rollback: --rollback '+result['domain'])
    if POLICY=='rate': print('Coverage estimates matched traffic, not rejected traffic; burst allowance and timing affect the result.')
    if ALLOW: print('Allowlist exclusions are not subtracted from sample coverage.')
    print('Risk: User-Agent can be spoofed; legitimate visitors may match. No firewall, SSH, SWAP, DNS or database configuration changes.')

def confirm():
    # Python source arrives via stdin in the shell heredoc. Never read approval
    # from stdin (curl pipe or redirected data); use the controlling terminal.
    try:
        with open('/dev/tty','r') as tty:
            print('Apply the proposed changes? [y/N]: ',end='',file=sys.stderr)
            sys.stderr.flush()
            return tty.readline().strip().lower() in ('y','yes')
    except (IOError,OSError,KeyboardInterrupt):
        print('No interactive confirmation available. No changes.',file=sys.stderr)
        return False

def apply(domain,profiles,crawlers,expected=None):
    plan=preflight(domain,profiles,crawlers)
    if expected is not None and plan!=expected: fail('Configuration changed after preview; run Server Guard again')
    _,targets,files=plan
    before={}
    for _,listener in targets:
        before[listener]=http_probe(domain,listener,'Mozilla/5.0','/')
        print('BEFORE',listener,before[listener])
    before_cpu=cpu()
    if preflight(domain,profiles,crawlers)!=plan: fail('Configuration changed during probes; no changes made')
    path=manifest(domain)
    atomic_new(path,json.dumps({'domain':domain,'expires_at':int(time.time())+TTL if TTL else 0,'backend':BACKEND,'files':[(p,decode(body)) for p,body in files]}).encode('ascii'),0o600)
    created=[]; reload_attempted=False
    try:
        for p,body in files:
            atomic_new(p,body); created.append((p,body))
        if BACKEND=='apache':
            _,_,docs=apache_snapshot(); loaded=set(p for p,_ in docs)
        else:
            dump=nginx_dump(); loaded=set(p for p,_ in sections(dump))
        if not all(p in loaded for p,_ in files): fail('Generated include not loaded by selected web server')
        reload_attempted=True
        if BACKEND=='apache': backend_reload(BACKEND)
        else: required(['systemctl','reload','nginx'])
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
    except (Exception, KeyboardInterrupt):
        rollback_files(created)
        if reload_attempted:
            backend_reload(BACKEND)
        os.unlink(path); print('Changes rolled back.',file=sys.stderr); raise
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
    while True:
        print('=== MONITOR UTC '+time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime())+' ===')
        cpu(); inspect(domain)
        if expire: expire_managed()
        sys.stdout.flush(); time.sleep(interval)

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
    panels=[('VestaCP','/usr/local/vesta'),('HestiaCP','/usr/local/hestia'),('ISPmanager','/usr/local/mgr5'),('FastPanel','/usr/local/fastpanel2'),('aaPanel','/www/server/panel')]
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
    print('For Apache-only servers use --backend apache --policy block --domain DOMAIN and a dedicated IncludeOptional SITE/*.conf; unknown layouts are report-only.')
    print('Apache mod_ratelimit controls bandwidth, not request frequency.')
    print('Cloudflare: rules use UA/PHP matching, not CF-Connecting-IP. No real_ip trust settings are modified.')

def main():
    global BACKEND,POLICY,RATE,ALLOW,TTL,EXTRA_INCLUDE,EXTRA_LOG,VERIFY_DNS,CF_CHECK,EXTERNAL_EXPIRY
    parser=argparse.ArgumentParser(description='Server Guard '+VERSION+' — bounded local HTTP flood mitigation')
    parser.add_argument('--version',action='version',version=VERSION)
    parser.add_argument('--domain',help='Limit inspection to one exact vhost')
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
    parser.add_argument('--rate',type=int,help='Shared matched-profile requests per second (1-100)')
    parser.add_argument('--allow',action='append',default=[],help='Explicit IP/CIDR exemption (repeatable)')
    parser.add_argument('--verify-search',action='store_true',help='Bounded reverse and forward DNS checks for logged Google/Yandex claims')
    parser.add_argument('--include',help='Exact absolute existing unique server-level wildcard include')
    parser.add_argument('--log',help='Explicit access-log path, requires --domain')
    args=parser.parse_args()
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
    print('SERVER GUARD',VERSION,'mode='+('rollback' if args.rollback else 'expire' if args.expire_only else 'monitor' if args.monitor else 'dry-run' if args.dry_run else 'auto-approved' if args.yes else 'interactive'))
    if args.rollback:
        lock=state_setup(); rollback(args.rollback.lower()); os.close(lock); return
    if args.expire_only: expire_managed(); return
    if args.monitor: monitor(domain,args.interval,args.expire); return
    if BACKEND=='auto': BACKEND=detect_backend()
    if args.policy is None: POLICY='block' if BACKEND=='apache' else 'rate'
    if args.rate is not None and POLICY!='rate': parser.error('--rate is only supported by Nginx')
    print('BACKEND',BACKEND,'POLICY',POLICY)
    print_platform()
    candidates=inspect(domain)
    if not candidates and not args.block_crawlers: print('No matching suspicious pattern in the bounded recent sample. No changes.'); cpu(); return
    result=candidates[0][1] if candidates else {'domain':domain,'selected':[],'crawlers':[]}
    crawlers=KNOWN_CRAWLERS if args.block_crawlers else [g['name'] for g in result['crawlers']]
    if args.rate is None: RATE=adaptive_rate(result)
    plan=None
    try: plan=preflight(result['domain'],result['selected'],crawlers)
    except (GuardError,OSError,IOError) as e:
        show_plan(result,crawlers,None)
        print('Cannot apply safely:',e,'No changes.'); integration_hint(); return
    show_plan(result,crawlers,plan)
    if args.dry_run or os.geteuid()!=0:
        print('PLAN ONLY; no changes.' if args.dry_run else 'Root required to apply; no changes.'); return
    if not args.yes and not confirm(): print('DECLINED; no configuration changed.'); return
    lock=state_setup()
    try: apply(result['domain'],result['selected'],crawlers,expected=plan)
    finally: os.close(lock)
if __name__=='__main__':
    try: main()
    except (GuardError,OSError,IOError,KeyboardInterrupt) as e: print('ERROR:',e,file=sys.stderr); sys.exit(1)
PY

WP_DYNAMIC = re.compile(WP_PATTERN,re.I)

def is_dynamic(raw,method):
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
def read_bytes(p):
    with open(p, 'rb') as f: return f.read()
def command(args, seconds=15):
    try:
        p = subprocess.Popen(['timeout', '-k', '2s', str(seconds)+'s']+args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate()
        return p.returncode, decode(out), decode(err)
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

def sample_file(path):
    with open(path,'rb') as f:
        f.seek(0,2); size=f.tell(); start=max(0,size-MAX_BYTES); f.seek(start)
        if start: f.readline(MAX_BYTES)
        return decode(f.read(MAX_BYTES)).splitlines()[-MAX_LINES:]

def analyze(lines, now):
    total=0; dynamic=0; rejected=0; groups={}; named={}; codes=collections.Counter(); routes=collections.Counter(); cache={}; search_ips=collections.Counter(); hot_ips=collections.Counter(); methods=collections.Counter()
    for line in lines:
        m=LOG.match(line)
        if not m: continue
        ip, stamp, method, raw, code, ua=m.groups()
        if stamp not in cache: cache[stamp]=timestamp(stamp)
        ts=cache[stamp]
        if ts is None or ts<now-WINDOW or ts>now+5: continue
        total+=1; codes[code]+=1; methods[method]+=1
        if SEARCH_CLAIM.search(ua):
            provider='google' if re.search('googlebot',ua,re.I) else 'yandex' if re.search('yandex',ua,re.I) else 'other'
            if provider!='other': search_ips[(provider,ip)]+=1
        path=raw.split('?',1)[0]
        dyn=bool(DYNAMIC.search(path))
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
        if CRAWLER.search(ua) or not UA.match(ua): continue
        if ua not in groups: groups[ua]={'n':0,'ips':set(),'dyn':0,'minutes':collections.Counter(),'routes':collections.Counter()}
        g=groups[ua]; g['n']+=1; g['ips'].add(ip)
        if dyn and method in ('GET','HEAD'):
            g['dyn']+=1; g['minutes'][ts//60]+=1
            if ROUTE.match(path): g['routes'][path]+=1
            if ROUTE.match(path): routes[path]+=1
    selected=[]
    for ua,g in groups.items():
        peak=max(g['minutes'].values() or [0]) if g['minutes'] else 0
        if (g['n']>=120 and len(g['ips'])>=60 and len(g['ips'])*2>=g['n'] and g['dyn']*10>=g['n']*9 and peak>=60 and g['n']*10>=total and g['routes']):
            selected.append({'ua':ua,'requests':g['n'],'ips':len(g['ips']),'dynamic':g['dyn'],'peak':peak,'route':g['routes'].most_common(1)[0][0]})
    selected.sort(key=lambda g:(-g['requests'],g['ua']))
    crawlers=[]
    for name,g in named.items():
        peak=max(g['minutes'].values()) if g['minutes'] else 0
        if g['n']>=120 and g['dyn']*2>=g['n'] and peak>=60 and g['n']*10>=total:
            crawlers.append({'name':name,'requests':g['n'],'dynamic':g['dyn'],'peak':peak})
    crawlers.sort(key=lambda g:(-g['requests'],g['name']))
    return {'total':total,'dynamic':dynamic,'rejected':rejected,'codes':dict(codes),'selected':selected[:12],'crawlers':crawlers,'search_ips':search_ips.most_common(SEARCH_LIMIT),'hot_ips':hot_ips.most_common(8),'methods':dict(methods)}

def discover_logs(domain, now):
    patterns=['/var/log/httpd/domains/*.log','/var/log/apache2/domains/*.log','/var/log/nginx/domains/*.log','/var/www/httpd-logs/*.access.log','/www/wwwlogs/*.log','/var/www/*/data/logs/*.access.log','/var/www/*/data/logs/*.log','/var/log/nginx/*.access.log','/var/log/nginx/*.log','/var/log/apache2/*.access.log','/var/log/httpd/*.access.log','/www/server/panel/vhost/logs/*.log','/var/log/fastpanel2/*.log']
    found=[]; seen=set()
    if EXTRA_LOG:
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
            if not valid_domain(d) or (domain and d.lower()!=domain): continue
            try:
                st=os.stat(p)
                if not stat.S_ISREG(st.st_mode) or st.st_mtime<now-WINDOW-60: continue
                if (st.st_dev,st.st_ino) in seen: continue
                seen.add((st.st_dev,st.st_ino)); found.append((st.st_mtime,d.lower(),p))
            except OSError: continue
    return sorted(found, reverse=True)[:MAX_FILES]

def inspect(domain):
    now=int(time.time()); best={}; dns_cache={}
    for _,d,p in discover_logs(domain,now):
        try: result=analyze(sample_file(p),now)
        except (OSError, IOError): print('Unreadable log:',p); continue
        result['domain']=d; result['log']=p
        score=sum(g['requests'] for g in result['selected'])+sum(g['requests'] for g in result['crawlers'])
        print('LOG %s requests=%d dynamic=%d already_rejected=%d suspicious=%d' % (p,result['total'],result['dynamic'],result['rejected'],score))
        for g in result['selected']:
            print('  PROFILE requests=%d unique_ips=%d peak/min=%d route=%s UA=%s' % (g['requests'],g['ips'],g['peak'],g['route'],g['ua']))
        for g in result['crawlers']:
            print('  CRAWLER name=%s requests=%d peak/min=%d'%(g['name'],g['requests'],g['peak']))
        if result['hot_ips']: print('  TOP_DYNAMIC_LOG_IPS (not a blocklist):',', '.join('%s=%d'%x for x in result['hot_ips']))
        print('  HTTP_STATUS',json.dumps(result['codes'],sort_keys=True),'METHODS',json.dumps(result['methods'],sort_keys=True))
        if VERIFY_DNS:
            for (provider,ip),n in result['search_ips']:
                key=(provider,ip)
                if key not in dns_cache and len(dns_cache)<SEARCH_LIMIT: dns_cache[key]=verify_search(provider,ip)
                print('SEARCH_DNS provider=%s ip=%s requests=%d status=%s (logged address only)'%(provider,ip,n,dns_cache.get(key,'not-checked-budget')))
        if score and (d not in best or score>best[d][0]): best[d]=(score,result)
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

def atomic_new(path, data, mode=0o644):
    parent=os.path.dirname(path); trusted_dir(parent)
    if os.path.lexists(path): fail('Will not overwrite '+path)
    fd,tmp=tempfile.mkstemp(prefix='.sg-stage-',dir=parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); f.write(data); f.flush(); os.fsync(f.fileno())
        os.link(tmp,path) # Atomic, fails if destination already exists.
    finally: os.unlink(tmp)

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

def target_includes(dump,domain):
    de=re.escape(domain); user=r'[A-Za-z0-9_-]+'
    allowed=re.compile(r'^/home/'+user+r'/conf/web/(?:(?:s?nginx\.'+de+r'\.conf\*?)|(?:'+de+r'/nginx(?:\.ssl)?\.conf_?\*))$')
    results=[]; patterns=[]; possible=[]
    for file,body in sections(dump):
        # If a file contains only included fragment directives, parse those as
        # well to find overlap. Unknown syntax causes conservative refusal.
        blocks,inc=nginx_server_blocks(body); patterns.extend(inc)
        possible.extend((file,b) for b in blocks)
    for file,direct in possible:
        names=[x[1:] for x in direct if x[0]=='server_name']
        if not any(domain in n for n in names): continue
        if len(names)!=1 or not set(names[0]).issubset({domain,'www.'+domain}): fail('Shared or ambiguous vhost: '+file)
        declared=[x[1] for x in direct if x[0]=='include' and len(x)==2]
        matches=[p for p in declared if (p.endswith('*') and allowed.match(p)) or (EXTRA_INCLUDE and p==EXTRA_INCLUDE) or (not EXTRA_INCLUDE and p.endswith('/*.conf') and domain in p.split('/'))]
        if len(matches)!=1: fail('No unique supported vhost include: '+file)
        pattern=matches[0]
        dest=pattern[:-6]+'server_guard.conf' if pattern.endswith('/*.conf') else pattern[:-1]+('server_guard' if pattern.endswith('_*') else '_server_guard')
        if not os.path.isabs(dest) or patterns.count(pattern)!=1: fail('Shared or relative include: '+pattern)
        if any(other!=pattern and fnmatch.fnmatchcase(dest,other) for other in patterns): fail('Overlapping include patterns for '+dest)
        listeners=[]
        for x in direct:
            if x[0]!='listen' or len(x)<2: continue
            if 'default_server' in x[2:] or 'default' in x[2:]: fail('Default vhost requires manual integration')
            m=re.match(r'^(?:(\d{1,3}(?:\.\d{1,3}){3}|\*):)?(80|443)$',x[1])
            if m:
                ip,port=m.groups(); listeners.append((ip if ip not in (None,'*','0.0.0.0') else '127.0.0.1',int(port)))
        if not listeners: fail('No supported IPv4 HTTP(S) listener: '+file)
        results.append((dest,listeners[0]))
    if not results: fail('No supported active vhost for '+domain)
    if len(set(p for p,_ in results))!=len(results): fail('Duplicate vhost destination')
    return results

def safe_regex(ua):
    if not UA.match(ua): fail('Unsafe UA profile')
    return ''.join('['+c+']' if c in '.()+ ' and c!=' ' else c for c in ua)

def config_files(domain, profiles, targets, crawlers=()):
    key=hashlib.sha256(domain.encode('ascii')).hexdigest()[:16]
    tag='sg_'+key; global_path=os.path.join(GLOBAL,'server-guard-'+key+'.conf')
    # Regex entries bypass map hash size issues on old Nginx.
    rows=['# Managed by Server Guard '+VERSION,'map $http_user_agent $'+tag+'_ua {','    default 0;']
    for g in profiles: rows.append('    "~^'+safe_regex(g['ua'])+'$" 1;')
    rows+=['}', 'map $uri $'+tag+'_php {','    default 0;','    "~*[.]php(/|$)" 1;','}', 'map "$'+tag+'_ua:$'+tag+'_php" $'+tag+'_block {','    default 0;','    "1:1" 1;','}']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['map $http_user_agent $'+tag+'_crawler {','    default 0;','    "~*(Googlebot|Yandex|Bingbot|DuckDuckBot)" 0;','    "~*(?<![A-Za-z0-9_-])('+ '|'.join(crawlers) +')(?![A-Za-z0-9_-])" 1;','}']
    rows+=['geo $remote_addr $'+tag+'_allow {','    default 0;']
    for ip in ALLOW: rows.append('    '+ip+' 1;')
    rows+=['}']
    rows+=['map "$'+tag+'_allow:$'+tag+'_block" $'+tag+'_deny {','    default 0;','    "0:1" 1;','}']
    if crawlers:
        rows+=['map "$'+tag+'_allow:$'+tag+'_crawler" $'+tag+'_named {','    default 0;','    "0:1" 1;','}']
    if POLICY=='rate':
        if crawlers:
            rows+=['map "$'+tag+'_deny:$'+tag+'_named" $'+tag+'_key {','    default "";','    "1:0" flood;','    "0:1" flood;','    "1:1" flood;','}']
        else:
            rows+=['map $'+tag+'_deny $'+tag+'_key {','    default "";','    1 flood;','}']
        rows+=['limit_req_zone $'+tag+'_key zone='+tag+'_zone:1m rate='+str(RATE)+'r/s;']
        snippet=['# Managed by Server Guard '+VERSION,'limit_req zone='+tag+'_zone burst='+str(max(2,RATE*2))+' nodelay;','limit_req_status 429;']
    else:
        snippet=['# Managed by Server Guard '+VERSION,'if ($'+tag+'_deny = 1) { return 403; }']
    if crawlers and POLICY=='block': snippet.append('if ($'+tag+'_named = 1) { return 403; }')
    files=[(global_path, ('\n'.join(rows)+'\n').encode('ascii'))]
    files.extend((p,('\n'.join(snippet)+'\n').encode('ascii')) for p,_ in targets)
    return files

def http_probe(domain, listener, ua, route):
    ip,port=listener; url=('https' if port==443 else 'http')+'://'+domain+route
    rc,out,_=command(['curl','-q','--noproxy','*','-ksS','--connect-timeout','4','--max-time','12','-o','/dev/null','-w','%{http_code} %{time_total}','--resolve','%s:%d:%s'%(domain,port,ip),'-A',ua,url],15)
    return out.strip() if not rc and re.match(r'^\d{3} [0-9.]+$',out.strip()) else '000 timeout/error'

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
    fd=os.open(os.path.join(STATE,'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    return fd

def manifest(domain): return os.path.join(STATE,domain+'.json')
def rollback_files(files):
    for p,data in reversed(files):
        if os.path.lexists(p):
            trusted_dir(os.path.dirname(p)); st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=data: fail('Changed file, refusing to remove: '+p)
            os.unlink(p)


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
                if match:
                    ip,port=match.groups(); listeners.append((ip if ip not in ('*','0.0.0.0') else '127.0.0.1',int(port)))
            if len(listeners)!=1: fail('Apache adapter requires one explicit IPv4 HTTP(S) listener per vhost')
            targets.append((dest,listeners[0],pattern))
    if not targets: fail('No supported Apache vhost with dedicated include')
    for dest,_,pattern in targets:
        if all_patterns.count(pattern)!=1 or any(x!=pattern and fnmatch.fnmatchcase(dest,x) for x in all_patterns): fail('Shared or overlapping Apache include')
    if len(set(p for p,_,_ in targets))!=len(targets): fail('Duplicate Apache snippet')
    rows=['# Managed by Server Guard '+VERSION,'RewriteEngine On']
    for g in profiles:
        rows+=['RewriteCond %{HTTP_USER_AGENT} "^'+safe_regex(g['ua'])+'$"','RewriteCond %{REQUEST_URI} "[.]php(/|$)" [NC]','RewriteRule ^ - [F,L]']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['RewriteCond %{HTTP_USER_AGENT} !(Googlebot|Yandex|Bingbot|DuckDuckBot) [NC]','RewriteCond %{HTTP_USER_AGENT} "(?<![A-Za-z0-9_-])('+'|'.join(crawlers)+')(?![A-Za-z0-9_-])" [NC]','RewriteRule ^ - [F,L]']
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
    required(['systemctl','reload',svc])

def rollback(domain):
    path=manifest(domain)
    if not os.path.isfile(path): fail('No managed state for '+domain)
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe manifest')
    data=json.loads(decode(read_bytes(path)))
    if data.get('domain')!=domain: fail('Manifest domain mismatch')
    backend=data.get('backend','nginx')
    if backend not in ('nginx','apache'): fail('Invalid manifest backend')
    files=[(p,body.encode('ascii')) for p,body in data['files']]
    # Preflight all managed files before removing any.
    for p,body in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p):
            st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=body: fail('Changed file: '+p)
    existing=[(p,body) for p,body in files if os.path.exists(p)]
    try:
        rollback_files(files); backend_reload(backend)
    except Exception:
        for p,body in existing:
            if not os.path.lexists(p): atomic_new(p,body)
        try: backend_reload(backend)
        except (GuardError,OSError): print('WARNING: reload after restore failed; inspect manually.',file=sys.stderr)
        print('Rollback failed; original managed files restored where possible.',file=sys.stderr); raise
    os.unlink(path); print('ROLLED BACK',domain)

def preflight(domain,profiles,crawlers):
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
    dump=nginx_dump()
    if POLICY=='rate' and re.search(r'(?m)(?:^|[;{}])\s*limit_req(?:\s|_status\s|_dry_run\s)',dump):
        fail('Existing limit_req policy detected; refusing to override inheritance. Use explicit --policy block or integrate manually.')
    if ALLOW and re.search(r'(?im)(?:^|[;{}])\s*(?:real_ip_header|set_real_ip_from|real_ip_recursive)\s+',dump):
        fail('IP allowlist with a configured proxy chain requires manual trust review; no automatic changes')
    targets=target_includes(dump,domain); files=config_files(domain,profiles,targets,crawlers)
    for p,_ in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p): fail('Already exists: '+p+'; use --rollback first if managed')
    path=manifest(domain)
    if os.path.lexists(path): fail('Existing transaction: '+path+'; use --rollback first')
    return (digest(dump.encode('utf-8')),targets,files)

def estimate(result,crawlers):
    total=result.get('total',0); dynamic=result.get('dynamic',0)
    profiles=sum(g['dynamic'] for g in result['selected'])
    named=[g for g in result['crawlers'] if g['name'] in crawlers]
    matched=profiles+sum(g['requests'] for g in named)
    matched_dynamic=profiles+sum(g['dynamic'] for g in named)
    return (matched,total,matched_dynamic,dynamic)

def show_plan(result,crawlers,plan):
    print('\n=== PROPOSED CHANGES (nothing applied yet) ===')
    print('TARGET',result['domain'],'profiles='+str(len(result['selected'])),'crawlers='+','.join(crawlers))
    print('Source log:',result.get('log','none; explicitly requested crawler policy'))
    matched,total,matched_dynamic,dynamic=estimate(result,crawlers)
    if total: print('ESTIMATE sampled requests matching proposed protection: at least %d/%d (%.1f%%)'%(matched,total,100.0*matched/total))
    else: print('ESTIMATE no traffic sample available')
    if dynamic: print('ESTIMATE sampled dynamic PHP requests matching protection: at least %d/%d (%.1f%%)'%(matched_dynamic,dynamic,100.0*matched_dynamic/dynamic))
    print('This is sample coverage, not a CPU or latency forecast. Actual backend savings depend on traffic and request cost.')
    print('Current server load (short snapshot):'); cpu()
    if plan is not None:
        _,targets,files=plan
        for path,body in files:
            print('CREATE (no overwrite):',path); print(decode(body).rstrip())
        print('Origin probes:',', '.join('%s:%d'%listener for _,listener in targets))
    print('State file:',manifest(result['domain']))
    print('Actions after approval: verify configuration again, create managed files, test and reload '+BACKEND+', probe responses, compare CPU, rollback on failed checks.')
    print('POLICY:',POLICY,'shared matched-profile rate='+str(RATE)+'r/s' if POLICY=='rate' else 'HTTP 403','allowlist='+','.join(ALLOW),'ttl='+str(TTL)+'s')
    if TTL: print('Expiry: timer checked before apply; with --external-expiry operator must run --monitor --expire or --expire-only. Rules remain until cleanup succeeds.')
    print('Scope: one vhost; browser signatures only on PHP routes; selected named crawlers on that vhost. Rollback: --rollback '+result['domain'])
    if POLICY=='rate': print('Coverage estimates matched traffic, not rejected traffic; burst allowance and timing affect the result.')
    if ALLOW: print('Allowlist exclusions are not subtracted from sample coverage.')
    print('Risk: User-Agent can be spoofed; legitimate visitors may match. No firewall, SSH, SWAP, DNS or database configuration changes.')

def confirm():
    # Python source arrives via stdin in the shell heredoc. Never read approval
    # from stdin (curl pipe or redirected data); use the controlling terminal.
    try:
        with open('/dev/tty','r') as tty:
            print('Apply the proposed changes? [y/N]: ',end='',file=sys.stderr)
            sys.stderr.flush()
            return tty.readline().strip().lower() in ('y','yes')
    except (IOError,OSError,KeyboardInterrupt):
        print('No interactive confirmation available. No changes.',file=sys.stderr)
        return False

def apply(domain,profiles,crawlers,expected=None):
    plan=preflight(domain,profiles,crawlers)
    if expected is not None and plan!=expected: fail('Configuration changed after preview; run Server Guard again')
    _,targets,files=plan
    before={}
    for _,listener in targets:
        before[listener]=http_probe(domain,listener,'Mozilla/5.0','/')
        print('BEFORE',listener,before[listener])
    before_cpu=cpu()
    if preflight(domain,profiles,crawlers)!=plan: fail('Configuration changed during probes; no changes made')
    path=manifest(domain)
    atomic_new(path,json.dumps({'domain':domain,'expires_at':int(time.time())+TTL if TTL else 0,'backend':BACKEND,'files':[(p,decode(body)) for p,body in files]}).encode('ascii'),0o600)
    created=[]; reload_attempted=False
    try:
        for p,body in files:
            atomic_new(p,body); created.append((p,body))
        if BACKEND=='apache':
            _,_,docs=apache_snapshot(); loaded=set(p for p,_ in docs)
        else:
            dump=nginx_dump(); loaded=set(p for p,_ in sections(dump))
        if not all(p in loaded for p,_ in files): fail('Generated include not loaded by selected web server')
        reload_attempted=True
        if BACKEND=='apache': backend_reload(BACKEND)
        else: required(['systemctl','reload','nginx'])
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
    except (Exception, KeyboardInterrupt):
        rollback_files(created)
        if reload_attempted:
            backend_reload(BACKEND)
        os.unlink(path); print('Changes rolled back.',file=sys.stderr); raise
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
    while True:
        print('=== MONITOR UTC '+time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime())+' ===')
        cpu(); inspect(domain)
        if expire: expire_managed()
        sys.stdout.flush(); time.sleep(interval)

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
    panels=[('VestaCP','/usr/local/vesta'),('HestiaCP','/usr/local/hestia'),('ISPmanager','/usr/local/mgr5'),('FastPanel','/usr/local/fastpanel2'),('aaPanel','/www/server/panel')]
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
    print('For Apache-only servers use --backend apache --policy block --domain DOMAIN and a dedicated IncludeOptional SITE/*.conf; unknown layouts are report-only.')
    print('Apache mod_ratelimit controls bandwidth, not request frequency.')
    print('Cloudflare: rules use UA/PHP matching, not CF-Connecting-IP. No real_ip trust settings are modified.')

def main():
    global BACKEND,POLICY,RATE,ALLOW,TTL,EXTRA_INCLUDE,EXTRA_LOG,VERIFY_DNS,CF_CHECK,EXTERNAL_EXPIRY
    parser=argparse.ArgumentParser(description='Server Guard '+VERSION+' — bounded local HTTP flood mitigation')
    parser.add_argument('--version',action='version',version=VERSION)
    parser.add_argument('--domain',help='Limit inspection to one exact vhost')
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
    parser.add_argument('--rate',type=int,help='Shared matched-profile requests per second (1-100)')
    parser.add_argument('--allow',action='append',default=[],help='Explicit IP/CIDR exemption (repeatable)')
    parser.add_argument('--verify-search',action='store_true',help='Bounded reverse and forward DNS checks for logged Google/Yandex claims')
    parser.add_argument('--include',help='Exact absolute existing unique server-level wildcard include')
    parser.add_argument('--log',help='Explicit access-log path, requires --domain')
    args=parser.parse_args()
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
    print('SERVER GUARD',VERSION,'mode='+('rollback' if args.rollback else 'expire' if args.expire_only else 'monitor' if args.monitor else 'dry-run' if args.dry_run else 'auto-approved' if args.yes else 'interactive'))
    if args.rollback:
        lock=state_setup(); rollback(args.rollback.lower()); os.close(lock); return
    if args.expire_only: expire_managed(); return
    if args.monitor: monitor(domain,args.interval,args.expire); return
    if BACKEND=='auto': BACKEND=detect_backend()
    if args.policy is None: POLICY='block' if BACKEND=='apache' else 'rate'
    if args.rate is not None and POLICY!='rate': parser.error('--rate is only supported by Nginx')
    print('BACKEND',BACKEND,'POLICY',POLICY)
    print_platform()
    candidates=inspect(domain)
    if not candidates and not args.block_crawlers: print('No matching suspicious pattern in the bounded recent sample. No changes.'); cpu(); return
    result=candidates[0][1] if candidates else {'domain':domain,'selected':[],'crawlers':[]}
    crawlers=KNOWN_CRAWLERS if args.block_crawlers else [g['name'] for g in result['crawlers']]
    if args.rate is None: RATE=adaptive_rate(result)
    plan=None
    try: plan=preflight(result['domain'],result['selected'],crawlers)
    except (GuardError,OSError,IOError) as e:
        show_plan(result,crawlers,None)
        print('Cannot apply safely:',e,'No changes.'); integration_hint(); return
    show_plan(result,crawlers,plan)
    if args.dry_run or os.geteuid()!=0:
        print('PLAN ONLY; no changes.' if args.dry_run else 'Root required to apply; no changes.'); return
    if not args.yes and not confirm(): print('DECLINED; no configuration changed.'); return
    lock=state_setup()
    try: apply(result['domain'],result['selected'],crawlers,expected=plan)
    finally: os.close(lock)
if __name__=='__main__':
    try: main()
    except (GuardError,OSError,IOError,KeyboardInterrupt) as e: print('ERROR:',e,file=sys.stderr); sys.exit(1)
PY
+tag+'_block {','    default 0;','    "1:1" 1;','}']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['map $http_user_agent $'+tag+'_crawler {','    default 0;','    "~*(Googlebot|Yandex|Bingbot|DuckDuckBot)" 0;','    "~*(?<![A-Za-z0-9_-])('+ '|'.join(crawlers) +')(?![A-Za-z0-9_-])" 1;','}']
    rows+=['geo $remote_addr $'+tag+'_allow {','    default 0;']
    for ip in ALLOW: rows.append('    '+ip+' 1;')
    rows+=['}']
    rows+=['map "$'+tag+'_allow:$'+tag+'_block" $'+tag+'_deny {','    default 0;','    "0:1" 1;','}']
    if crawlers:
        rows+=['map "$'+tag+'_allow:$'+tag+'_crawler" $'+tag+'_named {','    default 0;','    "0:1" 1;','}']
    if POLICY=='rate':
        if crawlers:
            rows+=['map "$'+tag+'_deny:$'+tag+'_named" $'+tag+'_key {','    default "";','    "1:0" flood;','    "0:1" flood;','    "1:1" flood;','}']
        else:
            rows+=['map $'+tag+'_deny $'+tag+'_key {','    default "";','    1 flood;','}']
        rows+=['limit_req_zone $'+tag+'_key zone='+tag+'_zone:1m rate='+str(RATE)+'r/s;']
        snippet=['# Managed by Server Guard '+VERSION,'limit_req zone='+tag+'_zone burst='+str(max(2,RATE*2))+' nodelay;','limit_req_status 429;']
    else:
        snippet=['# Managed by Server Guard '+VERSION,'if ($'+tag+'_deny = 1) { return 403; }']
    if crawlers and POLICY=='block': snippet.append('if ($'+tag+'_named = 1) { return 403; }')
    files=[(global_path, ('\n'.join(rows)+'\n').encode('ascii'))]
    files.extend((p,('\n'.join(snippet)+'\n').encode('ascii')) for p,_ in targets)
    return files

def http_probe(domain, listener, ua, route):
    ip,port=listener; url=('https' if port==443 else 'http')+'://'+domain+route
    rc,out,_=command(['curl','-q','--noproxy','*','-ksS','--connect-timeout','4','--max-time','12','-o','/dev/null','-w','%{http_code} %{time_total}','--resolve','%s:%d:%s'%(domain,port,ip),'-A',ua,url],15)
    return out.strip() if not rc and re.match(r'^\d{3} [0-9.]+$',out.strip()) else '000 timeout/error'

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
    fd=os.open(os.path.join(STATE,'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    return fd

def manifest(domain): return os.path.join(STATE,domain+'.json')
def rollback_files(files):
    for p,data in reversed(files):
        if os.path.lexists(p):
            trusted_dir(os.path.dirname(p)); st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=data: fail('Changed file, refusing to remove: '+p)
            os.unlink(p)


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
                if match:
                    ip,port=match.groups(); listeners.append((ip if ip not in ('*','0.0.0.0') else '127.0.0.1',int(port)))
            if len(listeners)!=1: fail('Apache adapter requires one explicit IPv4 HTTP(S) listener per vhost')
            targets.append((dest,listeners[0],pattern))
    if not targets: fail('No supported Apache vhost with dedicated include')
    for dest,_,pattern in targets:
        if all_patterns.count(pattern)!=1 or any(x!=pattern and fnmatch.fnmatchcase(dest,x) for x in all_patterns): fail('Shared or overlapping Apache include')
    if len(set(p for p,_,_ in targets))!=len(targets): fail('Duplicate Apache snippet')
    rows=['# Managed by Server Guard '+VERSION,'RewriteEngine On']
    for g in profiles:
        rows+=['RewriteCond %{HTTP_USER_AGENT} "^'+safe_regex(g['ua'])+'$"','RewriteCond %{REQUEST_URI} "[.]php(/|$)" [NC]','RewriteRule ^ - [F,L]']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['RewriteCond %{HTTP_USER_AGENT} !(Googlebot|Yandex|Bingbot|DuckDuckBot) [NC]','RewriteCond %{HTTP_USER_AGENT} "(?<![A-Za-z0-9_-])('+'|'.join(crawlers)+')(?![A-Za-z0-9_-])" [NC]','RewriteRule ^ - [F,L]']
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
    required(['systemctl','reload',svc])

def rollback(domain):
    path=manifest(domain)
    if not os.path.isfile(path): fail('No managed state for '+domain)
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe manifest')
    data=json.loads(decode(read_bytes(path)))
    if data.get('domain')!=domain: fail('Manifest domain mismatch')
    backend=data.get('backend','nginx')
    if backend not in ('nginx','apache'): fail('Invalid manifest backend')
    files=[(p,body.encode('ascii')) for p,body in data['files']]
    # Preflight all managed files before removing any.
    for p,body in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p):
            st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=body: fail('Changed file: '+p)
    existing=[(p,body) for p,body in files if os.path.exists(p)]
    try:
        rollback_files(files); backend_reload(backend)
    except Exception:
        for p,body in existing:
            if not os.path.lexists(p): atomic_new(p,body)
        try: backend_reload(backend)
        except (GuardError,OSError): print('WARNING: reload after restore failed; inspect manually.',file=sys.stderr)
        print('Rollback failed; original managed files restored where possible.',file=sys.stderr); raise
    os.unlink(path); print('ROLLED BACK',domain)

def preflight(domain,profiles,crawlers):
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
    dump=nginx_dump()
    if POLICY=='rate' and re.search(r'(?m)(?:^|[;{}])\s*limit_req(?:\s|_status\s|_dry_run\s)',dump):
        fail('Existing limit_req policy detected; refusing to override inheritance. Use explicit --policy block or integrate manually.')
    if ALLOW and re.search(r'(?im)(?:^|[;{}])\s*(?:real_ip_header|set_real_ip_from|real_ip_recursive)\s+',dump):
        fail('IP allowlist with a configured proxy chain requires manual trust review; no automatic changes')
    targets=target_includes(dump,domain); files=config_files(domain,profiles,targets,crawlers)
    for p,_ in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p): fail('Already exists: '+p+'; use --rollback first if managed')
    path=manifest(domain)
    if os.path.lexists(path): fail('Existing transaction: '+path+'; use --rollback first')
    return (digest(dump.encode('utf-8')),targets,files)

def estimate(result,crawlers):
    total=result.get('total',0); dynamic=result.get('dynamic',0)
    profiles=sum(g['dynamic'] for g in result['selected'])
    named=[g for g in result['crawlers'] if g['name'] in crawlers]
    matched=profiles+sum(g['requests'] for g in named)
    matched_dynamic=profiles+sum(g['dynamic'] for g in named)
    return (matched,total,matched_dynamic,dynamic)

def show_plan(result,crawlers,plan):
    print('\n=== PROPOSED CHANGES (nothing applied yet) ===')
    print('TARGET',result['domain'],'profiles='+str(len(result['selected'])),'crawlers='+','.join(crawlers))
    print('Source log:',result.get('log','none; explicitly requested crawler policy'))
    matched,total,matched_dynamic,dynamic=estimate(result,crawlers)
    if total: print('ESTIMATE sampled requests matching proposed protection: at least %d/%d (%.1f%%)'%(matched,total,100.0*matched/total))
    else: print('ESTIMATE no traffic sample available')
    if dynamic: print('ESTIMATE sampled dynamic PHP requests matching protection: at least %d/%d (%.1f%%)'%(matched_dynamic,dynamic,100.0*matched_dynamic/dynamic))
    print('This is sample coverage, not a CPU or latency forecast. Actual backend savings depend on traffic and request cost.')
    print('Current server load (short snapshot):'); cpu()
    if plan is not None:
        _,targets,files=plan
        for path,body in files:
            print('CREATE (no overwrite):',path); print(decode(body).rstrip())
        print('Origin probes:',', '.join('%s:%d'%listener for _,listener in targets))
    print('State file:',manifest(result['domain']))
    print('Actions after approval: verify configuration again, create managed files, test and reload '+BACKEND+', probe responses, compare CPU, rollback on failed checks.')
    print('POLICY:',POLICY,'shared matched-profile rate='+str(RATE)+'r/s' if POLICY=='rate' else 'HTTP 403','allowlist='+','.join(ALLOW),'ttl='+str(TTL)+'s')
    if TTL: print('Expiry: timer checked before apply; with --external-expiry operator must run --monitor --expire or --expire-only. Rules remain until cleanup succeeds.')
    print('Scope: one vhost; browser signatures only on PHP routes; selected named crawlers on that vhost. Rollback: --rollback '+result['domain'])
    if POLICY=='rate': print('Coverage estimates matched traffic, not rejected traffic; burst allowance and timing affect the result.')
    if ALLOW: print('Allowlist exclusions are not subtracted from sample coverage.')
    print('Risk: User-Agent can be spoofed; legitimate visitors may match. No firewall, SSH, SWAP, DNS or database configuration changes.')

def confirm():
    # Python source arrives via stdin in the shell heredoc. Never read approval
    # from stdin (curl pipe or redirected data); use the controlling terminal.
    try:
        with open('/dev/tty','r') as tty:
            print('Apply the proposed changes? [y/N]: ',end='',file=sys.stderr)
            sys.stderr.flush()
            return tty.readline().strip().lower() in ('y','yes')
    except (IOError,OSError,KeyboardInterrupt):
        print('No interactive confirmation available. No changes.',file=sys.stderr)
        return False

def apply(domain,profiles,crawlers,expected=None):
    plan=preflight(domain,profiles,crawlers)
    if expected is not None and plan!=expected: fail('Configuration changed after preview; run Server Guard again')
    _,targets,files=plan
    before={}
    for _,listener in targets:
        before[listener]=http_probe(domain,listener,'Mozilla/5.0','/')
        print('BEFORE',listener,before[listener])
    before_cpu=cpu()
    if preflight(domain,profiles,crawlers)!=plan: fail('Configuration changed during probes; no changes made')
    path=manifest(domain)
    atomic_new(path,json.dumps({'domain':domain,'expires_at':int(time.time())+TTL if TTL else 0,'backend':BACKEND,'files':[(p,decode(body)) for p,body in files]}).encode('ascii'),0o600)
    created=[]; reload_attempted=False
    try:
        for p,body in files:
            atomic_new(p,body); created.append((p,body))
        if BACKEND=='apache':
            _,_,docs=apache_snapshot(); loaded=set(p for p,_ in docs)
        else:
            dump=nginx_dump(); loaded=set(p for p,_ in sections(dump))
        if not all(p in loaded for p,_ in files): fail('Generated include not loaded by selected web server')
        reload_attempted=True
        if BACKEND=='apache': backend_reload(BACKEND)
        else: required(['systemctl','reload','nginx'])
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
    except (Exception, KeyboardInterrupt):
        rollback_files(created)
        if reload_attempted:
            backend_reload(BACKEND)
        os.unlink(path); print('Changes rolled back.',file=sys.stderr); raise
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
    while True:
        print('=== MONITOR UTC '+time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime())+' ===')
        cpu(); inspect(domain)
        if expire: expire_managed()
        sys.stdout.flush(); time.sleep(interval)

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
    panels=[('VestaCP','/usr/local/vesta'),('HestiaCP','/usr/local/hestia'),('ISPmanager','/usr/local/mgr5'),('FastPanel','/usr/local/fastpanel2'),('aaPanel','/www/server/panel')]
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
    print('For Apache-only servers use --backend apache --policy block --domain DOMAIN and a dedicated IncludeOptional SITE/*.conf; unknown layouts are report-only.')
    print('Apache mod_ratelimit controls bandwidth, not request frequency.')
    print('Cloudflare: rules use UA/PHP matching, not CF-Connecting-IP. No real_ip trust settings are modified.')

def main():
    global BACKEND,POLICY,RATE,ALLOW,TTL,EXTRA_INCLUDE,EXTRA_LOG,VERIFY_DNS,CF_CHECK,EXTERNAL_EXPIRY
    parser=argparse.ArgumentParser(description='Server Guard '+VERSION+' — bounded local HTTP flood mitigation')
    parser.add_argument('--version',action='version',version=VERSION)
    parser.add_argument('--domain',help='Limit inspection to one exact vhost')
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
    parser.add_argument('--rate',type=int,help='Shared matched-profile requests per second (1-100)')
    parser.add_argument('--allow',action='append',default=[],help='Explicit IP/CIDR exemption (repeatable)')
    parser.add_argument('--verify-search',action='store_true',help='Bounded reverse and forward DNS checks for logged Google/Yandex claims')
    parser.add_argument('--include',help='Exact absolute existing unique server-level wildcard include')
    parser.add_argument('--log',help='Explicit access-log path, requires --domain')
    args=parser.parse_args()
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
    print('SERVER GUARD',VERSION,'mode='+('rollback' if args.rollback else 'expire' if args.expire_only else 'monitor' if args.monitor else 'dry-run' if args.dry_run else 'auto-approved' if args.yes else 'interactive'))
    if args.rollback:
        lock=state_setup(); rollback(args.rollback.lower()); os.close(lock); return
    if args.expire_only: expire_managed(); return
    if args.monitor: monitor(domain,args.interval,args.expire); return
    if BACKEND=='auto': BACKEND=detect_backend()
    if args.policy is None: POLICY='block' if BACKEND=='apache' else 'rate'
    if args.rate is not None and POLICY!='rate': parser.error('--rate is only supported by Nginx')
    print('BACKEND',BACKEND,'POLICY',POLICY)
    print_platform()
    candidates=inspect(domain)
    if not candidates and not args.block_crawlers: print('No matching suspicious pattern in the bounded recent sample. No changes.'); cpu(); return
    result=candidates[0][1] if candidates else {'domain':domain,'selected':[],'crawlers':[]}
    crawlers=KNOWN_CRAWLERS if args.block_crawlers else [g['name'] for g in result['crawlers']]
    if args.rate is None: RATE=adaptive_rate(result)
    plan=None
    try: plan=preflight(result['domain'],result['selected'],crawlers)
    except (GuardError,OSError,IOError) as e:
        show_plan(result,crawlers,None)
        print('Cannot apply safely:',e,'No changes.'); integration_hint(); return
    show_plan(result,crawlers,plan)
    if args.dry_run or os.geteuid()!=0:
        print('PLAN ONLY; no changes.' if args.dry_run else 'Root required to apply; no changes.'); return
    if not args.yes and not confirm(): print('DECLINED; no configuration changed.'); return
    lock=state_setup()
    try: apply(result['domain'],result['selected'],crawlers,expected=plan)
    finally: os.close(lock)
if __name__=='__main__':
    try: main()
    except (GuardError,OSError,IOError,KeyboardInterrupt) as e: print('ERROR:',e,file=sys.stderr); sys.exit(1)
PY

WP_DYNAMIC = re.compile(WP_PATTERN,re.I)

def is_dynamic(raw,method):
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
def read_bytes(p):
    with open(p, 'rb') as f: return f.read()
def command(args, seconds=15):
    try:
        p = subprocess.Popen(['timeout', '-k', '2s', str(seconds)+'s']+args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate()
        return p.returncode, decode(out), decode(err)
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

def sample_file(path):
    with open(path,'rb') as f:
        f.seek(0,2); size=f.tell(); start=max(0,size-MAX_BYTES); f.seek(start)
        if start: f.readline(MAX_BYTES)
        return decode(f.read(MAX_BYTES)).splitlines()[-MAX_LINES:]

def analyze(lines, now):
    total=0; dynamic=0; rejected=0; groups={}; named={}; codes=collections.Counter(); routes=collections.Counter(); cache={}; search_ips=collections.Counter(); hot_ips=collections.Counter(); methods=collections.Counter()
    for line in lines:
        m=LOG.match(line)
        if not m: continue
        ip, stamp, method, raw, code, ua=m.groups()
        if stamp not in cache: cache[stamp]=timestamp(stamp)
        ts=cache[stamp]
        if ts is None or ts<now-WINDOW or ts>now+5: continue
        total+=1; codes[code]+=1; methods[method]+=1
        if SEARCH_CLAIM.search(ua):
            provider='google' if re.search('googlebot',ua,re.I) else 'yandex' if re.search('yandex',ua,re.I) else 'other'
            if provider!='other': search_ips[(provider,ip)]+=1
        path=raw.split('?',1)[0]
        dyn=bool(DYNAMIC.search(path))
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
        if CRAWLER.search(ua) or not UA.match(ua): continue
        if ua not in groups: groups[ua]={'n':0,'ips':set(),'dyn':0,'minutes':collections.Counter(),'routes':collections.Counter()}
        g=groups[ua]; g['n']+=1; g['ips'].add(ip)
        if dyn and method in ('GET','HEAD'):
            g['dyn']+=1; g['minutes'][ts//60]+=1
            if ROUTE.match(path): g['routes'][path]+=1
            if ROUTE.match(path): routes[path]+=1
    selected=[]
    for ua,g in groups.items():
        peak=max(g['minutes'].values() or [0]) if g['minutes'] else 0
        if (g['n']>=120 and len(g['ips'])>=60 and len(g['ips'])*2>=g['n'] and g['dyn']*10>=g['n']*9 and peak>=60 and g['n']*10>=total and g['routes']):
            selected.append({'ua':ua,'requests':g['n'],'ips':len(g['ips']),'dynamic':g['dyn'],'peak':peak,'route':g['routes'].most_common(1)[0][0]})
    selected.sort(key=lambda g:(-g['requests'],g['ua']))
    crawlers=[]
    for name,g in named.items():
        peak=max(g['minutes'].values()) if g['minutes'] else 0
        if g['n']>=120 and g['dyn']*2>=g['n'] and peak>=60 and g['n']*10>=total:
            crawlers.append({'name':name,'requests':g['n'],'dynamic':g['dyn'],'peak':peak})
    crawlers.sort(key=lambda g:(-g['requests'],g['name']))
    return {'total':total,'dynamic':dynamic,'rejected':rejected,'codes':dict(codes),'selected':selected[:12],'crawlers':crawlers,'search_ips':search_ips.most_common(SEARCH_LIMIT),'hot_ips':hot_ips.most_common(8),'methods':dict(methods)}

def discover_logs(domain, now):
    patterns=['/var/log/httpd/domains/*.log','/var/log/apache2/domains/*.log','/var/log/nginx/domains/*.log','/var/www/httpd-logs/*.access.log','/www/wwwlogs/*.log','/var/www/*/data/logs/*.access.log','/var/www/*/data/logs/*.log','/var/log/nginx/*.access.log','/var/log/nginx/*.log','/var/log/apache2/*.access.log','/var/log/httpd/*.access.log','/www/server/panel/vhost/logs/*.log','/var/log/fastpanel2/*.log']
    found=[]; seen=set()
    if EXTRA_LOG:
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
            if not valid_domain(d) or (domain and d.lower()!=domain): continue
            try:
                st=os.stat(p)
                if not stat.S_ISREG(st.st_mode) or st.st_mtime<now-WINDOW-60: continue
                if (st.st_dev,st.st_ino) in seen: continue
                seen.add((st.st_dev,st.st_ino)); found.append((st.st_mtime,d.lower(),p))
            except OSError: continue
    return sorted(found, reverse=True)[:MAX_FILES]

def inspect(domain):
    now=int(time.time()); best={}; dns_cache={}
    for _,d,p in discover_logs(domain,now):
        try: result=analyze(sample_file(p),now)
        except (OSError, IOError): print('Unreadable log:',p); continue
        result['domain']=d; result['log']=p
        score=sum(g['requests'] for g in result['selected'])+sum(g['requests'] for g in result['crawlers'])
        print('LOG %s requests=%d dynamic=%d already_rejected=%d suspicious=%d' % (p,result['total'],result['dynamic'],result['rejected'],score))
        for g in result['selected']:
            print('  PROFILE requests=%d unique_ips=%d peak/min=%d route=%s UA=%s' % (g['requests'],g['ips'],g['peak'],g['route'],g['ua']))
        for g in result['crawlers']:
            print('  CRAWLER name=%s requests=%d peak/min=%d'%(g['name'],g['requests'],g['peak']))
        if result['hot_ips']: print('  TOP_DYNAMIC_LOG_IPS (not a blocklist):',', '.join('%s=%d'%x for x in result['hot_ips']))
        print('  HTTP_STATUS',json.dumps(result['codes'],sort_keys=True),'METHODS',json.dumps(result['methods'],sort_keys=True))
        if VERIFY_DNS:
            for (provider,ip),n in result['search_ips']:
                key=(provider,ip)
                if key not in dns_cache and len(dns_cache)<SEARCH_LIMIT: dns_cache[key]=verify_search(provider,ip)
                print('SEARCH_DNS provider=%s ip=%s requests=%d status=%s (logged address only)'%(provider,ip,n,dns_cache.get(key,'not-checked-budget')))
        if score and (d not in best or score>best[d][0]): best[d]=(score,result)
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

def atomic_new(path, data, mode=0o644):
    parent=os.path.dirname(path); trusted_dir(parent)
    if os.path.lexists(path): fail('Will not overwrite '+path)
    fd,tmp=tempfile.mkstemp(prefix='.sg-stage-',dir=parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); f.write(data); f.flush(); os.fsync(f.fileno())
        os.link(tmp,path) # Atomic, fails if destination already exists.
    finally: os.unlink(tmp)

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

def target_includes(dump,domain):
    de=re.escape(domain); user=r'[A-Za-z0-9_-]+'
    allowed=re.compile(r'^/home/'+user+r'/conf/web/(?:(?:s?nginx\.'+de+r'\.conf\*?)|(?:'+de+r'/nginx(?:\.ssl)?\.conf_?\*))$')
    results=[]; patterns=[]; possible=[]
    for file,body in sections(dump):
        # If a file contains only included fragment directives, parse those as
        # well to find overlap. Unknown syntax causes conservative refusal.
        blocks,inc=nginx_server_blocks(body); patterns.extend(inc)
        possible.extend((file,b) for b in blocks)
    for file,direct in possible:
        names=[x[1:] for x in direct if x[0]=='server_name']
        if not any(domain in n for n in names): continue
        if len(names)!=1 or not set(names[0]).issubset({domain,'www.'+domain}): fail('Shared or ambiguous vhost: '+file)
        declared=[x[1] for x in direct if x[0]=='include' and len(x)==2]
        matches=[p for p in declared if (p.endswith('*') and allowed.match(p)) or (EXTRA_INCLUDE and p==EXTRA_INCLUDE) or (not EXTRA_INCLUDE and p.endswith('/*.conf') and domain in p.split('/'))]
        if len(matches)!=1: fail('No unique supported vhost include: '+file)
        pattern=matches[0]
        dest=pattern[:-6]+'server_guard.conf' if pattern.endswith('/*.conf') else pattern[:-1]+('server_guard' if pattern.endswith('_*') else '_server_guard')
        if not os.path.isabs(dest) or patterns.count(pattern)!=1: fail('Shared or relative include: '+pattern)
        if any(other!=pattern and fnmatch.fnmatchcase(dest,other) for other in patterns): fail('Overlapping include patterns for '+dest)
        listeners=[]
        for x in direct:
            if x[0]!='listen' or len(x)<2: continue
            if 'default_server' in x[2:] or 'default' in x[2:]: fail('Default vhost requires manual integration')
            m=re.match(r'^(?:(\d{1,3}(?:\.\d{1,3}){3}|\*):)?(80|443)$',x[1])
            if m:
                ip,port=m.groups(); listeners.append((ip if ip not in (None,'*','0.0.0.0') else '127.0.0.1',int(port)))
        if not listeners: fail('No supported IPv4 HTTP(S) listener: '+file)
        results.append((dest,listeners[0]))
    if not results: fail('No supported active vhost for '+domain)
    if len(set(p for p,_ in results))!=len(results): fail('Duplicate vhost destination')
    return results

def safe_regex(ua):
    if not UA.match(ua): fail('Unsafe UA profile')
    return ''.join('['+c+']' if c in '.()+ ' and c!=' ' else c for c in ua)

def config_files(domain, profiles, targets, crawlers=()):
    key=hashlib.sha256(domain.encode('ascii')).hexdigest()[:16]
    tag='sg_'+key; global_path=os.path.join(GLOBAL,'server-guard-'+key+'.conf')
    # Regex entries bypass map hash size issues on old Nginx.
    rows=['# Managed by Server Guard '+VERSION,'map $http_user_agent $'+tag+'_ua {','    default 0;']
    for g in profiles: rows.append('    "~^'+safe_regex(g['ua'])+'$" 1;')
    rows+=['}', 'map $uri $'+tag+'_php {','    default 0;','    "~*[.]php(/|$)" 1;','}', 'map "$'+tag+'_ua:$'+tag+'_php" $'+tag+'_block {','    default 0;','    "1:1" 1;','}']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['map $http_user_agent $'+tag+'_crawler {','    default 0;','    "~*(Googlebot|Yandex|Bingbot|DuckDuckBot)" 0;','    "~*(?<![A-Za-z0-9_-])('+ '|'.join(crawlers) +')(?![A-Za-z0-9_-])" 1;','}']
    rows+=['geo $remote_addr $'+tag+'_allow {','    default 0;']
    for ip in ALLOW: rows.append('    '+ip+' 1;')
    rows+=['}']
    rows+=['map "$'+tag+'_allow:$'+tag+'_block" $'+tag+'_deny {','    default 0;','    "0:1" 1;','}']
    if crawlers:
        rows+=['map "$'+tag+'_allow:$'+tag+'_crawler" $'+tag+'_named {','    default 0;','    "0:1" 1;','}']
    if POLICY=='rate':
        if crawlers:
            rows+=['map "$'+tag+'_deny:$'+tag+'_named" $'+tag+'_key {','    default "";','    "1:0" flood;','    "0:1" flood;','    "1:1" flood;','}']
        else:
            rows+=['map $'+tag+'_deny $'+tag+'_key {','    default "";','    1 flood;','}']
        rows+=['limit_req_zone $'+tag+'_key zone='+tag+'_zone:1m rate='+str(RATE)+'r/s;']
        snippet=['# Managed by Server Guard '+VERSION,'limit_req zone='+tag+'_zone burst='+str(max(2,RATE*2))+' nodelay;','limit_req_status 429;']
    else:
        snippet=['# Managed by Server Guard '+VERSION,'if ($'+tag+'_deny = 1) { return 403; }']
    if crawlers and POLICY=='block': snippet.append('if ($'+tag+'_named = 1) { return 403; }')
    files=[(global_path, ('\n'.join(rows)+'\n').encode('ascii'))]
    files.extend((p,('\n'.join(snippet)+'\n').encode('ascii')) for p,_ in targets)
    return files

def http_probe(domain, listener, ua, route):
    ip,port=listener; url=('https' if port==443 else 'http')+'://'+domain+route
    rc,out,_=command(['curl','-q','--noproxy','*','-ksS','--connect-timeout','4','--max-time','12','-o','/dev/null','-w','%{http_code} %{time_total}','--resolve','%s:%d:%s'%(domain,port,ip),'-A',ua,url],15)
    return out.strip() if not rc and re.match(r'^\d{3} [0-9.]+$',out.strip()) else '000 timeout/error'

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
    fd=os.open(os.path.join(STATE,'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    return fd

def manifest(domain): return os.path.join(STATE,domain+'.json')
def rollback_files(files):
    for p,data in reversed(files):
        if os.path.lexists(p):
            trusted_dir(os.path.dirname(p)); st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=data: fail('Changed file, refusing to remove: '+p)
            os.unlink(p)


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
                if match:
                    ip,port=match.groups(); listeners.append((ip if ip not in ('*','0.0.0.0') else '127.0.0.1',int(port)))
            if len(listeners)!=1: fail('Apache adapter requires one explicit IPv4 HTTP(S) listener per vhost')
            targets.append((dest,listeners[0],pattern))
    if not targets: fail('No supported Apache vhost with dedicated include')
    for dest,_,pattern in targets:
        if all_patterns.count(pattern)!=1 or any(x!=pattern and fnmatch.fnmatchcase(dest,x) for x in all_patterns): fail('Shared or overlapping Apache include')
    if len(set(p for p,_,_ in targets))!=len(targets): fail('Duplicate Apache snippet')
    rows=['# Managed by Server Guard '+VERSION,'RewriteEngine On']
    for g in profiles:
        rows+=['RewriteCond %{HTTP_USER_AGENT} "^'+safe_regex(g['ua'])+'$"','RewriteCond %{REQUEST_URI} "[.]php(/|$)" [NC]','RewriteRule ^ - [F,L]']
    if crawlers:
        if not set(crawlers).issubset(set(KNOWN_CRAWLERS)): fail('Unknown crawler')
        rows+=['RewriteCond %{HTTP_USER_AGENT} !(Googlebot|Yandex|Bingbot|DuckDuckBot) [NC]','RewriteCond %{HTTP_USER_AGENT} "(?<![A-Za-z0-9_-])('+'|'.join(crawlers)+')(?![A-Za-z0-9_-])" [NC]','RewriteRule ^ - [F,L]']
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
    required(['systemctl','reload',svc])

def rollback(domain):
    path=manifest(domain)
    if not os.path.isfile(path): fail('No managed state for '+domain)
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe manifest')
    data=json.loads(decode(read_bytes(path)))
    if data.get('domain')!=domain: fail('Manifest domain mismatch')
    backend=data.get('backend','nginx')
    if backend not in ('nginx','apache'): fail('Invalid manifest backend')
    files=[(p,body.encode('ascii')) for p,body in data['files']]
    # Preflight all managed files before removing any.
    for p,body in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p):
            st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=body: fail('Changed file: '+p)
    existing=[(p,body) for p,body in files if os.path.exists(p)]
    try:
        rollback_files(files); backend_reload(backend)
    except Exception:
        for p,body in existing:
            if not os.path.lexists(p): atomic_new(p,body)
        try: backend_reload(backend)
        except (GuardError,OSError): print('WARNING: reload after restore failed; inspect manually.',file=sys.stderr)
        print('Rollback failed; original managed files restored where possible.',file=sys.stderr); raise
    os.unlink(path); print('ROLLED BACK',domain)

def preflight(domain,profiles,crawlers):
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
    dump=nginx_dump()
    if POLICY=='rate' and re.search(r'(?m)(?:^|[;{}])\s*limit_req(?:\s|_status\s|_dry_run\s)',dump):
        fail('Existing limit_req policy detected; refusing to override inheritance. Use explicit --policy block or integrate manually.')
    if ALLOW and re.search(r'(?im)(?:^|[;{}])\s*(?:real_ip_header|set_real_ip_from|real_ip_recursive)\s+',dump):
        fail('IP allowlist with a configured proxy chain requires manual trust review; no automatic changes')
    targets=target_includes(dump,domain); files=config_files(domain,profiles,targets,crawlers)
    for p,_ in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p): fail('Already exists: '+p+'; use --rollback first if managed')
    path=manifest(domain)
    if os.path.lexists(path): fail('Existing transaction: '+path+'; use --rollback first')
    return (digest(dump.encode('utf-8')),targets,files)

def estimate(result,crawlers):
    total=result.get('total',0); dynamic=result.get('dynamic',0)
    profiles=sum(g['dynamic'] for g in result['selected'])
    named=[g for g in result['crawlers'] if g['name'] in crawlers]
    matched=profiles+sum(g['requests'] for g in named)
    matched_dynamic=profiles+sum(g['dynamic'] for g in named)
    return (matched,total,matched_dynamic,dynamic)

def show_plan(result,crawlers,plan):
    print('\n=== PROPOSED CHANGES (nothing applied yet) ===')
    print('TARGET',result['domain'],'profiles='+str(len(result['selected'])),'crawlers='+','.join(crawlers))
    print('Source log:',result.get('log','none; explicitly requested crawler policy'))
    matched,total,matched_dynamic,dynamic=estimate(result,crawlers)
    if total: print('ESTIMATE sampled requests matching proposed protection: at least %d/%d (%.1f%%)'%(matched,total,100.0*matched/total))
    else: print('ESTIMATE no traffic sample available')
    if dynamic: print('ESTIMATE sampled dynamic PHP requests matching protection: at least %d/%d (%.1f%%)'%(matched_dynamic,dynamic,100.0*matched_dynamic/dynamic))
    print('This is sample coverage, not a CPU or latency forecast. Actual backend savings depend on traffic and request cost.')
    print('Current server load (short snapshot):'); cpu()
    if plan is not None:
        _,targets,files=plan
        for path,body in files:
            print('CREATE (no overwrite):',path); print(decode(body).rstrip())
        print('Origin probes:',', '.join('%s:%d'%listener for _,listener in targets))
    print('State file:',manifest(result['domain']))
    print('Actions after approval: verify configuration again, create managed files, test and reload '+BACKEND+', probe responses, compare CPU, rollback on failed checks.')
    print('POLICY:',POLICY,'shared matched-profile rate='+str(RATE)+'r/s' if POLICY=='rate' else 'HTTP 403','allowlist='+','.join(ALLOW),'ttl='+str(TTL)+'s')
    if TTL: print('Expiry: timer checked before apply; with --external-expiry operator must run --monitor --expire or --expire-only. Rules remain until cleanup succeeds.')
    print('Scope: one vhost; browser signatures only on PHP routes; selected named crawlers on that vhost. Rollback: --rollback '+result['domain'])
    if POLICY=='rate': print('Coverage estimates matched traffic, not rejected traffic; burst allowance and timing affect the result.')
    if ALLOW: print('Allowlist exclusions are not subtracted from sample coverage.')
    print('Risk: User-Agent can be spoofed; legitimate visitors may match. No firewall, SSH, SWAP, DNS or database configuration changes.')

def confirm():
    # Python source arrives via stdin in the shell heredoc. Never read approval
    # from stdin (curl pipe or redirected data); use the controlling terminal.
    try:
        with open('/dev/tty','r') as tty:
            print('Apply the proposed changes? [y/N]: ',end='',file=sys.stderr)
            sys.stderr.flush()
            return tty.readline().strip().lower() in ('y','yes')
    except (IOError,OSError,KeyboardInterrupt):
        print('No interactive confirmation available. No changes.',file=sys.stderr)
        return False

def apply(domain,profiles,crawlers,expected=None):
    plan=preflight(domain,profiles,crawlers)
    if expected is not None and plan!=expected: fail('Configuration changed after preview; run Server Guard again')
    _,targets,files=plan
    before={}
    for _,listener in targets:
        before[listener]=http_probe(domain,listener,'Mozilla/5.0','/')
        print('BEFORE',listener,before[listener])
    before_cpu=cpu()
    if preflight(domain,profiles,crawlers)!=plan: fail('Configuration changed during probes; no changes made')
    path=manifest(domain)
    atomic_new(path,json.dumps({'domain':domain,'expires_at':int(time.time())+TTL if TTL else 0,'backend':BACKEND,'files':[(p,decode(body)) for p,body in files]}).encode('ascii'),0o600)
    created=[]; reload_attempted=False
    try:
        for p,body in files:
            atomic_new(p,body); created.append((p,body))
        if BACKEND=='apache':
            _,_,docs=apache_snapshot(); loaded=set(p for p,_ in docs)
        else:
            dump=nginx_dump(); loaded=set(p for p,_ in sections(dump))
        if not all(p in loaded for p,_ in files): fail('Generated include not loaded by selected web server')
        reload_attempted=True
        if BACKEND=='apache': backend_reload(BACKEND)
        else: required(['systemctl','reload','nginx'])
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
    except (Exception, KeyboardInterrupt):
        rollback_files(created)
        if reload_attempted:
            backend_reload(BACKEND)
        os.unlink(path); print('Changes rolled back.',file=sys.stderr); raise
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
    while True:
        print('=== MONITOR UTC '+time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime())+' ===')
        cpu(); inspect(domain)
        if expire: expire_managed()
        sys.stdout.flush(); time.sleep(interval)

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
    panels=[('VestaCP','/usr/local/vesta'),('HestiaCP','/usr/local/hestia'),('ISPmanager','/usr/local/mgr5'),('FastPanel','/usr/local/fastpanel2'),('aaPanel','/www/server/panel')]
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
    print('For Apache-only servers use --backend apache --policy block --domain DOMAIN and a dedicated IncludeOptional SITE/*.conf; unknown layouts are report-only.')
    print('Apache mod_ratelimit controls bandwidth, not request frequency.')
    print('Cloudflare: rules use UA/PHP matching, not CF-Connecting-IP. No real_ip trust settings are modified.')

def main():
    global BACKEND,POLICY,RATE,ALLOW,TTL,EXTRA_INCLUDE,EXTRA_LOG,VERIFY_DNS,CF_CHECK,EXTERNAL_EXPIRY
    parser=argparse.ArgumentParser(description='Server Guard '+VERSION+' — bounded local HTTP flood mitigation')
    parser.add_argument('--version',action='version',version=VERSION)
    parser.add_argument('--domain',help='Limit inspection to one exact vhost')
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
    parser.add_argument('--rate',type=int,help='Shared matched-profile requests per second (1-100)')
    parser.add_argument('--allow',action='append',default=[],help='Explicit IP/CIDR exemption (repeatable)')
    parser.add_argument('--verify-search',action='store_true',help='Bounded reverse and forward DNS checks for logged Google/Yandex claims')
    parser.add_argument('--include',help='Exact absolute existing unique server-level wildcard include')
    parser.add_argument('--log',help='Explicit access-log path, requires --domain')
    args=parser.parse_args()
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
    print('SERVER GUARD',VERSION,'mode='+('rollback' if args.rollback else 'expire' if args.expire_only else 'monitor' if args.monitor else 'dry-run' if args.dry_run else 'auto-approved' if args.yes else 'interactive'))
    if args.rollback:
        lock=state_setup(); rollback(args.rollback.lower()); os.close(lock); return
    if args.expire_only: expire_managed(); return
    if args.monitor: monitor(domain,args.interval,args.expire); return
    if BACKEND=='auto': BACKEND=detect_backend()
    if args.policy is None: POLICY='block' if BACKEND=='apache' else 'rate'
    if args.rate is not None and POLICY!='rate': parser.error('--rate is only supported by Nginx')
    print('BACKEND',BACKEND,'POLICY',POLICY)
    print_platform()
    candidates=inspect(domain)
    if not candidates and not args.block_crawlers: print('No matching suspicious pattern in the bounded recent sample. No changes.'); cpu(); return
    result=candidates[0][1] if candidates else {'domain':domain,'selected':[],'crawlers':[]}
    crawlers=KNOWN_CRAWLERS if args.block_crawlers else [g['name'] for g in result['crawlers']]
    if args.rate is None: RATE=adaptive_rate(result)
    plan=None
    try: plan=preflight(result['domain'],result['selected'],crawlers)
    except (GuardError,OSError,IOError) as e:
        show_plan(result,crawlers,None)
        print('Cannot apply safely:',e,'No changes.'); integration_hint(); return
    show_plan(result,crawlers,plan)
    if args.dry_run or os.geteuid()!=0:
        print('PLAN ONLY; no changes.' if args.dry_run else 'Root required to apply; no changes.'); return
    if not args.yes and not confirm(): print('DECLINED; no configuration changed.'); return
    lock=state_setup()
    try: apply(result['domain'],result['selected'],crawlers,expected=plan)
    finally: os.close(lock)
if __name__=='__main__':
    try: main()
    except (GuardError,OSError,IOError,KeyboardInterrupt) as e: print('ERROR:',e,file=sys.stderr); sys.exit(1)
PY
