#!/usr/bin/env bash
# Server Guard 0.2.0 — Linux / Bash 4.2+ / Python 2.7 or 3
set -o pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
if command -v python3 >/dev/null 2>&1; then PY=python3
elif command -v python2.7 >/dev/null 2>&1; then PY=python2.7
elif command -v python >/dev/null 2>&1 && python -c 'import sys; sys.exit(0 if sys.version_info[:2] >= (2,7) else 1)' ; then PY=python
else echo 'Server Guard needs Python 2.7 or 3 (no automatic package installs).' >&2; exit 1; fi
exec "$PY" - "$@" <<'PY'
from __future__ import print_function
import argparse, calendar, collections, datetime, errno, fcntl, glob, hashlib
import json, os, re, stat, subprocess, sys, tempfile, time
VERSION = '0.2.0'
STATE = '/var/lib/server-guard'
GLOBAL = '/etc/nginx/conf.d'
MAX_FILES, MAX_BYTES, MAX_LINES, WINDOW = 12, 4*1024*1024, 10000, 300
DOMAIN = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z', re.I)
LOG = re.compile(r'^([0-9a-fA-F:.]+)\s+[^\[]*\[([^\]]+)\]\s+"(GET|HEAD|POST|OPTIONS|PUT|PATCH|DELETE) ([^\s"]+) HTTP/[^" ]+"\s+(\d{3})\s+\S+\s+"[^"\n]*"\s+"([^"\n]*)"')
UA = re.compile(r'^Mozilla/5\.0 \([A-Za-z0-9 ._;,+-]{1,140}\) AppleWebKit/537\.36 \(KHTML, like Gecko\) Chrome/[0-9]{2,3}(?:\.[0-9]{1,6}){3} Safari/537\.36$')
DYNAMIC = re.compile(r'\.php(?:/|$)', re.I)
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
    total=0; dynamic=0; rejected=0; groups={}; named={}; codes=collections.Counter(); routes=collections.Counter(); cache={}
    for line in lines:
        m=LOG.match(line)
        if not m: continue
        ip, stamp, method, raw, code, ua=m.groups()
        if stamp not in cache: cache[stamp]=timestamp(stamp)
        ts=cache[stamp]
        if ts is None or ts<now-WINDOW or ts>now+5: continue
        total+=1; codes[code]+=1
        path=raw.split('?',1)[0]
        dyn=bool(DYNAMIC.search(path))
        if dyn: dynamic+=1
        if code in ('403','429','444'): rejected+=1; continue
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
    return {'total':total,'dynamic':dynamic,'rejected':rejected,'codes':dict(codes),'selected':selected[:12],'crawlers':crawlers}

def discover_logs(domain, now):
    patterns=['/var/log/httpd/domains/*.log','/var/log/apache2/domains/*.log','/var/log/nginx/domains/*.log','/var/www/httpd-logs/*.access.log','/www/wwwlogs/*.log','/var/www/*/data/logs/*.access.log']
    found=[]; seen=set()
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
    now=int(time.time()); best={}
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

def target_includes(dump,domain):
    # Only known Vesta/Hestia server-level include conventions; no guessed edits.
    de=re.escape(domain); user=r'[A-Za-z0-9_-]+'
    allowed=re.compile(r'^/home/'+user+r'/conf/web/(?:(?:s?nginx\.'+de+r'\.conf\*?)|(?:'+de+r'/nginx(?:\.ssl)?\.conf_?\*))$')
    results=[]
    for file,body in sections(dump):
        names=re.findall(r'^\s*server_name\s+([^;\n]+);',body,re.M)
        if not any(domain in n.split() for n in names): continue
        if len(names)!=1 or len(re.findall(r'^\s*server\s*\{',body,re.M))!=1 or not set(names[0].split()).issubset({domain,'www.'+domain}):
            fail('Shared or ambiguous vhost; manual integration required: '+file)
        patterns=re.findall(r'^\s*include\s+([^;\s]+);',body,re.M)
        matches=[p for p in patterns if p.endswith('*') and allowed.match(p)]
        if len(matches)!=1: fail('No unique supported vhost include: '+file)
        pattern=matches[0]
        # Ensure the same include isn't used by other config blocks.
        if len(re.findall(r'^\s*include\s+'+re.escape(pattern)+r'\s*;',dump,re.M))!=1: fail('Shared include: '+pattern)
        dest=pattern[:-1]+('server_guard' if pattern.endswith('_*') else '_server_guard')
        listeners=[]
        for addr,opts in re.findall(r'^\s*listen\s+([^;\s]+)([^;\n]*);',body,re.M):
            if 'default_server' in opts: fail('Default vhost requires manual integration')
            m=re.match(r'^(?:(\d{1,3}(?:\.\d{1,3}){3}|\*):)?(80|443)$',addr)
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
    snippet=['# Managed by Server Guard '+VERSION,'if ($'+tag+'_block = 1) { return 403; }']
    if crawlers: snippet.append('if ($'+tag+'_crawler = 1) { return 403; }')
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

def rollback(domain):
    path=manifest(domain)
    if not os.path.isfile(path): fail('No managed state for '+domain)
    st=os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077: fail('Unsafe manifest')
    data=json.loads(decode(read_bytes(path)))
    if data.get('domain')!=domain: fail('Manifest domain mismatch')
    files=[(p,body.encode('ascii')) for p,body in data['files']]
    # Preflight all managed files before removing any.
    for p,body in files:
        trusted_dir(os.path.dirname(p))
        if os.path.lexists(p):
            st=os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or read_bytes(p)!=body: fail('Changed file: '+p)
    existing=[(p,body) for p,body in files if os.path.exists(p)]
    try:
        rollback_files(files); required(['nginx','-t']); required(['systemctl','reload','nginx'])
    except Exception:
        for p,body in existing:
            if not os.path.lexists(p): atomic_new(p,body)
        print('Rollback failed; original managed files restored where possible.',file=sys.stderr); raise
    os.unlink(path); print('ROLLED BACK',domain)

def preflight(domain,profiles,crawlers):
    required(['systemctl','is-active','nginx'])
    dump=nginx_dump(); targets=target_includes(dump,domain); files=config_files(domain,profiles,targets,crawlers)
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
    print('Actions after approval: verify configuration again, create managed files, nginx -t, reload nginx, probe responses, compare CPU, rollback on failed checks.')
    print('Scope: one vhost; browser signatures only on PHP routes; selected named crawlers on that vhost. Rules persist until --rollback '+result['domain'])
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
    path=manifest(domain)
    atomic_new(path,json.dumps({'domain':domain,'files':[(p,decode(body)) for p,body in files]}).encode('ascii'),0o600)
    created=[]; reload_attempted=False
    try:
        for p,body in files:
            atomic_new(p,body); created.append((p,body))
        dump=nginx_dump(); loaded=set(p for p,_ in sections(dump))
        if not all(p in loaded for p,_ in files): fail('Generated include not loaded by nginx')
        reload_attempted=True; required(['systemctl','reload','nginx']); time.sleep(1)
        for _,listener in targets:
            if profiles:
                test=http_probe(domain,listener,profiles[0]['ua'],profiles[0]['route']); print('BLOCK TEST',listener,test)
                if not test.startswith('403 '): fail('Block probe did not return 403')
            if crawlers:
                test=http_probe(domain,listener,crawlers[0]+'/1.0','/'); print('CRAWLER TEST',listener,test)
                if not test.startswith('403 '): fail('Crawler probe did not return 403')
            after=http_probe(domain,listener,'Mozilla/5.0','/'); print('AFTER',listener,after)
            if before[listener][0] in '23' and after[0] not in '23': fail('Normal probe regressed; reverting')
            if after[0] not in '23': print('WARNING: normal visitor health not confirmed; inspect overload and application.')
    except (Exception, KeyboardInterrupt):
        rollback_files(created)
        if reload_attempted:
            required(['nginx','-t']); required(['systemctl','reload','nginx'])
        os.unlink(path); print('Changes rolled back.',file=sys.stderr); raise
    print('APPLIED',domain,'profiles='+str(len(profiles)),'crawler_filter='+','.join(crawlers)); after_cpu=cpu()
    if before_cpu is not None and after_cpu is not None:
        print('MEASURED CPU before=%.1f%% after=%.1f%% change=%+.1f percentage points (short snapshots, not proof of causation)'%(before_cpu,after_cpu,after_cpu-before_cpu))
    print('Persistent rules; review after incident and remove with --rollback '+domain)

def main():
    parser=argparse.ArgumentParser(description='Server Guard '+VERSION+' — bounded local HTTP flood mitigation')
    parser.add_argument('--version',action='version',version=VERSION)
    parser.add_argument('--domain',help='Limit inspection to one exact vhost')
    mode=parser.add_mutually_exclusive_group(); mode.add_argument('--apply',action='store_true',help='Preview and ask before applying'); mode.add_argument('--dry-run',action='store_true',help='Report and preview only, never ask or apply'); mode.add_argument('--rollback',metavar='DOMAIN',help='Remove only managed rules for domain')
    parser.add_argument('--yes',action='store_true',help='Explicitly approve without a terminal; requires --apply')
    parser.add_argument('--block-crawlers',action='store_true',help='Also block selected named crawlers; requires --domain and --apply')
    args=parser.parse_args()
    domain=(args.domain or '').lower()
    if args.domain and not valid_domain(domain): parser.error('Invalid domain')
    if args.yes and not args.apply: parser.error('--yes requires --apply')
    if args.rollback and (args.domain or args.block_crawlers or not valid_domain(args.rollback)): parser.error('Invalid rollback arguments')
    if args.block_crawlers and not (domain and args.apply): parser.error('--block-crawlers requires explicit --domain and --apply')
    if (args.apply or args.rollback) and os.geteuid()!=0: fail('Apply/rollback requires root')
    print('SERVER GUARD',VERSION,'mode='+('rollback' if args.rollback else 'dry-run' if args.dry_run else 'auto-approved' if args.yes else 'interactive'))
    if args.rollback:
        lock=state_setup(); rollback(args.rollback.lower()); os.close(lock); return
    candidates=inspect(domain)
    if not candidates and not args.block_crawlers: print('No matching suspicious pattern in the bounded recent sample. No changes.'); return
    result=candidates[0][1] if candidates else {'domain':domain,'selected':[],'crawlers':[]}
    crawlers=KNOWN_CRAWLERS if args.block_crawlers else [g['name'] for g in result['crawlers']]
    plan=None
    try: plan=preflight(result['domain'],result['selected'],crawlers)
    except (GuardError,OSError,IOError) as e:
        show_plan(result,crawlers,None)
        print('Cannot apply safely:',e,'No changes.'); return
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
