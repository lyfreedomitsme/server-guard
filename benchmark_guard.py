#!/usr/bin/env python3
"""Offline synthetic log benchmark; no network or system changes."""
import argparse, pathlib, time, resource, json, statistics, tempfile
src=(pathlib.Path(__file__).parent/'server_guard.sh').read_text().split("<<'PY'\n",1)[1].rsplit('\nPY\n',1)[0]
scope={'__name__':'fixture'}
exec(compile(src,'server_guard.sh','exec'),scope)
now=1797340800
def row(m,i,path,code,ip,agent):
    stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime((now//60+m)*60+10))
    return '%s - - [%s] "GET %s HTTP/1.1" %s 100 "-" "%s"'%(ip,stamp,path,code,agent)
def workload(attack):
    data=[]
    for m in range(-20,0):
        for i in range(20):
            data.append(row(m,i,'/normal.php',200,'192.0.2.%d'%(1+i),'browser/%d'%i))
        if m>=-5:
            for i in range(300 if attack else 30):
                data.append(row(m,i,'/index.php',503 if attack and i%5==0 else 200,'198.51.100.%d'%(1+i%200),'client/%d'%i))
    return data
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("--busy-log",action="store_true",help="Also scan a synthetic 1700 rps log at five offsets")
args=parser.parse_args()
scope.update(AUTO_SCAN=True,WORDPRESS=True)
for label,attack in [('normal',False),('rotating_clients',True)]:
    rows=workload(attack)
    durations=[]
    for _ in range(5):
        start=time.perf_counter()
        legacy=scope['analyze'](rows,now)
        detected=scope['behavioral_candidates'](rows,now)
        durations.append(time.perf_counter()-start)
    assert bool(detected)==attack,(label,detected)
    print(json.dumps({'scenario':label,'rows':len(rows),'median_ms':round(statistics.median(durations)*1000,2),'max_rss_kib_process':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'legacy_profiles':len(legacy['selected']),'route_candidates':[g['route'] for g in detected]}))

def busy_second(ts):
    stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(ts))
    def entry(i,path='index'):
        return ('192.0.2.%d - - [%s] "GET /%s.php HTTP/1.1" 200 2 "-" "client/%d"\n'%(i,stamp,path,i)).encode('ascii')
    clients=[entry(i) for i in range(1,101)]
    return b''.join(clients*16+clients[:90])+5*entry(200)+5*entry(201,'catalog')

def busy_scan(path,offset):
    cutoff=now+offset
    def consume(stream,depth):
        return scope['behavioral_candidates'](stream,cutoff,group_sources=True,depth=depth)
    start=time.perf_counter()
    basic,profiles,depth=scope['live_sample'](str(path),cutoff,consume=consume)
    scope['analyze'](basic,cutoff)
    elapsed=time.perf_counter()-start
    assert len(basic)==10000 and depth['lines']==(300+offset)*1700 and depth['minutes']==5
    assert len(profiles)==1 and profiles[0]['route']=='/index.php'
    group=profiles[0]
    assert set(group['peers'])=={'192.0.2.%d'%i for i in range(1,101)}
    assert group['requests']==group['measurement']['requests']==507000
    print(json.dumps({'scenario':'busy_log','offset_s':offset,'rows':depth['lines'],
                      'requests':group['requests'],'group_size':len(group['peers']),
                      'elapsed_ms':round(elapsed*1000,2),
                      'max_rss_kib_process':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}))

if args.busy_log:
    with tempfile.TemporaryDirectory() as td:
        path=pathlib.Path(td)/'access.log'
        with path.open('wb') as log:
            for sec in range(-300,59):
                log.write(busy_second(now+sec))
                if sec+1 in (0,15,30,45,59):
                    log.flush()
                    busy_scan(path,sec+1)
