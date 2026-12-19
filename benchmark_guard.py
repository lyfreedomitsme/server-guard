#!/usr/bin/env python3
"""Offline synthetic log benchmark; no network or system changes."""
import pathlib, time, resource, json, statistics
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
