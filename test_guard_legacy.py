#!/usr/bin/env python
# Standard library only, runs on Python 2.7 and 3. No real service operations.
from __future__ import print_function
import os, time
root=os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(root,'server_guard.sh'),'rb') as f: source=f.read().split(b"<<'PY'\n",1)[1].rsplit(b'\nPY\n',1)[0]
scope={'__name__':'fixture'}
eval(compile(source,'server_guard.sh:embedded','exec'),scope)
now=1797340800
stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(now))
ua='Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/89.0.4382.0 Safari/537.36'
lines=['192.0.2.%d - - [%s] "GET /viewforum.php?token=hidden HTTP/1.1" 200 100 "-" "%s"'%(i,stamp,ua) for i in range(1,151)]
result=scope['analyze'](lines,now)
assert result['total']==150 and len(result['selected'])==1
assert result['selected'][0]['ips']==150 and 'hidden' not in str(result)
assert scope['adaptive_rate'](result)>=2
assert scope['server_level_include']('server { include /x/a*; }','/x/a*')
assert not scope['server_level_include']('server { location / { include /x/a*; } }','/x/a*')
assert scope['valid_network']('2001:db8::/32')
assert not scope['valid_network']('192.0.2.1;')
scope['POLICY']='rate'
files=scope['config_files']('example.test',result['selected'],[('/tmp/test.conf',('127.0.0.1',80))])
assert b'limit_req_zone' in files[0][1] and b'limit_req_status 429' in files[1][1]
print('PASS: Python 2.7/3 parser, scope, profile analysis and rate configuration')
