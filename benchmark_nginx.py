#!/usr/bin/env python3
"""Isolated localhost-only benchmark. Does not read real logs or modify system Nginx."""
import collections, concurrent.futures, http.client, http.server, json, os, pathlib, resource, shutil, socket, socketserver, subprocess, tempfile, threading, time
src=(pathlib.Path(__file__).parent/'server_guard.sh').read_text().split("<<'PY'\n",1)[1].rsplit('\nPY\n',1)[0]
scope={'__name__':'fixture'}
exec(compile(src,'server_guard.sh','exec'),scope)
binary=shutil.which('nginx')
if not binary:
    raise SystemExit('nginx is required for isolated benchmark')
class Server(socketserver.ThreadingMixIn,http.server.HTTPServer):
    daemon_threads=True
    request_queue_size=128
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        route=self.path.split('?',1)[0]
        with self.server.lock: self.server.hits[route]+=1
        self.send_response(200); self.send_header('Content-Length','2'); self.end_headers(); self.wfile.write(b'ok')
    def log_message(self,*args): pass
def scenario(active,peer_case=False,group=False):
    with tempfile.TemporaryDirectory() as td:
        p=pathlib.Path(td)
        backend=Server(('127.0.0.1',0),Handler)
        backend.lock=threading.Lock(); backend.hits=collections.Counter()
        thread=threading.Thread(target=backend.serve_forever); thread.daemon=True; thread.start()
        sock=socket.socket(); sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]; sock.close()
        scope.update(POLICY='rate',RATE=2,OBSERVE=False)
        profile={'kind':'route','route':'/index.php'}
        if group: profile['peers']=['127.0.0.1','127.0.0.3']
        elif peer_case: profile['peer']='127.0.0.1'
        files=scope['behavior_config_files']('example.test',[profile],[(str(p/'snippet.conf'),('127.0.0.1',port))],[])
        (p/'map.conf').write_bytes(files[0][1] if active else b'')
        (p/'snippet.conf').write_bytes(files[1][1] if active else b'')
        (p/'nginx.conf').write_text('pid '+td+'/nginx.pid; error_log '+td+'/error.log; events { worker_connections 512; } http { access_log off; include '+td+'/map.conf; server { listen 127.0.0.1:'+str(port)+'; server_name example.test; include '+td+'/snippet.conf; location / { proxy_pass http://127.0.0.1:'+str(backend.server_port)+'; } } }')
        args=[binary,'-p',td+'/', '-c',str(p/'nginx.conf')]
        proc=None
        def request(path,i,source='127.0.0.1'):
            start=time.perf_counter()
            c=http.client.HTTPConnection('127.0.0.1',port,timeout=10,source_address=(source,0))
            try:
                c.request('GET',path+'?i='+str(i),headers={'Host':'example.test','User-Agent':'synthetic/'+str(i)})
                r=c.getresponse(); r.read(); return path,r.status,(time.perf_counter()-start)*1000,source
            finally: c.close()
        try:
            subprocess.check_call(args+['-t'])
            before=resource.getrusage(resource.RUSAGE_CHILDREN)
            proc=subprocess.Popen(args+['-g','daemon off; master_process off;'])
            for _ in range(50):
                try:
                    c=socket.create_connection(('127.0.0.1',port),.1); c.close(); break
                except OSError: time.sleep(.05)
            else: raise RuntimeError('nginx startup failed')
            workload=[]
            for i in range(120):
                workload.append(('/index.php',i,'127.0.0.3' if group and i%2 else '127.0.0.1'))
                if i%4==0: workload.append(('/normal.php',i))
                if i%12==0: workload.append(('/login.php',i))
                if (peer_case or group) and i%6==0: workload.append(('/index.php',i,'127.0.0.2'))
            begin=time.perf_counter()
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                results=list(pool.map(lambda x:request(*x),workload))
            elapsed=time.perf_counter()-begin
            counts=collections.Counter((path,status) for path,status,_,source in results if source!='127.0.0.2')
            same_route=collections.Counter(status for path,status,_,source in results if source=='127.0.0.2')
            lat=sorted(ms for _,_,ms,_ in results)
            assert counts[('/normal.php',200)]==30
            assert counts[('/login.php',200)]==10
            assert counts[('/index.php',200)]+counts[('/index.php',429)]==120
            assert backend.hits['/index.php']==counts[('/index.php',200)]+same_route[200]
            if peer_case or group: assert same_route=={200:20},same_route
            if active: assert counts[('/index.php',429)]>0
            else: assert counts[('/index.php',200)]==120
            proc.terminate(); proc.wait(timeout=5); proc=None
            after=resource.getrusage(resource.RUSAGE_CHILDREN)
            return {'mode':'rate' if active else 'baseline','scope':scope['route_scope'](profile),'requests':len(results),'backend_flood_hits':counts[('/index.php',200)],'same_route_other_source_200':same_route[200],'normal_hits':backend.hits['/normal.php'],'login_hits':backend.hits['/login.php'],'http429':counts[('/index.php',429)],'elapsed_s':round(elapsed,3),'p95_client_ms':round(lat[int(.95*(len(lat)-1))],2),'nginx_child_cpu_s':round(after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,4)}
        finally:
            if proc is not None:
                proc.terminate(); proc.wait(timeout=5)
            backend.shutdown(); backend.server_close(); thread.join(timeout=5)
a,b=scenario(False),scenario(True)
print('ISOLATED_BASELINE',json.dumps(a,sort_keys=True))
print('ISOLATED_PROTECTED',json.dumps(b,sort_keys=True))
print('BACKEND_FLOOD_REDUCTION_PCT',round(100*(a['backend_flood_hits']-b['backend_flood_hits'])/a['backend_flood_hits'],2))

pa,pb=scenario(False,True),scenario(True,True)
print('PEER_BASELINE',json.dumps(pa,sort_keys=True))
print('PEER_PROTECTED',json.dumps(pb,sort_keys=True))
print('PEER_BACKEND_FLOOD_REDUCTION_PCT',round(100*(pa['backend_flood_hits']-pb['backend_flood_hits'])/pa['backend_flood_hits'],2))

ga,gb=scenario(False,group=True),scenario(True,group=True)
print('GROUP_BASELINE',json.dumps(ga,sort_keys=True))
print('GROUP_PROTECTED',json.dumps(gb,sort_keys=True))
