#!/usr/bin/env python3
import os, pathlib, tempfile, time, subprocess, socket, unittest, io, shutil, pwd
from unittest.mock import patch
BASE=pathlib.Path(__file__).resolve().parent
scope={'__name__':'fixture'}
source=(BASE/'server_guard.sh').read_text().split("<<'PY'\n",1)[1].rsplit('\nPY\n',1)[0]
exec(compile(source,'server_guard.sh:embedded','exec'),scope)
UA='Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/89.0.4382.0 Safari/537.36'
NOW=1797340800
STAMP=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(NOW))
def line(ip, ua=UA,path='/viewforum.php?token=hidden',status='200',stamp=STAMP):
    return '%s - - [%s] "GET %s HTTP/1.1" %s 100 "-" "%s"'%(ip,stamp,path,status,ua)
class Tests(unittest.TestCase):
    def test_guide_safe_modes(self):
        for value,expected in [('1','3'),('2','1'),('',None),('y',None)]:
            with patch.dict(scope,tty_choice=lambda _:value):
                self.assertEqual(scope['guide_action']([1]),expected)
        with patch.dict(scope,SCAN_PARTIAL=True):
            self.assertIsNone(scope['guide_action']([1]))
        self.assertIsNone(scope['guide_action']([]))

    def test_guide_domain_gate(self):
        site=dict(domain='demo.test',requests=100,http_5xx=0,logged_ips=5,top_ip_requests=40,
                  source='frontend',boundaries=True,top_paths=[])
        report=dict(metrics={},services={'php':dict(new_seen=1),'apache':dict(new_seen=2),'mysql':dict(cpu_pct=3)},
                    coverage=dict(recognized=1,selected=1,omitted=0),partial=False)
        for changes,decision,expected in [({},'y','demo.test'),({},'',None),({'logged_ips':1},'y',None),
                ({'top_ip_requests':90},'y',None),({'source':'backend'},'y',None),
                ({'unparsed':1},'y',None),({'boundaries':False},'y',None),({'domain':None},'y',None)]:
            answers=iter(['1',decision])
            with patch.dict(scope,tty_choice=lambda _:next(answers)):
                self.assertEqual(scope['guide_select'](dict(report,sites=[dict(site,**changes)])),expected)

    def test_guide_integration(self):
        for choice,observe in [('1',True),('2',False),('',None)]:
            answers=iter(['4',choice])
            calls=[]
            candidate=dict(domain='demo.test',selected=[dict(name='test')],crawlers=[])
            with patch.object(scope['sys'],'argv',['guard']),patch.object(os,'geteuid',return_value=0),patch.dict(scope,
                    tty_choice=lambda _:next(answers),guide_select=lambda r:'demo.test',doctor_main=lambda *a,**kw:{},
                    inspect=lambda d:[(100,candidate)],print_platform=lambda:None,cpu=lambda:None,
                    managed_profiles=lambda d:[],preflight=lambda *a:calls.append(scope['OBSERVE']),
                    show_plan=lambda *a:None,confirm=lambda:False,apply=lambda *a,**kw:self.fail('unexpected apply')):
                scope['main']()
                self.assertEqual(calls,[] if observe is None else [observe])

    def test_doctor_system_and_tasks(self):
        a=dict(time=1,procs={},truncated=False,missed=0,cpu=[0]*8,tasks=200)
        b=dict(a,time=5,cpu=[20,0,45,35,0,0,0,0],tasks=503)
        m=scope['doctor_resources'](a,b,False)['metrics']
        self.assertEqual(m['tasks_s'],75.75)
        self.assertEqual(m['cpu_system_pct'],45.0)
    def setUp(self):
        scope.update(BACKEND='nginx',POLICY='block',RATE=5,ALLOW=[],TTL=0,EXTRA_INCLUDE=None,EXTRA_LOG=None,VERIFY_DNS=False,CF_CHECK=False,EXTERNAL_EXPIRY=False,WORDPRESS=False,OBSERVE=False,HISTORY=None,AUTO_SCAN=False,VERBOSE=True,PROXY_IP=None,QUICK=False,SCAN_SECONDS=20,SCAN_PARTIAL=False,MENU_HINTS=[])
    def test_fastpanel_39_sites_37_aliases(self):
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td)
            panel=root/'fastpanel2-sites'
            links=root/'www'
            panel.mkdir(); links.mkdir()
            paths=[]
            for i in range(39):
                name='s%d.test-frontend.access.log'%i
                target=panel/name
                target.write_text('test')
                paths.append(str(target))
                if i<37:
                    alias=links/name
                    alias.symlink_to(target)
                    paths.append(str(alias))
            # Map paths to the panel layout for discovery, leaving stat
            # and lstat semantics to the actual fixture filesystem.
            real_stat=os.stat; real_lstat=os.lstat
            mapped={('/var/log/fastpanel2-sites/user/' if pathlib.Path(p).parent==panel else '/var/www/user/data/logs/')+pathlib.Path(p).name:p for p in paths}
            with patch.object(scope['glob'],'glob',side_effect=lambda pat:list(mapped) if 'fastpanel2-sites' in pat else []),patch.object(os,'stat',side_effect=lambda p:real_stat(mapped[p])),patch.object(os,'lstat',side_effect=lambda p:real_lstat(mapped[p])):
                found=scope['discover_logs']('',int(time.time()))
                self.assertEqual(len(found),39)
                self.assertTrue(all(path.startswith('/var/log/fastpanel2-sites/') for _,_,path in found))
    def test_doctor_refuses_log_symlink_and_missing(self):
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td)
            target=root/'private'
            target.write_text('private data')
            alias=root/'access.log'; alias.symlink_to(target)
            for path,reason in [(alias,'symlink_refused'),(root/'missing','missing_or_rotated')]:
                with patch.dict(scope,{'EXTRA_LOG':str(path)}):
                    sites,partial=scope['doctor_sites']('secret.test',NOW,10,False)
                self.assertTrue(partial)
                self.assertEqual(sites[0]['error'],reason)
                self.assertNotIn('private',str(sites))
                self.assertNotIn(td,str(sites))
    def test_doctor_brief_all_logs_and_errors(self):
        sites=[dict(id=str(n),requests=n,wp_like=2,proxy_hits=1) for n in range(1,13)]
        sites.append({'error':'permission_denied'})
        totals=scope['doctor_http_totals'](sites)
        self.assertEqual(totals,{'requests':78,'wp_like':24,'proxy_hits':12})
        with patch.dict(scope,{'doctor_sites':lambda *args:(sites,True),
                'doctor_platform':lambda:dict(systemd=True,nginx=False,real_ip_seen=False,limit_req_seen=False)}),patch.object(time,'sleep'),patch('sys.stdout',new_callable=io.StringIO) as out:
            self.assertEqual(scope['doctor_main'](['--brief','--sample-seconds','1']),4)
            self.assertIn('LOG_ERRORS permission_denied=1',out.getvalue())
            self.assertEqual(out.getvalue().count('\nSITE '),10)
            self.assertIn('requests=78',out.getvalue())
            self.assertNotIn('  PATH ',out.getvalue())
    def test_doctor_coverage(self):
        entries=[{'parsed':1,'boundaries':True},{'error':'permission_denied'},{'parsed':2,'unparsed':1}]
        c=scope['doctor_coverage'](entries,{'selected':4,'omitted':9})
        self.assertEqual((c['recognized_pct'],c['failed'],c['not_scanned'],c['omitted'],c['windows_with_edges']),(50.,1,1,9,1))
    def test_doctor_proxy_volume_and_wp_status(self):
        rows=[]
        for code,path in [('403','/wp-example.php'),('444','/wp-login.php'),('200','/index.php'),('429','/hello.php')]:
            rows.append(line('192.0.2.7',path=path,status=code,stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(NOW-1))))
        got=scope['doctor_http'](rows,NOW,None,False,{},scope['ip_bytes']('192.0.2.7'))
        self.assertEqual((got['logged_ips'],got['peak_rps'],got['proxy_hits'],got['top_ip_requests']),(1,4,4,4))
        self.assertEqual((got['wp_like'],got['wp_denied'],got['http_4xx'],got['http_2xx']),(2,2,3,1))
        self.assertNotIn('192.0.2.7',str(got))
        self.assertNotIn('wp-login',str(got))
    def test_doctor_php_churn(self):
        a=dict(time=0,procs={},uptime_ticks=1000,missed=0,truncated=False)
        b=dict(a,time=.25,procs={(7,1010):('php',5,0)})
        c=dict(a,time=.5,procs={(7,1020):('php',10,0)})
        d=dict(a,time=1)
        with patch.object(os,'sysconf',return_value=100):
            _,usage,_,_=scope['doctor_activity'](a,[b,c,d])
        self.assertEqual(usage['php'],(15.,2))
        self.assertEqual(scope['doctor_service']('php-cgi'),'php')
        self.assertEqual(scope['doctor_service']('php-fpm8.4'),'php-fpm')
    def test_doctor_raid_status(self):
        with patch.dict(scope,{'doctor_read':lambda p:'md0 : active raid1 sda sdb\n [2/1] [U_]\n recovery = 7%'}):
            self.assertEqual(scope['doctor_raid'](),{'arrays':1,'degraded':1,'activity':'recovery'})
    def test_doctor_db_status_local_only(self):
        def check(argv):
            self.assertIn('--protocol=socket',argv)
            self.assertIn('--no-defaults',argv)
            self.assertTrue(argv[-1].startswith('SHOW GLOBAL STATUS'))
            return 0,'Questions\t100\nUptime\t200\nSecret\tprivate',''
        with patch.object(os,'access',return_value=True),patch.dict(scope,{'doctor_check':check}):
            a=scope['doctor_db']()
        self.assertNotIn('Secret',a)
        b=dict(a,Questions=130,_time=a['_time']+3)
        self.assertEqual(scope['doctor_db_rates'](a,b)['Questions_s'],10)
        self.assertNotIn('Questions_s',scope['doctor_db_rates'](a,dict(b,Uptime=1)))
    def test_doctor_proc_stats_and_pid_reuse(self):
        raw='41 (php-fpm8.4) '+' '.join(['S']+['0']*10+['50','25']+['0']*6+['999','0','256'])
        self.assertEqual(scope['doctor_proc'](raw),((41,999),'php-fpm',75,256))
        self.assertEqual(scope['doctor_proc'](raw.replace('php-fpm8.4','strange ) comm'))[1],'other')
        a=dict(time=1,procs={(41,999):('php-fpm',75,256),(2,5):('mysql',1,20)},
               truncated=False,missed=0,cpu=[0]*8,pgpgin=500)
        b=dict(a,time=2,procs={(41,999):('php-fpm',175,256),(2,6):('mysql',500,20)},
               cpu=[20,0,10,60,5,0,0,5],pgpgin=600,SwapTotal=2048,SwapFree=1024)
        with patch.object(os,'sysconf',side_effect=lambda key:100 if key=='SC_CLK_TCK' else 4096),patch.dict(scope,{'available_cpus':lambda:2}):
            r=scope['doctor_resources'](a,b,False)
        self.assertEqual(r['processes_unmatched'],1)
        self.assertEqual(r['services']['php-fpm']['cpu_pct'],100.)
        self.assertEqual(r['services']['mysql']['cpu_pct'],0.)
        self.assertEqual(r['metrics']['cpu_busy_pct'],30.)
        self.assertEqual(r['metrics']['iowait_pct'],5.)
        self.assertEqual(r['metrics']['swap_used_mib'],1.)
        self.assertEqual(r['metrics']['read_kib_s'],100.)
        self.assertNotIn('comm',r['top'][0])
    def test_doctor_http_timing_and_privacy(self):
        def row(sec,path='/secret.php?access_token=SENSITIVE',status='200'):
            stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(NOW+sec))
            return line('192.0.2.17','PRIVATEUA',path,status,stamp)
        lines=[row(-60,status='503')+' rt=2.500 urt=2.000',row(-2,status='429')+' rt=0.005 urt=-',
               row(-1,'/fast.php')+' rt=0.002 urt=0.001',row(-3,'/fast.php'),row(-61),row(0),'garbage']
        for local in (True,False):
            r=scope['doctor_http'](lines,NOW,None,local,{})
            self.assertTrue(r['boundaries'])
            self.assertEqual((r['requests'],r['http_429'],r['http_5xx'],r['unparsed']),(4,1,1,1))
            self.assertEqual((r['rt_samples'],r['urt_samples'],r['rt_p95_ms']),(3,2,2500))
            self.assertEqual(r['top_paths'][0].get('path'),'/secret.php' if local else None)
            for value in ('SENSITIVE','PRIVATEUA','192.0.2.17'): self.assertNotIn(value,str(r))
            if not local: self.assertNotIn('secret.php',str(r))
    def test_doctor_plain_combined_no_fake_latency(self):
        stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(NOW-1))
        row=line('192.0.2.10',stamp=stamp)
        r=scope['doctor_http']([row,row+' rt=NaN',row+' rt=0.1 urt=0.2, 0.3'],NOW,None,False,{})
        self.assertEqual(r['rt_samples'],0)
        self.assertNotIn('rt_p95_ms',r)
        self.assertFalse(r['boundaries'])
    def test_doctor_shared_log_is_not_a_domain(self):
        stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(NOW-1))
        with tempfile.NamedTemporaryFile() as f:
            f.write((line('192.0.2.1',stamp=stamp)+'\n').encode())
            f.flush()
            original=scope['regular_open']
            st=os.stat(f.name)
            with patch.dict(scope,{'discover_logs':lambda *a,**kw:[], 'regular_open':lambda path:original(f.name)}),patch.object(os,'stat',return_value=st):
                sites,partial=scope['doctor_sites']('',int(st.st_mtime),10,True)
                self.assertTrue(sites and all(s['shared_log'] and 'domain' not in s for s in sites))
                self.assertFalse(scope['doctor_sites']('unrelated.test',NOW,10,True)[0])
    def test_doctor_busy_log(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'private.log'
            with p.open('w') as f:
                for sec in range(-60,0):
                    stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(NOW+sec))
                    f.write((line('192.0.2.15',stamp=stamp)+' rt=0.003 urt=0.001\n')*1700)
            with patch.dict(scope,{'EXTRA_LOG':str(p)}):
                sites,partial=scope['doctor_sites']('private.test',NOW,20,False)
            self.assertFalse(partial)
            self.assertEqual(sites[0]['requests'],102000)
            self.assertTrue(sites[0]['boundaries'])
            self.assertEqual(sites[0]['urt_p95_ms'],1.)
            self.assertNotIn('private',str(sites))
    def test_doctor_compare_limits(self):
        old={'schema':scope['DOCTOR_SCHEMA'],'epoch':NOW-60,'metrics':{'load_1m':9,'cpu_busy_pct':'secret'},
             'sites':[{'id':'site','boundaries':True,'requests':10}],'boot_id':'boot'}
        now=dict(old,metrics={'load_1m':4,'cpu_busy_pct':50},services={},epoch=NOW,
                 sites=[{'id':'site','boundaries':True,'requests':7}])
        diff=scope['doctor_diff'](now,old)
        self.assertEqual(diff['system'],{'load_1m':-5})
        self.assertEqual(diff['sites']['site']['requests'],-3)
        for override in ({'epoch':NOW-10},{'sites':[dict(old['sites'][0],unparsed=1)]}):
            self.assertFalse(scope['doctor_diff'](now,dict(old,**override))['sites'])
        with self.assertRaises(scope['GuardError']): scope['doctor_diff'](now,dict(old,boot_id='other'))
    def test_doctor_cli_json_no_mutations(self):
        import json
        with tempfile.TemporaryDirectory() as td:
            path=pathlib.Path(td)/'private.log'
            path.write_text('broken secret\n')
            argv=['guard','--doctor','--json','--domain','private.test','--log',str(path)]
            def forbidden(*args): self.fail('unexpected action')
            with patch.object(scope['sys'],'argv',argv),patch.dict(scope,{'apply':forbidden,'state_setup':forbidden,
                    'rollback':forbidden,'print_platform':forbidden,'doctor_platform':lambda:dict(systemd=True,nginx=False,real_ip_seen=False,limit_req_seen=False)}),patch.object(time,'sleep'),patch('sys.stdout',new_callable=io.StringIO) as out:
                self.assertEqual(scope['main'](),4)
                data=json.loads(out.getvalue())
                self.assertTrue(data['partial'])
                self.assertEqual(data['sites'][0]['error'],'unrecognized_or_empty')
                self.assertNotIn('private.test',out.getvalue())
                self.assertEqual(len(list(path.parent.iterdir())),1)
            with self.assertRaises(scope['GuardError']): scope['doctor_baseline'](str(path))
    def test_doctor_rejects_other_modes(self):
        for extra in (['--apply'],['--rollback','example.test'],['--yes'],['--log','/tmp/log'],['--expire-only'],['--cloudflare-check']):
            with patch.object(scope['sys'],'argv',['guard','--doctor']+extra),self.assertRaises(SystemExit) as exc:
                scope['main']()
            self.assertEqual(exc.exception.code,2)
    def test_doctor_platform_read_only(self):
        calls=[]
        def cmd(argv,seconds):
            calls.append(argv)
            if argv==['nginx','-v']: return 0,'','nginx version: nginx/1.26.3'
            return 0,'active',''
        with patch.dict(scope,{'command':cmd,'read_bytes':lambda *a:b'limit_req zone=old;\nreal_ip_header X-Test;'}),patch.object(os,'access',return_value=True),patch.object(os.path,'isdir',return_value=True):
            r=scope['doctor_platform']()
        self.assertTrue(r['limit_req_seen'] and r['real_ip_seen'] and r['observe_version_ok'])
        self.assertTrue(all(c[:2]==['systemctl','is-active'] or c==['nginx','-v'] for c in calls))
    def test_deferred_signal_enters_rollback(self):
        import signal
        previous=signal.getsignal(signal.SIGTERM)
        seen=[]
        with self.assertRaises(KeyboardInterrupt):
            with scope['defer_interrupt']():
                os.kill(os.getpid(),signal.SIGTERM)
                seen.append('critical section completed')
        self.assertEqual(seen,['critical section completed'])
        self.assertEqual(signal.getsignal(signal.SIGTERM),previous)
    def test_reload_command_allow_only_conventional_actions(self):
        def info(path,tail):
            return 'ExecReload={ path='+path+' ; argv[]='+path+' '+tail+' ; ignore_errors=no ; start_time=[n/a] ; }'
        binary='/usr/sbin/nginx'
        scope['validate_reload_command'](info(binary,'-s reload'),binary)
        scope['validate_reload_command'](info(binary,'-g daemon on; master_process on; -s reload'),binary)
        scope['validate_reload_command'](info('/bin/kill','-s HUP $MAINPID'),binary)
        for path,tail in [('/bin/sh','-c reboot'),(binary,'-s stop'),(binary,'-c /tmp/other.conf -s reload'),('/bin/kill','-9 $MAINPID')]:
            with self.assertRaises(scope['GuardError']): scope['validate_reload_command'](info(path,tail),binary)
    @unittest.skipUnless(os.geteuid()==0,'requires root-owned transaction files')
    def test_failed_rollback_reload_keeps_removed_files_and_journal(self):
        import json
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td); conf=p/'managed.conf'; journal=p/'example.test.json'
            conf.write_bytes(b'owned')
            journal.write_text(json.dumps({'domain':'example.test','backend':'nginx','phase':'active','files':[[str(conf),'owned']]})); journal.chmod(0o600)
            def reload_fail(backend): scope['fail']('injected reload failure')
            with patch.dict(scope,{'STATE':td,'trusted_dir':lambda p:None,'backend_test':lambda b:'nginx','backend_reload':reload_fail}):
                with self.assertRaises(scope['GuardError']): scope['rollback']('example.test')
                self.assertFalse(conf.exists()); self.assertTrue(journal.exists())
                with patch.dict(scope,{'backend_reload':lambda b:None}): scope['rollback']('example.test')
                self.assertFalse(conf.exists()); self.assertFalse(journal.exists())
    @unittest.skipUnless(os.geteuid()==0,'requires root-owned transaction files')
    def test_partial_apply_write_failure_rolls_back(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td); one=str(p/'first.conf'); two=str(p/'second.conf'); journal=p/'example.test.json'
            files=[(one,b'first'),(two,b'second')]
            real_atomic=scope['atomic_new']
            def inject(path,data,mode=0o644):
                if path==two: raise OSError('injected write failure')
                real_atomic(path,data,mode)
            plan=('hash',[(one,('127.0.0.1',80))],files)
            with patch.dict(scope,{'STATE':td,'trusted_dir':lambda p:None,'preflight':lambda *a:plan,'atomic_new':inject,'http_probe':lambda *a:'200 0.1','cpu':lambda:None,'backend_reload':lambda *a:self.fail('reload before all writes')}):
                with self.assertRaises(OSError): scope['apply']('example.test',[{'ua':UA,'route':'/viewforum.php'}],[])
            self.assertFalse(os.path.exists(one)); self.assertFalse(os.path.exists(two)); self.assertFalse(journal.exists())
    def test_busy_log_preserves_signature_cap_and_completed_minutes(self):
        def rows(offset):
            for minute in range(-5,1):
                stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime((NOW//60+minute)*60))
                for i in range(12000 if minute else offset*200):
                    yield line('192.0.2.%d'%(1+i%100),'client/%d'%(i%80),'/index.php',stamp=stamp)
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'busy.log'
            p.write_text('\n'.join(rows(55))+'\nunfinished')
            now=NOW//60*60+55
            def scan(lines,depth): return scope['behavioral_candidates'](lines,now,depth=depth)
            basic,profiles,depth=scope['live_sample'](str(p),now,consume=scan)
            self.assertEqual(len(basic),10000)
            self.assertEqual(depth['lines'],71000)
            self.assertEqual(depth['minutes'],5)
            self.assertTrue(depth['extended'])
            self.assertEqual(profiles[0]['requests'],60000)
            self.assertEqual(profiles[0]['measurement']['requests'],60000)
            self.assertEqual(scope['sample_file'](str(p)),basic)
            with self.assertRaises(scope['ScanDeadline']):
                scope['live_sample'](str(p),NOW,-1)
    def test_streaming_1700_rps_preserves_control_traffic(self):
        # 100 clients at 16/17 rps, a control at 5 rps and a separate catalog.
        base=NOW//60*60
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'access.log'
            with p.open('w') as f:
                for sec in range(-120,0):
                    stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(base+sec))
                    batch=[line('192.0.2.%d'%(1+i),'client/%d'%i,'/index.php',stamp=stamp)+'\n' for i in range(100)]
                    f.writelines(batch*16+batch[:90])
                    for path in ('/index.php','/catalog.php'):
                        f.write((line('192.0.2.200','visitor',path,stamp=stamp)+'\n')*5)
            def scan(lines,depth):
                self.assertIs(iter(lines),lines)
                return scope['behavioral_candidates'](lines,base,group_sources=True,depth=depth)
            basic,profiles,depth=scope['live_sample'](str(p),base,consume=scan)
            self.assertEqual(len(basic),10000)
            self.assertEqual((depth['lines'],depth['minutes']),(204000,2))
            self.assertEqual(len(profiles),1)
            g=profiles[0]
            self.assertFalse(g['early'])
            self.assertEqual(len(g['peers']),100)
            self.assertNotIn('192.0.2.200',g['peers'])
            self.assertEqual(g['route_requests'],203400)
            self.assertEqual(g['measurement']['codes'],{'200':202800})
            self.assertEqual(g['requests'],202800)
    def test_rapid_windows_at_arbitrary_seconds(self):
        for offset in (0,1,14,30,59):
            now=NOW//60*60+offset
            rows=[]
            for sec in range(-15,0):
                stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(now+sec))
                rows.extend([line('192.0.2.1',path='/news.php',stamp=stamp)]*60)
                rows.extend([line('192.0.2.2',path='/news.php',stamp=stamp)]*40)
                rows.extend([line('192.0.2.3',path='/news.php',stamp=stamp)]*5)
            diag={}
            g=scope['behavioral_candidates'](rows,now,diagnostics=diag,group_sources=True)[0]
            self.assertTrue(g['early'])
            self.assertEqual(diag['rapid'],['/news.php'])
            self.assertEqual(g['peers'],['192.0.2.1','192.0.2.2'])
            self.assertNotIn('measurement',g)
            self.assertEqual(g['peak'],500)
            self.assertEqual(g['requests'],1500)
    def test_short_burst_protected_paths_and_future_do_not_trigger_rapid(self):
        now=NOW//60*60+35
        for path,seconds in [('/news.php',[-1]),('/news.php',[-14,-9,-4]),
                             ('/news.php',range(15)),('/login.php',range(-15,0)),
                             ('/news.php?token=hidden',range(-15,0))]:
            rows=[]
            for sec in seconds:
                stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(now+sec))
                rows.extend([line('192.0.2.10',path=path,stamp=stamp)]*500)
            self.assertFalse(scope['behavioral_candidates'](rows,now))
    def test_rapid_cannot_enforce_or_widen(self):
        result={'domain':'example.test','selected':[dict(kind='route',early=True,route='/news.php')],'crawlers':[]}
        argv=['guard','--apply','--domain','example.test','--rate','5']
        with patch.object(os,'geteuid',return_value=0),patch.dict(scope,{
                'inspect':lambda *a,**kw:[(300,result)],'detect_backend':lambda:'nginx','print_platform':lambda:None,
                'preflight':lambda *a:self.fail('early enforcement must stop before planning'),
                'state_setup':lambda:self.fail('must not write')}):
            with patch.object(scope['sys'],'argv',argv): self.assertEqual(scope['main'](),5)
            for flag in ('--yes','--shared-route'):
                with patch.object(scope['sys'],'argv',argv+[flag]),self.assertRaises(scope['GuardError']): scope['main']()
    def test_slow_repeaters_never_form_shared_group(self):
        rows=[]
        for minute in (-2,-1):
            for sec in range(20):
                stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime((NOW//60+minute)*60+sec))
                for i in range(24):
                    rows.extend([line('192.0.2.%d'%(i+1),'ua/%d'%i,'/news.php',stamp=stamp)]*5)
        g=scope['behavioral_candidates'](rows,NOW,group_sources=True)[0]
        self.assertNotIn('peers',g)
    def test_stream_resource_ceiling_never_allows_partial_rule(self):
        with patch.dict(scope,{'ROUTE_MAX_KEYS':5}):
            stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(NOW-60))
            with self.assertRaises(scope['RouteCapacity']):
                scope['behavioral_candidates']([line('192.0.2.%d'%i,path='/news.php',stamp=stamp) for i in range(1,8)],NOW)
    def test_cpu_capacity_and_pressure(self):
        def files(path,*args):
            if path=='/proc/self/cgroup': return io.StringIO('0::/parent/leaf\n')
            if path=='/sys/fs/cgroup/parent/cpu.max': return io.StringIO('150000 100000')
            if path=='/sys/fs/cgroup/parent/leaf/cpu.max': return io.StringIO('max 100000')
            raise OSError()
        with patch('builtins.open',files),patch.object(os,'sched_getaffinity',return_value=set(range(4))),patch.object(os,'getloadavg',return_value=(3,2,1)):
            self.assertEqual(scope['available_cpus'](),1.5)
            with patch('sys.stdout',new_callable=io.StringIO) as out:
                scope['load_report']()
                self.assertIn('LOAD_PER_CPU=2.00',out.getvalue())
        with patch('builtins.open',side_effect=OSError()),patch.object(os,'sched_getaffinity',return_value={1}):
            self.assertEqual(scope['available_cpus'](),1)
    def test_extended_limits_and_long_partial_records(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'access.log'
            p.write_bytes(b'old\n'+b'a'*300000+b'\nnew\n'+b'b'*300000)
            self.assertEqual(scope['sample_file'](str(p)),['old','new'])
            p.write_bytes(b'one\ntwo\nthree\nfour\nfive\n')
            with patch.dict(scope,{'MAX_LINES':2,'ROUTE_MAX_LINES':4}):
                basic,extended,depth=scope['live_sample'](str(p),NOW,consume=lambda rows,d:list(rows)[::-1])
                self.assertEqual(basic,['four','five'])
                self.assertEqual(extended,['two','three','four','five'])
                self.assertTrue(depth['limited'])
            with patch.dict(scope,{'MAX_BYTES':12,'ROUTE_MAX_BYTES':18}):
                basic,extended,depth=scope['live_sample'](str(p),NOW,consume=lambda rows,d:list(rows)[::-1])
                self.assertEqual(basic,['four','five'])
                self.assertEqual(extended,['three','four','five'])
                self.assertLessEqual(depth['bytes'],18)
    def test_multi_route_is_diagnostic_only(self):
        rows=[]
        for minute in range(-5,0):
            stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime((NOW//60+minute)*60))
            rows.extend(line('192.0.2.1',path='/item%d.php'%(i%10),stamp=stamp) for i in range(300))
        diagnostics={}
        self.assertEqual(scope['behavioral_candidates'](rows,NOW,diagnostics=diagnostics),[])
        self.assertEqual(diagnostics['multi'],(10,1500))
    def test_route_default_and_panel_bucket(self):
        with patch.dict(scope,{'POLICY':'rate'}):
            targets=[('/etc/nginx/site.d/example.test/rule.conf',('127.0.0.1',80))]
            for extra,expected in [({},b'$binary_remote_addr;'),({'shared_route':True},b'flood;'),({'peer':'192.0.2.1'},b'flood;')]:
                rule=dict(extra,kind='route',route='/index.php')
                normal=scope['behavior_config_files']('example.test',[rule],targets,[])[0][1]
                panel=scope['fastpanel_config_files']('example.test',[rule],targets,[])[0][1]
                self.assertIn(expected,normal)
                self.assertIn(normal,panel)
                self.assertIn(b'limit_req zone=',panel)
                self.assertIn(b'$server_name:$host:',panel)
                self.assertIn(b'default "";',panel)
            with self.assertRaises(scope['GuardError']):
                scope['behavior_config_files']('example.test',[dict(rule,shared_route=True)],targets,[])
    def test_explicit_route_matches_measurement_and_never_falls_back(self):
        paths=[dict(kind='route',route=p,measurement={'requests':n},early=False,requests=n)
               for p,n in [('/catalog.php',7000),('/index.php',2000)]]
        data={'domain':'example.test','selected':paths[:1],'behavior':paths,
              'measurement':paths[0]['measurement'],'crawlers':[]}
        plans=[]
        args=['guard','--dry-run','--domain','example.test','--rate','2']
        with patch.dict(scope,{'inspect':lambda d:[(7000,data)],'detect_backend':lambda:'nginx',
                'print_platform':lambda:None,'preflight':lambda *a:('digest',[],[]),
                'show_plan':lambda result,*a:plans.append(result),'state_setup':lambda:self.fail('write')}):
            for extra in [[],['--route','/other.php']]:
                with patch.object(scope['sys'],'argv',args+extra): self.assertEqual(scope['main'](),3)
            self.assertFalse(plans)
            with patch.object(scope['sys'],'argv',args+['--route','/index.php']):
                self.assertIsNone(scope['main']())
                self.assertEqual(plans[0]['selected'],paths[1:])
                self.assertEqual(plans[0]['measurement'],{'requests':2000})
                data['selected']=[{'ua':'other'}]
                self.assertEqual(scope['main'](),3)
                self.assertEqual(len(plans),1)
    def test_route_selector_scope(self):
        for extra in [['--route','/login.php'],['--route','/index.php?t=1'],
                      ['--route','/index.php','--yes'],['--route','/index.php','--php-only']]:
            with patch.object(scope['sys'],'argv',['guard','--apply','--domain','example.test']+extra),self.assertRaises(SystemExit) as exc:
                scope['main']()
            self.assertEqual(exc.exception.code,2)
    def test_menu_multiple_routes(self):
        routes=[dict(kind='route',route=p,requests=500,early=early)
                for p,early in [('/catalog.php',False),('/index.php',True)]]
        data={'domain':'example.test','selected':routes[:1],'behavior':routes,'measurement':{'requests':500},'crawlers':[]}
        with patch.dict(scope,{'managed_profiles':lambda d:[],'POLICY':'rate','BACKEND':'nginx','tty_choice':lambda p:''}):
            self.assertIsNone(scope['interactive_menu']('',[(500,data)],True,'1'))
            scope['tty_choice']=lambda p:'2'
            got=scope['interactive_menu']('',[(500,data)],True,'1')
            self.assertEqual(got['selected'],routes[1:])
            self.assertIsNone(got['measurement'])
            self.assertTrue(scope['OBSERVE'])
    def test_shared_route_requires_explicit_choice(self):
        args=['guard','--apply','--domain','example.test','--rate','5','--shared-route']
        for argv in [args+['--yes'],args[:4]+args[6:],args+['--proxy-ip','192.0.2.1'],args+['--allow','192.0.2.1'],args[:2]+args[4:]]:
            with patch.object(scope['sys'],'argv',argv),self.assertRaises(SystemExit) as exc: scope['main']()
            self.assertEqual(exc.exception.code,2)
        profile={'kind':'route','route':'/index.php'}
        result={'domain':'example.test','selected':[profile],'crawlers':[]}
        with patch.object(scope['sys'],'argv',args),patch.object(os,'geteuid',return_value=0),patch.dict(scope,{
                'inspect':lambda d:[(100,result)],'detect_backend':lambda:'nginx','print_platform':lambda:None,
                'preflight':lambda *a:('digest',[],[]),'show_plan':lambda *a:None,'tty_choice':lambda p:'y',
                'confirm':lambda:self.fail('ordinary Y is insufficient'),'state_setup':lambda:self.fail('write')}):
            self.assertEqual(scope['main'](),6)
            self.assertTrue(profile['shared_route'])
            profile['peer']='192.0.2.1'
            with self.assertRaises(scope['GuardError']): scope['main']()
    def test_apply_cli_status(self):
        result={'domain':'example.test','selected':[{'ua':UA,'peak':50}],'crawlers':[]}
        with patch.object(scope['sys'],'argv',['guard','--apply']),patch.object(os,'geteuid',return_value=0),patch.dict(scope,{
                'detect_backend':lambda:'nginx','print_platform':lambda:None,'cpu':lambda:None,
                'show_plan':lambda *a:None,'preflight':lambda *a:scope['fail']('test refusal'),
                'state_setup':lambda:self.fail('must not change state')}):
            with patch.dict(scope,{'inspect':lambda d:[]}): self.assertEqual(scope['main'](),3)
            with patch.dict(scope,{'inspect':lambda d:[(100,result)]}): self.assertEqual(scope['main'](),5)
    def test_behavior_high_volume_single_source_without_5xx(self):
        rows=[]
        for m in range(-5,0):
            stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime((NOW//60+m)*60+10))
            rows.extend(line('192.0.2.10','agent/%d'%i,path='/index.php?i=1',stamp=stamp) for i in range(250))
            rows.extend(line('192.0.2.11',path='/index.php?rest_route=/api',stamp=stamp) for _ in range(20))
        got=scope['behavioral_candidates'](rows,NOW)
        self.assertEqual(len(got),1); self.assertEqual(got[0]['peer'],'192.0.2.10')
        self.assertEqual(got[0]['requests'],1250)
        self.assertFalse(scope['behavior_query_safe']('/index.php?rest_route=/api'))
        self.assertFalse(scope['behavior_query_safe']('/index.php?%72est_route=/api'))
    def test_global_http_slot_isolation(self):
        root='# configuration file /etc/nginx/nginx.conf:\nevents {} http { include /etc/nginx/conf.d/*.conf; }\n'
        with patch.dict(scope,{'trusted_dir':lambda p:None}):
            self.assertEqual(scope['global_http_slot'](root,'example.test'),'/etc/nginx/conf.d')
            self.assertEqual(scope['global_http_slot'](root.replace('/etc/nginx/conf.d','/www/server/panel/vhost/nginx'),'example.test'),'/www/server/panel/vhost/nginx')
            with self.assertRaises(scope['GuardError']): scope['global_http_slot'](root.replace('http {','stream {'),'example.test')
            with self.assertRaises(scope['GuardError']): scope['global_http_slot'](root.replace('events {}','stream { include /etc/nginx/conf.d/*.conf; } events {}'),'example.test')
    def test_panel_adapter_known_layout_fixtures(self):
        for p in ('/www/server/panel/vhost/nginx/example.test.conf','/home/user/conf/web/example.test/nginx.conf','/home/user/conf/web/nginx.example.test.conf'):
            dump='# configuration file '+p+':\nserver { listen 80; server_name example.test; root /var/www/example.test; }\n'
            self.assertEqual(scope['fastpanel_targets'](dump,'example.test'),[(p,('127.0.0.1',80))])
            with self.assertRaises(scope['GuardError']): scope['fastpanel_targets'](dump.replace('server_name example.test','server_name example.test other.test'),'example.test')
    def test_runtime_refuses_different_master(self):
        with patch.dict(scope,{'required':lambda *a:'MainPID=123','read_bytes':lambda *a:b'nginx: master process /usr/sbin/nginx -c /tmp/custom.conf'}), patch.object(os,'readlink',return_value='/tmp/other/nginx'):
            with self.assertRaises(scope['GuardError']): scope['validate_nginx_runtime']()
    def test_route_sample_status_and_window(self):
        def stamp(minute): return time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime((NOW//60+minute)*60))
        rows=[line('192.0.2.1',path='/index.php',stamp=stamp(-6))]
        rows += [line('192.0.2.1',path='/index.php?i=hidden',stamp=stamp(-5),status='429')]
        rows += [line('192.0.2.1',path='/index.php',stamp=stamp(-1),status='200')]
        rows += [line('192.0.2.1',path='/index.php',stamp=stamp(-1),status='503')]
        rows += [line('192.0.2.1',path='/login.php',stamp=stamp(-1))]
        rows += [line('192.0.2.1',path='/index.php',stamp=stamp(0))]
        a=scope['route_sample'](rows,NOW,'/index.php')
        self.assertEqual(a['codes'],{'429':1,'200':1,'503':1})
        self.assertTrue(a['boundary_coverage']); self.assertNotIn('hidden',str(a))
        self.assertFalse(scope['route_sample'](rows[2:4],NOW,'/index.php')['boundary_coverage'])
    def test_measurement_menu_read_only(self):
        choices=['2','7']; calls=[]
        with patch.dict(scope,{'tty_choice':lambda p:choices.pop(0),'measurement_report':calls.append,'state_setup':lambda:self.fail('write')}):
            self.assertIsNone(scope['startup_menu']('example.test'))
        self.assertEqual(calls,['example.test'])
    def test_behavior_rotating_clients_and_prior_traffic(self):
        def stamp(minute): return time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime((NOW//60+minute)*60+10))
        rows=[]
        for m in range(-20,-5):
            rows.extend(line('192.0.2.1',path='/index.php',stamp=stamp(m)) for _ in range(10))
        for m in range(-5,0):
            rows.extend(line('192.0.2.%d'%(1+i%200),'Agent/%d'%i,path='/index.php',status='503' if i%5==0 else '200',stamp=stamp(m)) for i in range(180))
            rows.extend(line('192.0.2.1',path='/admin/index.php',stamp=stamp(m)) for _ in range(200))
        got=scope['behavioral_candidates'](rows,NOW)
        self.assertEqual(len(got),1); self.assertEqual(got[0]['route'],'/index.php')
        self.assertEqual(got[0]['requests'],900)
        self.assertEqual(got[0]['baseline_rpm'],10)
        self.assertEqual(got[0]['suggested_rate'],2)
    def test_behavior_single_logged_source_and_exclusions(self):
        rows=[]
        for m in range(-5,0):
            stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime((NOW//60+m)*60+10))
            rows.extend(line('192.0.2.10','client/%d'%i,path='/forum.php',status='503',stamp=stamp) for i in range(180))
            rows.extend(line('192.0.2.10',path='/login.php',stamp=stamp) for _ in range(200))
            rows.extend(line('192.0.2.10',path='/api/foo.php',stamp=stamp) for _ in range(200))
        got=scope['behavioral_candidates'](rows,NOW)
        self.assertEqual([x['route'] for x in got],['/forum.php'])
        self.assertEqual(got[0]['ips'],1); self.assertIsNone(got[0]['baseline_rpm'])
        self.assertFalse(scope['behavioral_candidates']([line('192.0.2.10',path='/forum.php')]*900,NOW))
    def test_repeated_source_rule_and_measurement(self):
        rows=[]
        for minute in (-2,-1):
            stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime((NOW//60+minute)*60))
            for offset in (0,5,10):
                stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime((NOW//60+minute)*60+offset))
                for ip in ['192.0.2.1','2001:db8::1']:
                    rows.extend(line(ip,'client/%d'%i,'/news.php','503',stamp) for i in range(50))
            rows.extend([line('192.0.2.2',path='/news.php',stamp=stamp)]*4)
        rows.extend([line('192.0.2.3',path='/news.php',stamp=stamp)]*30)
        profile=scope['behavioral_candidates'](rows,NOW,group_sources=True)[0]
        self.assertEqual(profile['peers'],['192.0.2.1','2001:db8::1'])
        self.assertEqual(profile['requests'],600)
        self.assertEqual(scope['route_sample'](rows,NOW,'/news.php',peers=profile['peers'])['codes'],{'503':600})
        self.assertNotIn('peers',scope['behavioral_candidates'](rows,NOW)[0])
        with patch.dict(scope,{'POLICY':'rate'}):
            targets=[('site.conf',('127.0.0.1',80))]
            config=scope['behavior_config_files']('example.test',[profile],targets,[])[0][1]
            self.assertIn(b'2001:db8::1 1;',config)
            self.assertNotIn(b'192.0.2.2',config)
            for peers in ([],['192.0.2.1'],['192.0.2.1']*2,['192.0.2.1','192.0.2.0/24'],['192.0.2.%d'%i for i in range(129)]):
                with self.assertRaises(scope['GuardError']):
                    scope['behavior_config_files']('example.test',[dict(profile,peers=peers)],targets,[])
    def test_group_scope_never_falls_back(self):
        args=['guard','--apply','--domain','example.test','--rate','5','--shared-sources']
        with patch.object(scope['sys'],'argv',args),patch.object(os,'geteuid',return_value=0),patch.dict(scope,{
                'inspect':lambda *a,**kw:[(300,{'domain':'example.test','selected':[{'kind':'route'}],'crawlers':[]})],
                'detect_backend':lambda:'nginx','print_platform':lambda:None,
                'preflight':lambda *a:self.fail('refuse before planning')}):
            with self.assertRaisesRegex(scope['GuardError'],'No fallback'): scope['main']()
    def test_behavior_route_policy_live_nginx(self):
        if not pathlib.Path('/usr/sbin/nginx').exists(): self.skipTest('nginx missing')
        for observe,extra,other_status in [(True,{},'200'),(False,{},'200'),
                (False,{'shared_route':True},'429'),(False,{'peers':['127.0.0.1','127.0.0.3']},'200')]:
            with tempfile.TemporaryDirectory() as td:
                p=pathlib.Path(td); (p/'www').mkdir()
                for name in ('index.php','other.php','login.php'): (p/'www'/name).write_text('ok')
                sock=socket.socket(); sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]; sock.close()
                with patch.dict(scope,{'POLICY':'rate','RATE':1,'OBSERVE':observe}):
                    files=scope['behavior_config_files']('example.test',[dict(extra,kind='route',route='/index.php')],[(str(p/'snippet.conf'),('127.0.0.1',port))],[])
                (p/'map.conf').write_bytes(files[0][1]); (p/'snippet.conf').write_bytes(files[1][1])
                loc=' location / { root '+td+'/www; } '
                (p/'nginx.conf').write_text('pid '+td+'/nginx.pid; error_log '+td+'/error.log; events {} http { access_log off; include '+td+'/map.conf; server { listen 127.0.0.1:'+str(port)+'; server_name example.test; include '+td+'/snippet.conf; '+loc+' } server { listen 127.0.0.1:'+str(port)+'; server_name other.test; '+loc+' } }')
                args=['/usr/sbin/nginx','-p',td+'/', '-c',str(p/'nginx.conf')]
                subprocess.check_call(args+['-t']); proc=subprocess.Popen(args+['-g','daemon off; master_process off;'])
                try:
                    time.sleep(.2)
                    def req(host,path,ua,source='127.0.0.1'):
                        return subprocess.check_output(['curl','-q','--interface',source,'--noproxy','*','-s','-o','/dev/null','-w','%{http_code}','-H','Host: '+host,'-A',ua,'http://127.0.0.1:%d%s'%(port,path)]).decode()
                    codes=[req('example.test','/index.php?i='+str(i),'agent/'+str(i)) for i in range(12)]
                    if observe: self.assertEqual(set(codes),{'200'})
                    else: self.assertIn('429',codes)
                    self.assertIn('200',codes)
                    self.assertEqual(req('example.test','/index.php','visitor','127.0.0.2'),other_status)
                    if 'peers' in extra:
                        self.assertEqual(req('example.test','/index.php','visitor','127.0.0.3'),'429')
                    self.assertEqual(req('example.test','/other.php','agent/1'),'200')
                    self.assertEqual(req('example.test','/login.php','agent/1'),'200')
                    self.assertEqual(req('example.test','/index.php?rest_route=/api','agent/1'),'200')
                    self.assertEqual(req('other.test','/index.php','agent/1'),'200')
                finally: proc.terminate(); proc.wait(timeout=5)
    def test_startup_exit_does_not_scan_or_write(self):
        for choice in ('','0'):
            with patch.object(scope['sys'],'argv',['guard']), patch.dict(scope,{'tty_choice':lambda p:choice,'inspect':lambda d:self.fail('scan before choice'),'detect_backend':lambda:self.fail('probe before choice'),'state_setup':lambda:self.fail('write')}):
                scope['main']()
    def test_startup_cleanup_all_is_explicit(self):
        for confirm,want in [('n',[]),('y',['a.test','b.test'])]:
            choices=['3','1',confirm]; removed=[]
            profiles=[('a.test',{'files':[]},'a'),('b.test',{'files':[]},'b')]
            with patch.object(os,'geteuid',return_value=0), patch.object(scope['sys'],'argv',['guard']), patch.dict(scope,{'tty_choice':lambda p:choices.pop(0),'complete_inventory':lambda:profiles,'state_setup':lambda:os.open('/dev/null',os.O_RDONLY),'rollback':removed.append,'inspect':lambda d:self.fail('cleanup must not scan')}):
                scope['main']()
            self.assertEqual(removed,want)
    def test_startup_advanced_no_implicit_apply(self):
        choices=['2','3']; called=[]
        with patch.object(scope['sys'],'argv',['guard']), patch.dict(scope,{'tty_choice':lambda p:choices.pop(0),'diagnostics_menu':lambda d,a:called.append(a),'inspect':lambda d:self.fail('unexpected scan'),'state_setup':lambda:self.fail('write')}):
            scope['main']()
        self.assertEqual(called,['3'])
    def test_multiple_listener_refusal_and_probe_list(self):
        dump='# configuration file /etc/nginx/site.conf:\nserver { listen 80; listen [::]:443 ssl; server_name example.test; include /etc/nginx/site.d/example.test/*.conf; }\n'
        targets=scope['target_includes'](dump,'example.test')
        self.assertEqual(set(l for _,l in targets),{('127.0.0.1',80),('::1',443)})
        self.assertEqual(len(scope['config_files']('example.test',[{'ua':UA}],targets)),2)
        with self.assertRaises(scope['GuardError']): scope['target_includes'](dump.replace('listen [::]:443 ssl','listen 8888'),'example.test')
    def test_safety_fifo_and_log_record_bounds(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'fifo'
            os.mkfifo(str(p))
            with self.assertRaises(scope['GuardError']): scope['sample_file'](str(p))
            p.unlink()
            p.write_bytes(b'complete\n'+b'x'*20000+b'\npartial')
            self.assertEqual(scope['sample_file'](str(p)),['complete'])
    def test_safety_management_routes(self):
        for path in ('/admin/index.php','/ispmgr','/login.php','/wp-json/foo','/api/x','/panel','/foo/%61dmin'):
            self.assertTrue(scope['protected_path'](path))
            self.assertFalse(scope['is_dynamic'](path,'GET'))
        with self.assertRaises(scope['GuardError']): scope['protect_target']('panel.example.test','')
        with self.assertRaises(scope['GuardError']): scope['protect_target']('example.test','proxy_pass https://127.0.0.1:8888;')
    def test_safety_optional_ssh_audit(self):
        commands=[]
        def run(args,seconds):
            commands.append(args)
            return (0,'port 22\npasswordauthentication no\n','')
        with patch.dict(scope,{'tty_choice':lambda p:'3','command':run,'state_setup':lambda:self.fail('write')}):
            scope['diagnostics_menu']('')
        self.assertEqual([x[0] for x in commands],['sshd','journalctl'])
        self.assertEqual(commands[0],['sshd','-T'])
    def test_safety_ispmanager_layout(self):
        p='/etc/nginx/vhosts/user/example.test.conf'
        dump='# configuration file '+p+':\nserver { listen 192.0.2.1:80; server_name example.test; root /var/www/user/data/www/example.test; }\n'
        self.assertEqual(scope['fastpanel_targets'](dump,'example.test'),[(p,('192.0.2.1',80))])
        with self.assertRaises(scope['GuardError']): scope['fastpanel_targets'](dump.replace('listen 192.0.2.1:80','listen 192.0.2.1:8888'),'example.test')
    def test_menu_default_exit_and_no_candidate(self):
        for choice in ('','0','1','3','nonsense'):
            with patch.dict(scope,{'tty_choice':lambda p:choice,'managed_profiles':lambda d:[],'state_setup':lambda:self.fail('unexpected write')}):
                self.assertIsNone(scope['interactive_menu']('',[],True))
    def test_menu_select_install_observe_and_partial_scan(self):
        data={'domain':'example.test','selected':[],'crawlers':[]}
        for action,want in [('1',False),('3',True)]:
            with patch.dict(scope,{'tty_choice':lambda p:action,'managed_profiles':lambda d:[],'POLICY':'rate','BACKEND':'nginx','state_setup':lambda:self.fail('menu must not write')}):
                self.assertEqual(scope['interactive_menu']('',[(100,data)],True),data)
                self.assertEqual(scope['OBSERVE'],want)
        with patch.dict(scope,{'SCAN_PARTIAL':True,'tty_choice':lambda p:'1','managed_profiles':lambda d:[]}):
            self.assertIsNone(scope['interactive_menu']('',[(100,data)],True))
    def test_menu_remove_only_owned_and_confirmed(self):
        profile=('example.test',{'domain':'example.test','files':[['/tmp/owned','text']]},'snapshot')
        for confirm,expected in [('n',[]),('y',['example.test'])]:
            choices=['2',confirm]; removed=[]
            with patch.dict(scope,{'tty_choice':lambda p:choices.pop(0),'managed_profiles':lambda d:[profile],'state_setup':lambda:os.open('/dev/null',os.O_RDONLY),'rollback':removed.append}):
                self.assertIsNone(scope['interactive_menu']('',[],True))
            self.assertEqual(removed,expected)
    def test_menu_proxy_explicit_confirmation(self):
        candidate={'domain':'example.test','selected':[],'crawlers':[]}
        for confirm in ('n','y'):
            choices=['4','1',confirm]+(['3'] if confirm=='y' else [])
            with patch.dict(scope,{'MENU_HINTS':[(500,'example.test','192.0.2.10')],'tty_choice':lambda p:choices.pop(0),'managed_profiles':lambda d:[],'inspect':lambda d:[(100,candidate)],'BACKEND':'nginx','POLICY':'rate','state_setup':lambda:self.fail('menu must not write')}):
                got=scope['interactive_menu']('',[],True)
                self.assertEqual(got,candidate if confirm=='y' else None)
                self.assertEqual(scope['PROXY_IP'],'192.0.2.10' if confirm=='y' else None)
    def test_proxy_exact_endpoint_candidates(self):
        peer='192.0.2.10'
        rows=[line(peer,path='/index.php?secret=hidden') for _ in range(160)]
        rows += [line(peer,path='/help.php') for _ in range(140)]
        rows += [line(peer,path='/reg.php') for _ in range(350)]
        rows += [line(peer,path='/image.jpg') for _ in range(300)]
        rows += [line(peer,path='/index.php',status='429') for _ in range(300)]
        rows += [line(peer,path='/index.php').replace('"GET ','"POST ') for _ in range(300)]
        rows += [line('192.0.2.11',path='/other.php') for _ in range(400)]
        with patch.dict(scope,{'PROXY_IP':peer,'AUTO_SCAN':True,'WORDPRESS':True,'POLICY':'rate'}):
            selected=scope['proxy_candidates'](rows,NOW)
            self.assertEqual([(g['route'],g['requests']) for g in selected],[('/index.php',160),('/help.php',140)])
            self.assertNotIn('secret',str(selected))
            self.assertFalse(scope['proxy_candidates']([line(peer,path='/index.php')]*150,NOW))
            mixed=rows+[line(peer,ua='Mozilla/5.0',path='/index.php') for _ in range(80)]
            self.assertNotIn('/index.php',[g['route'] for g in scope['proxy_candidates'](mixed,NOW)])
            self.assertFalse(scope['analyze']([line(peer)]*300,NOW)['selected'])
    def test_proxy_cli_refuses_unsafe_combinations(self):
        for args in (['--dry-run','--proxy-ip','192.0.2.1'],
                     ['--apply','--domain','example.test','--proxy-ip','192.0.2.1'],
                     ['--apply','--yes','--rate','2','--domain','example.test','--proxy-ip','192.0.2.1'],
                     ['--dry-run','--domain','example.test','--proxy-ip','192.0.2.1/24'],
                     ['--dry-run','--domain','example.test','--proxy-ip','192.0.2.1','--policy','block']):
            with patch.object(scope['sys'],'argv',['guard']+args):
                with self.assertRaises(SystemExit) as exc: scope['main']()
                self.assertEqual(exc.exception.code,2)
    def test_scan_budget_prevents_apply(self):
        def incomplete(domain):
            scope['SCAN_PARTIAL']=True
            return [(100,{'domain':'example.test','selected':[],'crawlers':[]})]
        with patch.object(scope['sys'],'argv',['guard','--apply']), patch.object(os,'geteuid',return_value=0), patch.dict(scope,{'inspect':incomplete,'print_platform':lambda:None,'detect_backend':lambda:'nginx','preflight':lambda *a:self.fail('incomplete scan must not plan'),'state_setup':lambda:self.fail('incomplete scan must not write')}):
            self.assertEqual(scope['main'](),4)
    def test_fastpanel_log_discovery(self):
        from types import SimpleNamespace
        a='/var/www/u/data/logs/example.test-frontend.access.log'
        b='/var/www/u/data/logs/example.test-backend.access.log'
        c='/var/log/fastpanel2-sites/u/example.test-frontend.access.log'
        def st(p): return SimpleNamespace(st_mode=0o100644,st_mtime=NOW+(10 if p==b else 0),st_dev=1,st_ino=2 if p==b else 1)
        with patch.object(scope['glob'],'glob',return_value=[b,a,c]), patch.object(scope['os'],'stat',side_effect=st),patch.object(scope['os'],'lstat',side_effect=st):
            found=scope['discover_logs']('example.test',NOW)
            self.assertEqual(len(found),1)
            self.assertEqual(found[0][1],'example.test')
            self.assertEqual(found[0][2],c)
    def test_fastpanel_no_overwrite_plan(self):
        p='/etc/nginx/fastpanel2-sites/u/example.test.conf'
        dump='# configuration file '+p+':\nserver { listen 192.0.2.1:443 ssl; server_name example.test www.example.test; include '+p[:-5]+'.includes; location / { proxy_pass http://127.0.0.1:81; } }\nserver { listen 192.0.2.1:80; server_name example.test www.example.test; return 301 https://$host$request_uri; }\n'
        targets=scope['fastpanel_targets'](dump,'example.test')
        self.assertEqual(len(targets),2)
        with patch.dict(scope,{'POLICY':'rate','PROXY_IP':'192.0.2.10','AUTO_SCAN':True}):
            files=scope['fastpanel_config_files']('example.test',[{'ua':UA,'route':'/index.php','proxy':'192.0.2.10'}],targets,[])
            self.assertEqual(len(files),1)
            self.assertTrue(files[0][0].startswith('/etc/nginx/conf.d/server-guard-'))
            self.assertIn(b'$server_name:$host:$remote_addr:$request_method:$request_uri:$http_user_agent',files[0][1])
            self.assertNotIn(b'limit_req_zone $binary_remote_addr',files[0][1])
            self.assertNotIn(b'limit_req_status 429;',files[0][1])
            self.assertIn(b'limit_req_status 429;',scope['shared_settings']('rate')[1])
        with self.assertRaises(scope['GuardError']): scope['fastpanel_targets'](dump.replace('www.example.test','other.test'),'example.test')
    def test_shared_rate_ownership_mode_and_rollback(self):
        if os.geteuid()!=0: self.skipTest('root-owned manifest test')
        import json
        with tempfile.TemporaryDirectory() as td:
            state=pathlib.Path(td)/'state'; state.mkdir()
            globaldir=pathlib.Path(td)/'conf.d'; globaldir.mkdir()
            with patch.dict(scope,{'STATE':str(state),'GLOBAL':str(globaldir),'trusted_dir':lambda p:None,'backend_reload':lambda backend:None,'POLICY':'rate','OBSERVE':False,'PROXY_IP':'192.0.2.10','AUTO_SCAN':True}):
                settings=scope['shared_settings']('rate')
                self.assertEqual(scope['shared_rate_plan']('','example.test'),[settings])
                pathlib.Path(settings[0]).write_bytes(settings[1])
                def install(domain):
                    targets=[('/etc/nginx/fastpanel2-sites/u/'+domain+'.conf',('127.0.0.1',80))]
                    entries=scope['fastpanel_config_files'](domain,[{'ua':UA,'route':'/index.php','proxy':'192.0.2.10'}],targets,[])
                    for p,b in entries: pathlib.Path(p).write_bytes(b)
                    record={'domain':domain,'backend':'nginx','mode':'rate','files':[(p,b.decode()) for p,b in entries],'shared':[settings[0],settings[1].decode()]}
                    manifest=state/(domain+'.json'); manifest.write_text(json.dumps(record)); manifest.chmod(0o600)
                    return entries[0][0]
                first=install('example.test')
                dump=''.join('# configuration file '+str(p)+':\n'+p.read_text()+'\n' for p in sorted(globaldir.glob('*.conf')))
                self.assertEqual(scope['shared_rate_plan'](dump,'second.test'),[])
                with patch.dict(scope,{'OBSERVE':True}):
                    with self.assertRaisesRegex(scope['GuardError'],'another mode'): scope['shared_rate_plan'](dump,'second.test')
                with self.assertRaisesRegex(scope['GuardError'],'unmanaged'): scope['shared_rate_plan'](dump+'# configuration file /etc/nginx/foreign.conf:\nlimit_req zone=other;\n','second.test')
                second=install('second.test')
                with patch.dict(scope,{'backend_test':lambda b:'nginx'}): scope['rollback']('example.test')
                self.assertFalse(os.path.exists(first)); self.assertTrue(os.path.exists(second)); self.assertTrue(os.path.exists(settings[0]))
                with patch.dict(scope,{'backend_test':lambda b:'nginx'}): scope['rollback']('second.test')
                self.assertFalse(os.path.exists(second)); self.assertFalse(os.path.exists(settings[0]))
    def test_proxy_rate_nginx_isolation_and_observe(self):
        if not pathlib.Path('/usr/sbin/nginx').exists(): self.skipTest('nginx missing')
        for observe in (False,True):
            with tempfile.TemporaryDirectory() as td:
                p=pathlib.Path(td); (p/'www').mkdir()
                for name in ('index.php','help.php','other.php','image.jpg'): (p/'www'/name).write_text('ok')
                sock=socket.socket(); sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]; sock.close()
                with patch.dict(scope,{'PROXY_IP':'127.0.0.1','AUTO_SCAN':True,'POLICY':'rate','RATE':1,'OBSERVE':observe}):
                    files=scope['proxy_config_files']('example.test',[{'ua':UA,'route':'/index.php','proxy':'127.0.0.1'}],[],True,True)
                    second=scope['proxy_config_files']('second.test',[{'ua':UA,'route':'/index.php','proxy':'127.0.0.1'}],[],True,True)
                    settings=scope['shared_settings']('observe' if observe else 'rate')
                (p/'map.conf').write_bytes(files[0][1]+second[0][1]+settings[1])
                loc=' location / { root '+td+'/www; } '
                (p/'nginx.conf').write_text('pid '+td+'/nginx.pid; error_log '+td+'/error.log; events {} http { access_log off; include '+td+'/map.conf; server { listen 127.0.0.1:'+str(port)+'; server_name example.test; '+loc+' } server { listen 127.0.0.1:'+str(port)+'; server_name second.test; '+loc+' } server { listen 127.0.0.1:'+str(port)+'; server_name other.test; '+loc+' } }')
                args=['/usr/sbin/nginx','-p',td+'/', '-c',str(p/'nginx.conf')]
                subprocess.check_call(args+['-t']); proc=subprocess.Popen(args+['-g','daemon off; master_process off;'])
                try:
                    time.sleep(.2)
                    def req(host,ua,path):
                        return subprocess.check_output(['curl','-q','--noproxy','*','-s','-o','/dev/null','-w','%{http_code}','-H','Host: '+host,'-A',ua,'http://127.0.0.1:%d%s'%(port,path)]).decode()
                    codes=[req('example.test',UA,'/index.php') for _ in range(12)]
                    self.assertIn('200',codes)
                    if observe: self.assertEqual(set(codes),{'200'})
                    else: self.assertIn('429',codes)
                    self.assertEqual(req('second.test',UA,'/index.php'),'200')
                    second_codes=[req('second.test',UA,'/index.php') for _ in range(10)]
                    if observe: self.assertEqual(set(second_codes),{'200'})
                    else: self.assertIn('429',second_codes)
                    self.assertEqual(req('other.test',UA,'/index.php'),'200')
                    self.assertEqual(req('example.test',UA,'/other.php'),'200')
                    self.assertEqual(req('example.test',UA,'/image.jpg'),'200')
                    self.assertEqual(req('example.test','Mozilla/5.0','/index.php'),'200')
                finally: proc.terminate(); proc.wait(timeout=5)
                if observe: self.assertIn('dry run',(p/'error.log').read_text())
    def test_auto_scan_generic_firefox_and_wordpress(self):
        firefox='Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0'
        with patch.dict(scope,{'AUTO_SCAN':True,'WORDPRESS':True}):
            rows=[line('192.0.2.%d'%i,firefox,path='/article/%d'%i,status='503' if i<=45 else '200') for i in range(1,151)]
            rows.append(line('198.51.100.1',path='/wp-content/image.jpg'))
            a=scope['analyze'](rows,NOW)
            self.assertTrue(a['wp_hint']); self.assertEqual(a['dynamic'],150)
            self.assertEqual(a['selected'][0]['ua'],firefox)
            self.assertEqual(a['selected'][0]['errors'],45)
            self.assertTrue(any(x.startswith('5XX_ERRORS:') for x in a['signals']))
            self.assertTrue(scope['eligible_ua'](firefox))
            self.assertFalse(scope['eligible_ua'](firefox+'"; return 403;'))
            self.assertFalse(scope['eligible_ua'](firefox+'$remote_addr'))
            files=scope['config_files']('example.test',a['selected'],[('/tmp/test.conf',('127.0.0.1',80))])
            self.assertIn(b'Firefox/140[.]0',files[0][1])
    def test_auto_scan_non_profile_warnings_only(self):
        with patch.dict(scope,{'AUTO_SCAN':True,'WORDPRESS':True}):
            rows=[line('192.0.2.1','curl/8.0',path='/missing/%d'%i,status='404') for i in range(1,151)]
            rows.extend([line('192.0.2.1','-',path='/wp-login.php').replace('"GET ','"POST ') for _ in range(120)])
            a=scope['analyze'](rows,NOW)
            self.assertFalse(a['selected']); self.assertFalse(a['crawlers'])
            for expected in ('404_SCAN_OR_BROKEN_LINKS','CONCENTRATED_LOG_IP','METHOD_BURST','SENSITIVE_ENDPOINT_TRAFFIC','EMPTY_USER_AGENT'):
                self.assertTrue(any(x.startswith(expected+':') for x in a['signals']),expected)
    def test_short_historical_burst_not_diluted(self):
        stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(NOW-1800))
        rows=[line('192.0.2.%d'%i,path='/tag/test',status='503' if i<=45 else '200',stamp=stamp) for i in range(1,151)]
        for offset in range(600,3600,60):
            if abs(offset-1800)<300: continue
            other=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(NOW-offset))
            rows.extend(line('198.51.100.1','Mozilla/5.0',path='/article',stamp=other) for _ in range(80))
        with patch.dict(scope,{'AUTO_SCAN':True,'WORDPRESS':True,'HISTORY':None}):
            old=scope['earlier_sample'](rows,NOW)
            self.assertEqual(len(old['selected']),1)
            self.assertEqual(old['selected'][0]['errors'],45)
            self.assertEqual(old['codes']['503'],45)
            self.assertEqual(old['selected'][0]['requests'],150)
            self.assertIsNone(scope['HISTORY'])
            self.assertFalse(scope['analyze'](rows,NOW)['selected'])
    def test_protection_status_inventory(self):
        import contextlib, io
        with tempfile.TemporaryDirectory() as td:
            state=os.path.join(td,'state')
            with patch.dict(scope,{'STATE':state,'trusted_dir':lambda p:None}):
                out=io.StringIO()
                with contextlib.redirect_stdout(out): scope['protection_status']()
                self.assertIn('НЕ УСТАНОВЛЕНА',out.getvalue())
                self.assertFalse(os.path.exists(state))
                os.mkdir(state)
                out=io.StringIO()
                with contextlib.redirect_stdout(out): scope['protection_status']()
                self.assertIn('НЕТ ЗАРЕГИСТРИРОВАННЫХ',out.getvalue())
                if os.geteuid()!=0: return
                path=os.path.join(td,'managed.conf')
                with open(path,'wb') as f: f.write(b'example')
                profile={'domain':'example.test','backend':'nginx','mode':'rate','files':[[path,'example']]}
                import json
                manifest=os.path.join(state,'example.test.json')
                with open(manifest,'w') as f: json.dump(profile,f)
                os.chmod(manifest,0o600)
                out=io.StringIO()
                with contextlib.redirect_stdout(out): scope['protection_status']()
                self.assertIn('УСТАНОВЛЕНА (файлы совпадают',out.getvalue())
                os.unlink(path)
                out=io.StringIO()
                with contextlib.redirect_stdout(out): scope['protection_status']()
                self.assertIn('НЕ ПОДТВЕРЖДЕНА',out.getvalue())
    def test_auto_history_never_becomes_live_candidate(self):
        stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(NOW-600))
        rows=[line('192.0.2.%d'%i,path='/tag/test',status='503',stamp=stamp) for i in range(1,151)]
        with patch.dict(scope,{'AUTO_SCAN':True,'WORDPRESS':True,'HISTORY':None}):
            self.assertFalse(scope['analyze'](rows,NOW)['selected'])
            self.assertEqual(len(scope['earlier_sample'](rows,NOW)['selected']),1)
            self.assertIsNone(scope['HISTORY'])
    def test_default_command_enables_auto_without_flags(self):
        seen=[]
        def inspect(domain):
            seen.append((domain,scope['AUTO_SCAN'],scope['WORDPRESS']))
            return []
        for args,expected in [([],('',True,True)),(['--php-only'],('',False,False)),(['--wordpress'],('',True,True))]:
            with patch.object(scope['sys'],'argv',['guard']+args), patch.dict(scope,{'inspect':inspect,'print_platform':lambda:None,'detect_backend':lambda:'nginx','cpu':lambda:None,'managed_profiles':lambda d:[],'tty_choice':lambda p:'1','state_setup':lambda:self.fail('unexpected write')}):
                scope['main']()
            self.assertEqual(seen[-1],expected)
    def test_multiple_candidates_no_implicit_choice(self):
        profiles=[(100,{'domain':'a.test','selected':[],'crawlers':[]}),(90,{'domain':'b.test','selected':[],'crawlers':[]})]
        with patch.object(scope['sys'],'argv',['guard','--dry-run']), patch.dict(scope,{'inspect':lambda d:profiles,'print_platform':lambda:None,'detect_backend':lambda:'nginx','preflight':lambda *a:self.fail('ambiguous plan'),'tty_choice':lambda *a:self.fail('dry-run prompt'),'state_setup':lambda:self.fail('unexpected write')}):
            scope['main']()
    def test_wordpress_permalink_and_exclusions(self):
        with patch.dict(scope,{'WORDPRESS':True}):
            rows=[line('192.0.2.%d'%i,path='/tag/example-%d'%i,status='503' if i<=45 else '200') for i in range(1,151)]
            rows.extend([line('198.51.100.1',path='/wp-admin/admin-ajax.php'),line('198.51.100.1',path='/wp-json/wp/v2/posts'),line('198.51.100.1',path='/index.php?rest_route=/wp/v2/posts'),line('198.51.100.1',path='/assets/image.jpg')])
            a=scope['analyze'](rows,NOW)
            self.assertEqual(a['dynamic'],150); self.assertEqual(a['selected'][0]['ips'],151)
            self.assertEqual(a['selected'][0]['errors'],45); self.assertEqual(a['wp_routes']['REST'],2)
            self.assertFalse(scope['is_dynamic']('/category/example','POST'))
            self.assertTrue(scope['is_dynamic']('/article.html','GET'))
            self.assertTrue(scope['is_dynamic']('/?s=example','GET'))
            self.assertFalse(scope['is_dynamic']('/style.css?v=1','GET'))
            self.assertEqual(a['minutes'][0][2],45)
    def test_historical_window_report_only(self):
        past=NOW-3600
        stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime(past))
        with patch.dict(scope,{'HISTORY':(past-10,past+10),'WORDPRESS':True}):
            a=scope['analyze']([line('192.0.2.1',path='/tag/test',stamp=stamp,status='503'),line('192.0.2.2')],NOW)
            self.assertEqual(a['total'],1); self.assertEqual(a['codes']['503'],1)
        argv=['guard','--domain','example.test','--log','/tmp/access.log','--since','2026-12-15T14:25:00Z','--until','2026-12-15T14:35:00Z','--wordpress']
        with patch.object(scope['sys'],'argv',argv), patch.dict(scope,{'inspect':lambda d:[], 'state_setup':lambda:self.fail('history must not write state'), 'preflight':lambda *a:self.fail('history must not prepare live rules')}):
            scope['main']()
        with patch.object(scope['sys'],'argv',argv+['--apply']):
            with self.assertRaises(SystemExit): scope['main']()
    def test_repeat_menu_safe_default_and_confirm(self):
        profiles=[('example.test',{'domain':'example.test','backend':'nginx','files':[['/tmp/owned.conf','text']]},'snapshot')]
        for choices in ([''],['0'],['2','1','n'],['2','99']):
            with patch.dict(scope,{'tty_choice':lambda prompt:choices.pop(0),'state_setup':lambda:self.fail('no approval')}):
                self.assertFalse(scope['repeat_menu'](profiles))
        with patch.dict(scope,{'tty_choice':lambda prompt:'1','state_setup':lambda:self.fail('report-only')}):
            self.assertTrue(scope['repeat_menu'](profiles))
        choices=['2','1','yes']; removed=[]
        with patch.dict(scope,{'tty_choice':lambda prompt:choices.pop(0),'state_setup':lambda:os.open('/dev/null',os.O_RDONLY),'managed_profiles':lambda d:profiles,'rollback':removed.append}):
            self.assertFalse(scope['repeat_menu'](profiles))
        self.assertEqual(removed,['example.test'])
        choices=['2','1','yes']
        with patch.dict(scope,{'tty_choice':lambda prompt:choices.pop(0),'state_setup':lambda:os.open('/dev/null',os.O_RDONLY),'managed_profiles':lambda d:[],'rollback':lambda d:self.fail('stale state')}):
            with self.assertRaises(scope['GuardError']): scope['repeat_menu'](profiles)
    def test_wordpress_nginx_rate_and_observe(self):
        if not pathlib.Path('/usr/sbin/nginx').exists(): self.skipTest('nginx missing')
        for observe in (False,True):
            with tempfile.TemporaryDirectory() as td:
                p=pathlib.Path(td); (p/'www').mkdir(); (p/'www'/'index.php').write_text('ok')
                (p/'www'/'image.jpg').write_text('static'); (p/'www'/'wp-login.php').write_text('login')
                sock=socket.socket(); sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]; sock.close()
                with patch.dict(scope,{'WORDPRESS':True,'POLICY':'rate','RATE':1,'OBSERVE':observe}):
                    files=scope['config_files']('example.test',[{'ua':UA}],[(str(p/'snippet.conf'),('127.0.0.1',port))])
                (p/'map.conf').write_bytes(files[0][1]); (p/'snippet.conf').write_bytes(files[1][1])
                (p/'nginx.conf').write_text('pid '+td+'/nginx.pid; error_log '+td+'/error.log; events {} http { access_log off; include '+td+'/map.conf; server { listen 127.0.0.1:'+str(port)+'; server_name example.test; include '+td+'/snippet.conf; location / { root '+td+'/www; try_files $uri /index.php; } } }')
                args=['/usr/sbin/nginx','-p',td+'/', '-c',str(p/'nginx.conf')]
                subprocess.check_call(args+['-t']); proc=subprocess.Popen(args+['-g','daemon off; master_process off;'])
                try:
                    time.sleep(.2)
                    def req(ua,path): return subprocess.check_output(['curl','-q','--noproxy','*','-s','-o','/dev/null','-w','%{http_code}','-A',ua,'http://127.0.0.1:%d%s'%(port,path)]).decode()
                    codes=[req(UA,'/tag/example') for _ in range(12)]
                    self.assertIn('200',codes)
                    if observe: self.assertEqual(set(codes),{'200'})
                    else: self.assertIn('429',codes)
                    self.assertEqual(req(UA,'/image.jpg'),'200')
                    self.assertEqual(req(UA,'/wp-login.php'),'200')
                    self.assertEqual(req(UA,'/wp-json/wp/v2/posts'),'200')
                    self.assertEqual(req(UA,'/admin/dashboard'),'200')
                    self.assertEqual(req(UA,'/ispmgr'),'200')
                    self.assertEqual(req('Mozilla/5.0','/tag/example'),'200')
                finally: proc.terminate(); proc.wait(timeout=5)
                if observe: self.assertIn('dry run',(p/'error.log').read_text())
    def test_detect(self):
        rows=[line('192.0.2.%d'%i) for i in range(1,151)]+[line('198.51.100.1','Googlebot')]
        a=scope['analyze'](rows,NOW); self.assertEqual(a['total'],151); self.assertEqual(len(a['selected']),1); self.assertEqual(a['selected'][0]['ips'],150); self.assertEqual(a['selected'][0]['route'],'/viewforum.php'); self.assertNotIn('hidden',str(a))
    def test_no_false_simple(self):
        for rows in ([line('192.0.2.1')]*200,[line('192.0.2.%d'%i,path='/image.jpg') for i in range(1,151)],[line('192.0.2.%d'%i,status='403') for i in range(1,151)],[line('192.0.2.%d'%i,stamp='01/Jan/2020:00:00:00 +0000') for i in range(1,151)],[line('192.0.2.%d'%i,'Googlebot') for i in range(1,151)]): self.assertFalse(scope['analyze'](rows,NOW)['selected'])
    def test_named_crawler(self):
        rows=[line('192.0.2.1','DotBot/1.2') for _ in range(150)]
        self.assertEqual(scope['analyze'](rows,NOW)['crawlers'][0]['name'],'DotBot')
        rows=[line('192.0.2.1','Googlebot DotBot/1.2') for _ in range(150)]
        self.assertFalse(scope['analyze'](rows,NOW)['crawlers'])
    def test_six_profiles(self):
        rows=[]
        for j in range(6):
            ua=UA.replace('4382.0','438%d.0'%j)
            rows.extend(line('192.0.%d.%d'%(j,i),ua) for i in range(1,151))
        rows.extend(line('198.51.100.1','Mozilla/5.0',path='/image.jpg') for _ in range(45))
        a=scope['analyze'](rows,NOW)
        self.assertEqual(len(a['selected']),6)
        self.assertEqual(sum(g['requests'] for g in a['selected']),900)
    @unittest.skipUnless(os.geteuid()==0,'requires root-owned transaction files')
    def test_transaction_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td); target=str(p/'site_guard.conf'); global_path=str(p/'global_guard.conf'); manifest=str(p/'example.test.json')
            files=[(global_path,b'global'),(target,b'vhost')]
            def fake_dump():
                return ''.join('# configuration file '+f+':\nbody\n' for f,_ in files if os.path.exists(f))
            with patch.dict(scope,{'STATE':td,'trusted_dir':lambda p:None,'nginx_dump':fake_dump,'validate_nginx_runtime':lambda:'123','global_http_slot':lambda d,n:scope['GLOBAL'],'target_includes':lambda d,n:[(target,('127.0.0.1',80))],'config_files':lambda *a:files,'required':lambda *a:'','cpu':lambda:None,'http_probe':lambda *a:'200 0.1','time':type('T',(),{'sleep':staticmethod(lambda s:None)})}):
                with self.assertRaises(scope['GuardError']): scope['apply']('example.test',[{'ua':UA,'route':'/viewforum.php'}],[])
                self.assertFalse(any(os.path.exists(f) for f,_ in files)); self.assertFalse(os.path.exists(manifest))
            def probe(d,l,ua,r): return '403 0.01' if ua==UA else '200 0.1'
            with patch.dict(scope,{'STATE':td,'trusted_dir':lambda p:None,'nginx_dump':fake_dump,'validate_nginx_runtime':lambda:'123','global_http_slot':lambda d,n:scope['GLOBAL'],'target_includes':lambda d,n:[(target,('127.0.0.1',80))],'config_files':lambda *a:files,'required':lambda *a:'','cpu':lambda:None,'http_probe':probe,'time':type('T',(),{'sleep':staticmethod(lambda s:None)})}):
                scope['apply']('example.test',[{'ua':UA,'route':'/viewforum.php'}],[])
                self.assertTrue(all(os.path.exists(f) for f,_ in files)); self.assertTrue(os.path.exists(manifest))
                self.assertEqual(__import__('json').loads(pathlib.Path(manifest).read_text())['phase'],'active')
                scope['rollback']('example.test')
                self.assertFalse(any(os.path.exists(f) for f,_ in files)); self.assertFalse(os.path.exists(manifest))
    def test_confirmation_defaults_no(self):
        for answer, expected in [('',False),('\n',False),('n\n',False),('no\n',False),('maybe\n',False),('y\n',True),('YES\n',True)]:
            with patch('builtins.open',return_value=io.StringIO(answer)) as f:
                self.assertEqual(scope['confirm'](),expected)
                f.assert_called_once_with('/dev/tty','r')
        with patch('builtins.open',side_effect=OSError('no tty')):
            self.assertFalse(scope['confirm']())
    def test_coverage(self):
        rows=[line('192.0.2.%d'%i) for i in range(1,151)]+[line('198.51.100.1','DotBot/1.2') for _ in range(150)]+[line('198.51.100.2','Googlebot')]
        a=scope['analyze'](rows,NOW)
        self.assertEqual(scope['estimate'](a,['DotBot']),(300,301,300,301))
        self.assertEqual(scope['estimate'](a,[]),(150,301,150,301))
    def test_no_write_without_approval(self):
        result={'domain':'example.test','selected':[{'ua':UA,'route':'/viewforum.php','dynamic':150}], 'crawlers':[], 'total':150,'dynamic':150}
        plan=('hash',[],[])
        for argv in (['guard'],['guard','--apply'],['guard','--dry-run']):
            with patch.dict(scope,{'inspect':lambda d:[(150,result)],'preflight':lambda *a:plan,'show_plan':lambda *a:None,'confirm':lambda:False,'tty_choice':lambda p:'1','managed_profiles':lambda d:[],'cpu':lambda:None,'POLICY':'rate'}), patch.object(os,'geteuid',return_value=0), patch.object(scope['sys'],'argv',argv), patch.dict(scope,{'state_setup':lambda:self.fail('state write without approval'),'apply':lambda *a,**kw:self.fail('apply without approval')}):
                scope['main']()
    def test_no_write_when_preview_stale(self):
        with patch.dict(scope,{'preflight':lambda *a:('changed',[],[]),'atomic_new':lambda *a:self.fail('write with stale preview')}):
            with self.assertRaisesRegex(scope['GuardError'],'changed after preview'):
                scope['apply']('example.test',[],[],expected=('old',[],[]))
    def test_yes_requires_apply(self):
        with patch.object(scope['sys'],'argv',['guard','--yes']):
            with self.assertRaises(SystemExit) as exc: scope['main']()
            self.assertEqual(exc.exception.code,2)
    def test_timezone(self):
        self.assertEqual(scope['timestamp']('15/Dec/2026:16:00:00 +0300'),scope['timestamp']('15/Dec/2026:13:00:00 +0000'))
    def test_vhost(self):
        dump='# configuration file /home/admin/conf/web/stroimtelo.info.nginx.conf:\nserver {\n listen 92.63.227.113:80;\n server_name stroimtelo.info www.stroimtelo.info;\n include /home/admin/conf/web/nginx.stroimtelo.info.conf*;\n}\n'
        self.assertEqual(scope['target_includes'](dump,'stroimtelo.info'),[('/home/admin/conf/web/nginx.stroimtelo.info.conf_server_guard',('92.63.227.113',80))])
        with self.assertRaises(scope['GuardError']): scope['target_includes'](dump.replace('www.stroimtelo.info','other.example'),'stroimtelo.info')
    def test_nginx(self):
        if not pathlib.Path('/usr/sbin/nginx').exists(): self.skipTest('nginx missing')
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td); (p/'www').mkdir(); (p/'www'/'viewforum.php').write_text('ok'); (p/'www'/'image.jpg').write_text('static')
            sock=socket.socket(); sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]; sock.close()
            files=scope['config_files']('example.test',[{'ua':UA}],[(str(p/'snippet.conf'),('127.0.0.1',port))],['DotBot'])
            (p/'map.conf').write_bytes(files[0][1]); (p/'snippet.conf').write_bytes(files[1][1])
            (p/'nginx.conf').write_text('pid '+td+'/nginx.pid; error_log '+td+'/error.log; events {} http { access_log off; include '+td+'/map.conf; server { listen 127.0.0.1:'+str(port)+'; server_name example.test; include '+td+'/snippet.conf; location / { root '+td+'/www; } } }')
            args=['/usr/sbin/nginx','-p',td+'/', '-c',str(p/'nginx.conf')]
            subprocess.check_call(args+['-t']); proc=subprocess.Popen(args+['-g','daemon off; master_process off;'])
            try:
                time.sleep(.2)
                def request(ua,route): return subprocess.check_output(['curl','-q','--noproxy','*','-s','-o','/dev/null','-w','%{http_code}','-A',ua,'http://127.0.0.1:%d%s'%(port,route)]).decode()
                self.assertEqual(request(UA,'/viewforum.php'),'403'); self.assertEqual(request(UA,'/image.jpg'),'200'); self.assertEqual(request('Mozilla/5.0','/viewforum.php'),'200'); self.assertEqual(request('Googlebot','/viewforum.php'),'200'); self.assertEqual(request('YandexBot','/viewforum.php'),'200'); self.assertEqual(request('DotBot/1.2','/viewforum.php'),'403')
            finally: proc.terminate(); proc.wait(timeout=5)
    def test_adaptive_rate(self):
        for peak,want in [(0,2),(600,2),(1500,5),(100000,20)]:
            self.assertEqual(scope['adaptive_rate']({'selected':[{'peak':peak}]}),want)
    def test_network_and_scope(self):
        for x in ('192.0.2.1','192.0.2.0/24','2001:db8::1','2001:db8::/32'):
            self.assertTrue(scope['valid_network'](x))
        for x in ('192.0.2.1;','192.0.2.0/33','2001:db8::/129','example.test','a/b/c'):
            self.assertFalse(scope['valid_network'](x))
        self.assertTrue(scope['server_level_include']('server { include /x/a*; location / { return 200; } }','/x/a*'))
        self.assertFalse(scope['server_level_include']('server { location / { include /x/a*; } }','/x/a*'))
    def test_dns_forward_confirmation(self):
        f=scope['verify_search']
        for ptr,forward,expected in [('crawl.googlebot.com','192.0.2.1','verified'),('crawl.googlebot.com.evil.test','192.0.2.1','unverified-domain'),('crawl.googlebot.com','192.0.2.2','unverified-forward')]:
            with patch.dict(scope,{'command':lambda args,sec:(0,ptr if 'gethostbyaddr' in args[2] else forward,'')}):
                self.assertEqual(f('google','192.0.2.1'),expected)
    def test_expiry_only_due(self):
        with tempfile.TemporaryDirectory() as td:
            for domain,expiry in [('expired.test',NOW-1),('future.test',NOW+100),('persistent.test',0)]:
                p=pathlib.Path(td)/(domain+'.json'); p.write_text('{"expires_at":%d}'%expiry); p.chmod(0o600)
            seen=[]
            with patch.dict(scope,{'STATE':td,'state_setup':lambda:os.open('/dev/null',os.O_RDONLY),'rollback':seen.append,'time':type('T',(),{'time':staticmethod(lambda:NOW)})}):
                scope['expire_managed']()
            if os.geteuid()==0: self.assertEqual(seen,['expired.test'])
            else: self.assertEqual(seen,[])
    def test_rate_nginx(self):
        if not pathlib.Path('/usr/sbin/nginx').exists(): self.skipTest('nginx missing')
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td); (p/'www').mkdir(); (p/'www'/'viewforum.php').write_text('ok')
            sock=socket.socket(); sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]; sock.close()
            with patch.dict(scope,{'POLICY':'rate','RATE':1}):
                files=scope['config_files']('example.test',[{'ua':UA}],[(str(p/'snippet.conf'),('127.0.0.1',port))])
            (p/'map.conf').write_bytes(files[0][1]); (p/'snippet.conf').write_bytes(files[1][1])
            (p/'nginx.conf').write_text('pid '+td+'/nginx.pid; error_log '+td+'/error.log; events {} http { access_log off; include '+td+'/map.conf; server { listen 127.0.0.1:'+str(port)+'; server_name example.test; include '+td+'/snippet.conf; location / { root '+td+'/www; } } }')
            args=['/usr/sbin/nginx','-p',td+'/', '-c',str(p/'nginx.conf')]
            subprocess.check_call(args+['-t']); proc=subprocess.Popen(args+['-g','daemon off; master_process off;'])
            try:
                time.sleep(.2)
                def req(ua): return subprocess.check_output(['curl','-q','--noproxy','*','-s','-o','/dev/null','-w','%{http_code}','-A',ua,'http://127.0.0.1:%d/viewforum.php'%port]).decode()
                codes=[req(UA) for _ in range(10)]
                self.assertIn('200',codes); self.assertIn('429',codes); self.assertEqual(req('Mozilla/5.0'),'200')
            finally: proc.terminate(); proc.wait(timeout=5)
    def test_apache_plan(self):
        doc='''<VirtualHost *:80>
ServerName example.test
ServerAlias www.example.test
IncludeOptional /etc/apache2/guard/example.test/*.conf
</VirtualHost>
'''
        with patch.dict(scope,{'POLICY':'block','apache_snapshot':lambda:('apache2','apache2ctl',[('/etc/apache2/site.conf',doc)]),'command':lambda *a:(3,'','')}):
            h,targets,files=scope['apache_plan']('example.test',[{'ua':UA}],['DotBot'])
            self.assertEqual(targets,[('/etc/apache2/guard/example.test/server_guard.conf',('127.0.0.1',80))])
            self.assertIn(b'RewriteRule ^ - [F,L]',files[0][1])
    def test_multi_nginx_vhost(self):
        dump='# configuration file /etc/nginx/site.conf:\nserver { listen 80; server_name other.test; include /etc/nginx/site.d/other.test/*.conf; }\nserver { listen 80; server_name example.test www.example.test; include /etc/nginx/site.d/example.test/*.conf; location / { return 200; } }\n'
        self.assertEqual(scope['target_includes'](dump,'example.test'),[('/etc/nginx/site.d/example.test/server_guard.conf',('127.0.0.1',80))])
        with self.assertRaises(scope['GuardError']):
            scope['target_includes'](dump.replace('/etc/nginx/site.d/other.test/*.conf','/etc/nginx/site.d/*/*.conf'),'example.test')
    def test_ttl_requires_worker(self):
        with patch.dict(scope,{'TTL':60,'EXTERNAL_EXPIRY':False,'required':lambda *a:scope['fail']('timer inactive'),'atomic_new':lambda *a:self.fail('write without expiry worker')}):
            with self.assertRaisesRegex(scope['GuardError'],'timer inactive'):
                scope['preflight']('example.test',[],[])
    def test_apache_isolated(self):
        bin=shutil.which('apache2') or shutil.which('httpd')
        dirs=[pathlib.Path('/usr/lib/apache2/modules'),pathlib.Path('/usr/lib64/httpd/modules')]
        mods=next((x for x in dirs if all((x/('mod_'+m+'.so')).exists() for m in ['mpm_event','authz_core','rewrite'])),None)
        if not bin or not mods or os.geteuid()!=0: self.skipTest('Apache modules/root unavailable')
        user='www-data' if bin.endswith('apache2') else 'apache'; pwd.getpwnam(user)
        doc='<VirtualHost *:80>\nServerName example.test\nIncludeOptional /etc/apache2/guard/example.test/*.conf\n</VirtualHost>\n'
        with patch.dict(scope,{'POLICY':'block','apache_snapshot':lambda:('apache2','apache2ctl',[('/etc/apache2/site.conf',doc)]),'command':lambda *a:(3,'','')}):
            _,_,files=scope['apache_plan']('example.test',[{'ua':UA}],['DotBot'])
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td); p.chmod(0o755); (p/'www').mkdir(); (p/'www'/'viewforum.php').write_text('ok'); (p/'www'/'image.jpg').write_text('static')
            (p/'snippet.conf').write_bytes(files[0][1])
            sock=socket.socket(); sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]; sock.close()
            conf='ServerRoot "'+td+'"\nServerName example.test\nListen 127.0.0.1:'+str(port)+'\nPidFile "'+td+'/httpd.pid"\nErrorLog "'+td+'/error.log"\n'
            compiled=subprocess.check_output([bin,'-l']).decode()
            modules=['mpm_event','authz_core','rewrite']
            if 'mod_unixd.c' not in compiled: modules.insert(0,'unixd')
            for m in modules: conf+='LoadModule '+m+'_module '+str(mods/('mod_'+m+'.so'))+'\n'
            conf+='User '+user+'\nGroup '+user+'\n'
            conf+='DocumentRoot "'+td+'/www"\n<Directory "'+td+'/www">\nRequire all granted\n</Directory>\n<VirtualHost 127.0.0.1:'+str(port)+'>\nServerName example.test\nInclude "'+td+'/snippet.conf"\n</VirtualHost>\n'
            (p/'apache.conf').write_text(conf)
            args=[bin,'-f',str(p/'apache.conf')]
            subprocess.check_call(args+['-t']); proc=subprocess.Popen(args+['-DFOREGROUND'])
            try:
                time.sleep(.4)
                def req(ua,path): return subprocess.check_output(['curl','-q','--noproxy','*','-s','-o','/dev/null','-w','%{http_code}','-A',ua,'http://127.0.0.1:%d%s'%(port,path)]).decode()
                self.assertEqual(req(UA,'/viewforum.php'),'403'); self.assertEqual(req(UA,'/image.jpg'),'200')
                self.assertEqual(req('DotBot','/viewforum.php'),'403'); self.assertEqual(req('Googlebot','/viewforum.php'),'200'); self.assertEqual(req('Mozilla/5.0','/viewforum.php'),'200')
            finally: proc.terminate(); proc.wait(timeout=5)
if __name__=='__main__': unittest.main(verbosity=2)
