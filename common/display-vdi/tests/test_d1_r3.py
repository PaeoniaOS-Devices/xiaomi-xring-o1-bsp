# SPDX-License-Identifier: Apache-2.0
"""Closed PATH, no service/signal or kernel mount operations. Run from project root."""
from pathlib import Path
import os, subprocess, tempfile, shutil, json, shlex
D=Path(os.environ['TMPDIR']).resolve()
assert D==Path.cwd()/'.build_tmp/orca24_d1_r3'
out=Path('local-build/orca24-d1-r3/out').resolve()
rt=Path('.build_tmp/orca24_d1_r3/rt').resolve()
v='libdisplay_composer_vdi_impl.z.so'
a='dijun_smart_aod_daemon'
legacy='duration_ms=5000\nforce_aod_off=1\n'
stub=r'''#!/usr/bin/python3
import os,sys
from pathlib import Path
R=Path.cwd()
assert (R/'.d1-fixture').is_file() and R.parent.name=='orca24_d1_r3'
P=R/'proc'
mi=P/'self/mountinfo'
table=P/'mounts'
case=os.environ['FAULT']
cmd=Path(sys.argv[0]).name
args=sys.argv[1:]
V=R/'vendor/lib64/libdisplay_composer_vdi_impl.z.so'
A=R/'vendor/bin/dijun_smart_aod_daemon'
C=R/'data/vendor/dijun/aod_gesture.conf'
def log(msg):
 with (R/'events').open('a') as f: print(msg,file=f)
if cmd in ['mount','umount']:
 p=Path(args[-1])
 assert p in [V,A]
 log(cmd+' '+p.name)
 bak=Path(str(p)+'.base')
 if cmd=='mount':
  if case=='partial' and p==A: sys.exit(8)
  p.rename(bak)
  os.link(args[-2],p)
  with table.open('a') as f: print('fixture',p,'ext4 rw 0 0',file=f)
  with mi.open('a') as m: print(201 if p==A else 200,1,'1:2',args[-2],p,'rw - ext4 fixture rw',file=m)
  if p==A and case=='write': (Path(args[-2]).parent/'original').touch()
  if case=='late'  and p==A: sys.exit(8)
 else:
  if p==A and case in ['dual','triple','lost_busy']: sys.exit(9)
  bak.replace(p)
  mi.write_text(''.join(x for x in mi.read_text().splitlines(True) if x.split()[4]!=str(p)))
  table.write_text(''.join(x for x in table.read_text().splitlines(True) if x.split()[1]!=str(p)))
  if p==V and case=='triple': p.write_text('altered')
elif cmd=='pidof':
 name=args[0]
 path=R/name
 if not path.exists(): sys.exit(1)
 print(path.read_text().strip())
elif cmd=='service_control':
 op,name=args
 assert name in ['composer_host',A.name]
 log(' '.join(args))
 f=R/name
 if op=='stop':
  if case=='stop_error': sys.exit(7)
  (P/f.read_text().strip()/'stat').unlink()
  f.unlink(missing_ok=True)
  sys.exit()
 assert op=='start'
 if case in ['lost','lost_busy'] and name=='composer_host' and not (R/'lost').exists():
  (R/'lost').touch()
  sys.exit(5)
 if case in ['dual_restore','lost'] and name=='composer_host': sys.exit(1)
 if case in ['dual_restore','missing'] and name==A.name: sys.exit()
 k=R/'seq'
 pid=k.read_text().strip()
 k.write_text(str(int(pid)+1))
 f.write_text(pid)
 pd=P/pid
 (pd/'map_files').mkdir(parents=True,exist_ok=True)
 (pd/'ns').mkdir(exist_ok=True)
 if not (pd/'ns/mnt').exists(): os.link(P/'self/ns/mnt',pd/'ns/mnt')
 if case=='wrongns': (pd/'ns/mnt').unlink(); (pd/'ns/mnt').touch()
 (pd/'status').write_text('State: S\n')
 if case=='zombie': (pd/'status').write_text('State: Z\n')
 if case!='nostat':
  (pd/'stat').write_text(pid+' (svc) S '+'0 '*18+('1' if case=='timeback' else pid)+' 0\n')
 if name=='composer_host':
  (pd/'exe').unlink(missing_ok=True)
  (pd/'map_files/1-2').unlink(missing_ok=True)
  os.link(A.parent/'composer_host',pd/'exe')
  (pd/'maps').write_text('1-2 r-xp 0 00:01 99 '+str(V)+'\n')
  if case!='unreadable': os.link(Path(str(V)+'.base') if case=='wrongmap' else V,pd/'map_files/1-2')
 else:
  os.link(A,pd/'exe')
  if case=='wrongexe': (pd/'exe').unlink(); (pd/'exe').write_text('wrong')
  if case=='final_attr': C.chmod(0o777)
  if case=='modeflip': (R/'mode').write_text('1\n')
  if case=='final_conf': C.write_text('duration_ms=7777\n')
  if case=='final_table':
   with table.open('a') as h: print('other',V,'ext4 rw 0 0',file=h)
elif cmd=='mv':
 if case=='badmv' and '/swap.' in ' '.join(args): sys.exit(1)
 os.execv('/usr/bin/mv',['mv',*args])
else: raise AssertionError(cmd)
'''
def scenario(engine,case):
 r=Path(tempfile.mkdtemp(dir=D,prefix='f'))
 b=r/'bin'; data=r/'data/vendor/dijun'; c=data/'aod_gesture.conf'
 tx=data/'.r4p8_d1_hotbind_bak'; p=r/'proc'; t=p/'mounts'
 V=r/'vendor/lib64'/v; A=r/'vendor/bin'/a
 for x in [b,data,p,V.parent,A.parent]: x.mkdir(parents=True)
 (r/'.d1-fixture').touch(); (r/'events').touch()
 V.write_text('oldV'); A.write_text('oldA'); c.write_text(legacy)
 (r/'seq').write_text('301')
 t.write_text('root / rootfs rw 0 0\n')
 import hashlib
 H=A.parent/'composer_host'; H.write_text('composer')
 (r/'mode').write_text('1\n' if case=='mode1' else '0\n')
 (data/'unattended_mode').write_text('0\n')
 (r/'capabilities').write_text('denied\n' if case=='noauth' else 'control both enabled deps-ready private stable\n')
 (r/'trusted').write_text(' '.join(hashlib.sha256(x.read_bytes()).hexdigest() for x in [V,A,H])+'\n')
 (p/'self/ns').mkdir(parents=True); (p/'1/ns').mkdir(parents=True)
 ns=p/'self/ns/mnt'; ns.touch(); os.link(ns,p/'1/ns/mnt')
 mi=p/'self/mountinfo'; mi.write_text('1 0 1:2 / / rw - ext4 root rw\n')
 if case=='shared': mi.write_text(mi.read_text().replace('rw -','rw shared:1 -'))
 if case=='absent': c.unlink()
 if case=='clean': c.write_text('tap_duration_ms=5000\n')
 for name,num in [('composer_host','101'),(a,'102')]:
  if case=='offline' or (case=='aod_off' and name==a): continue
  (r/name).write_text(num); (p/num).mkdir()
  (p/num/'stat').write_text(num+' (svc) S '+'0 '*18+'100 0\n')
  pd=p/num
  (pd/'ns').mkdir(); os.link(ns,pd/'ns/mnt')
  (pd/'status').write_text('State: S\n')
  os.link(H if num=='101' else A,pd/'exe')
  if num=='101':
   (pd/'map_files').mkdir(); os.link(V,pd/'map_files/1-2')
   (pd/'maps').write_text('1-2 r-xp 0 00:01 99 '+str(V)+'\n')
  if case=='prestat': (pd/'stat').unlink()
 for cmd in 'printf dirname stat chmod cmp sha256sum mkdir rmdir rm cat'.split(): (b/cmd).symlink_to('/usr/bin/'+cmd)
 for cmd in 'chown chcon ls'.split():
  (b/cmd).write_text('#!/bin/sh\nexit 0\n'); (b/cmd).chmod(0o700)
 (b/'ls').write_text('#!/bin/sh\necho u:object_r:fixture:s0\n')
 for cmd in 'mount umount service_control'.split():
  (b/cmd).write_text(stub); (b/cmd).chmod(0o700)
 (b/'pidof').write_text('#!/bin/sh\n[ -f "$1" ] || exit 1\nread -r x < "$1" || :; echo "$x"\n')
 (b/'mv').write_text("""#!/bin/sh
case "$FAULT:$*" in
badmv:*/swap.*) exit 1;;
falsemv:*/swap.*) exit 0;;
journal:*/head) exit 1;;
migratebad:*/.aod_gesture.conf.migrate.*) exit 1;;
migratefalse:*/.aod_gesture.conf.migrate.*) exit 0;;
esac
exec /usr/bin/mv "$@"
""")
 for x in ['pidof','mv']: (b/x).chmod(0o700)
 sh=['/bin/sh'] if engine=='host' else ['/usr/bin/qemu-aarch64','-cpu','max',str(rt/'ld-musl-aarch64.so.1'),'--library-path',str(rt),str(rt/'sh')]
 (b/'sh').write_text('#!/bin/sh\ncase "$FAULT" in dual|triple|migration33) exit 33;; esac\nexec '+shlex.join(sh)+' "$@"\n')
 (b/'sh').chmod(0o700)
 def run(label,op,rc,args=None):
  argv=args if args else [out/'hotbind_r4p8_d1.sh',op,'--root-prefix',r]
  if label in ['cut_apply','cut_restore','cut_pending']:
   hook={'cut_apply':'composer_host-stopped','cut_restore':'am-cleared','cut_pending':'vm-intent'}[label]
   script=r/'cut.sh'
   script.write_text(argv[0].read_text().replace('    seal=$sum','    seal=$sum\n    if [ "$1" = '+hook+' ]; then exit 99; fi'))
   argv[0]=script
   argv.extend(['--stage-dir',out])
  z=subprocess.run(sh+argv,env=dict(PATH=str(b),HOME=str(r),TMPDIR=str(r),FAULT=label),cwd=r,capture_output=True,text=True)
  assert 'Traceback' not in z.stderr,z.stderr
  msg=dict(engine=engine,case=case,op=op,rc=z.returncode,stdout=z.stdout.strip().splitlines()[-1:],stderr=z.stderr.strip(),tx=tx.exists(),mounts=len(t.read_text().splitlines())-1,conf=c.read_text().strip() if c.exists() else None,events=(r/'events').read_text().splitlines(),services=[(r/n).exists() for n in ['composer_host',a]])
  print(json.dumps(msg),flush=True)
  if rc is not None: assert z.returncode==rc,msg
  return msg
 if case.startswith('backup'):
  safe=r/'safe'; safe.mkdir(); (r/'alias').symlink_to(safe)
  (safe/'inner').mkdir()
  if case=='backup_hard': os.link(c,safe/'hard')
  dst={'backup_hard':safe/'hard','backup_direct':r/'alias'/'bak','backup_ancestor':r/'alias/inner/bak','backup_same':c}[case]
  run(case,'migrate',3,[out/'dijun_aod_conf_migrate.sh','--vendor-dir',data,'--backup',dst])
  if case=='backup_ancestor': assert not (safe/'inner/bak').exists()
  if case=='backup_same': assert dst.read_text()==legacy
  return
 if case=='backup_link': raise AssertionError()
 if case=='link': tx.symlink_to(r/'bin')
 if case=='foreign': t.write_text(t.read_text()+f'foreign {V} ext4 rw 0 0\n')
 if case=='reused': (r/'seq').write_text('101')
 if case=='missing_before': (r/'composer_host').write_text('101 102')
 if case=='denied':
  (b/'stat').unlink()
  (b/'stat').write_text('#!/bin/sh\ncase "$*" in *map_files*) echo EACCES >&2; exit 1;; esac\nexec /usr/bin/stat "$@"\n')
  (b/'stat').chmod(0o700)
 if case=='nocmd': (b/'service_control').unlink()
 faults=dict(dual=33,triple=33,partial=15,late=15,link=33,foreign=13,nocmd=2,unreadable=63,lost=62,lost_busy=62,reused=63,denied=63,stop_error=61,badmv=46,offline=63,nostat=63,timeback=63,aod_off=63,missing_before=63,mode1=60,noauth=60,prestat=63,shared=13,zombie=63,missing=63,wrongexe=63,wrongns=63,migration33=33,falsemv=47,journal=44,migratebad=46,migratefalse=47,modeflip=63,write=10,wrongmap=63)
 undo=dict(dual_restore=62,lost_change=50,lost_services=50,rebind=52,busy_conf=45,final_conf=45,final_table=52,final_attr=45,damaged=50,lost_head=50,rollback_busy=53)
 if case.startswith('cut_'):
  if case=='cut_restore': run('ok','--mount',0)
  cut=run(case,'--unmount' if case=='cut_restore' else '--mount',99)
  assert cut['tx']
  retry=run('ok','--unmount',52 if case=='cut_pending' else 0)
  if case!='cut_pending': assert not retry['tx'] and retry['services']==[True,True] and retry['mounts']==0 and retry['conf']==legacy.strip()
  else: assert retry['tx'] and not retry['events']
  return
 m=run('ok' if case in undo else case,'--mount',faults.get(case,0))
 if case in faults:
  if case in 'offline denied missing_before aod_off mode1 noauth prestat shared foreign'.split(): assert not m['events']
  if case in ('partial','late','migration33','badmv','falsemv','migratebad','migratefalse'): assert not m['tx'] and not m['mounts']
  if case in ('dual','triple','lost_busy'):
   assert 'RECOVERY_RC=53' in m['stderr'] and m['tx']
   if case=='triple': assert 'error=54' in m['stderr']
   if case=='lost_busy': assert m['services']==[True,True]
   if case!='triple': assert not run('ok','--unmount',0)['tx']
  return
 if case in ('lost_change','lost_services','lost_head'): (tx/case[5:]).unlink()
 if case=='damaged':
  last=tx/('r.'+(tx/'head').read_text().split()[0])
  last.write_text(last.read_text().replace('active','recovering'))
 if case=='rebind':
  t.write_text(t.read_text().replace('fixture '+str(V),'newowner '+str(V)))
  mi.write_text(mi.read_text().replace('200 1','300 1'))
 if case=='busy_conf': c.write_text('userchange\n')
 u=run('dual' if case=='rollback_busy' else case,'--unmount',undo.get(case,0))
 if case in undo:
  assert u['tx']
  if case=='rebind': assert 'umount '+v not in u['events']
  if case.startswith('lost_') or case=='damaged': assert m['events']==u['events']
  if case=='busy_conf': assert u['conf']=='userchange'
  if case=='dual_restore':
   assert 'RECOVERY_RC=62' in u['stderr'] and 'error=64' in u['stderr']
   assert u['events'].count('start '+a)==1
  if case in ('dual_restore','rollback_busy'):
   again=run('ok','--unmount',0)
   assert not again['tx'] and again['services']==[True,True]
 else:
  assert not u['tx'] and u['mounts']==0 and u['services']==[True,True]
  if case=='normal': assert c.read_text()==legacy and run('ok','--unmount',0)['events']==u['events']
  if case=='absent': assert not c.exists()
import sys
cases='normal link backup_direct backup_ancestor backup_same foreign partial late dual triple badmv nocmd unreadable offline nostat timeback stop_error lost dual_restore lost_change lost_services rebind busy_conf final_conf final_table aod_off lost_busy denied reused missing_before mode1 noauth prestat shared zombie missing wrongexe wrongns migration33 falsemv journal migratebad migratefalse modeflip backup_hard damaged lost_head rollback_busy final_attr absent clean write wrongmap cut_apply cut_restore cut_pending'.split()
for e in os.environ.get('ENGINES','host mksh130').split():
 for x in sys.argv[1:] or cases: scenario(e,x)
