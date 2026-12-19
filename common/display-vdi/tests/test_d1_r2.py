# SPDX-License-Identifier: Apache-2.0
"""Run real shell with a closed PATH. Only synthetic trees, no privileged calls."""
import os, sys, tempfile, subprocess, shlex
from pathlib import Path

work, stage, old = map(lambda x: Path(x).resolve(), sys.argv[1:])
assert __debug__ and work.name == 'orca24_d1' and work.parent.name == '.build_tmp'
rt = work/'rt'
v = 'libdisplay_composer_vdi_impl.z.so'
a = 'dijun_smart_aod_daemon'
legacy = 'duration_ms=5000\nforce_aod_off=1\n'
stub = r'''#!/bin/sh
set -eu
r=$FIX
t=$r/proc/mounts
cmd=${0##*/}
echo "$cmd $*" >>"$r/events"
hit() {
    case ",$FAULT," in
        *",$1,"*) [ ! -e "$r/once-$1" ] || return 1; : > "$r/once-$1" ;;
        *) return 1 ;;
    esac
}
case "$cmd" in
 mount)
    [ "$1" = -o ] && [ "$2" = bind ]
    case "$4" in "$r"/vendor/*) ;; *) exit 95 ;; esac
    if [ "$4" = "$AT" ] && hit aod; then exit 8; fi
    mv "$4" "$4.stock"
    ln "$3" "$4"
    echo "disk $4 ext4 rw 0 0" >> "$t"
    if [ "$4" = "$AT" ] && hit write; then : > "${3%/*}/original"; fi
    if [ "$4" = "$AT" ] && hit journal; then ln -s "$r/bin" "${3%/*}/next"; fi
    if [ "$4" = "$AT" ] && hit interrupt; then kill -TERM "$PPID"; fi
    ;;
 umount)
    case "$1" in "$r"/vendor/*) ;; *) exit 95 ;; esac
    if hit busy; then exit 1; fi
    mv "$1.stock" "$1"
    grep -v -F " $1 " "$t" > "$t.new"
    mv "$t.new" "$t" ;;
 sleep) : ;;
 pidof) [ -f "$r/$1.pid" ] && cat "$r/$1.pid" ;;
 service_control)
    if [ "$1" = stop ]; then
        if hit stop; then exit 1; fi
        rm -f "$r/$2.pid"
        exit 0
    fi
    [ "$1" = start ]
    if hit start; then exit 1; fi
    if hit missing; then exit 0; fi
    if hit persistent || [ -e "$r/once-persistent" ]; then exit 1; fi
    p=$(cat "$r/sequence")
    echo "$((p+1))" > "$r/sequence"
    echo "$p" > "$r/$2.pid"
    pd=$r/proc/$p
    mkdir -p "$pd/map_files"
    if hit zombie; then echo "State: Z" > "$pd/status"; else echo "State: S" > "$pd/status"; fi
    if [ "$2" = composer_host ]; then
        echo "1000-2000 r-xp 0 00:01 1 $VT" > "$pd/maps"
        target=$VT
        if hit wrongmap; then target=$VT.stock; fi
        ln "$target" "$pd/map_files/1000-2000"
    else
        target=$AT
        if hit wrongexe; then target=$AT.stock; fi
        ln "$target" "$pd/exe"
    fi ;;
 mv)
    case "$*" in
        *"/.aod_gesture.conf.migrate."*) if hit mig33; then exit 33; fi
            if hit migfalse; then exit 0; fi ;;
        *"/swap."*) if hit replace; then exit 7; fi
            if hit false; then exit 0; fi ;;
    esac
    exec /usr/bin/mv "$@" ;;
 cat)
    case "$1" in */aod_gesture.conf) if hit write; then exit 7; fi ;; esac
    exec /usr/bin/cat "$@" ;;
esac
'''
def case(name, fault='', rc=0, *, original=False):
    with tempfile.TemporaryDirectory(dir=work) as td:
        r=Path(td)
        bin=r/'bin'
        data=r/'data/vendor/dijun'
        vt=r/'vendor/lib64'/v
        at=r/'vendor/bin'/a
        table=r/'proc/mounts'
        tx=data/'.r4p8_d1_hotbind_bak'
        conf=data/'aod_gesture.conf'
        for p in (bin,data,vt.parent,at.parent,table.parent):
            p.mkdir(parents=True)
        (r/'.d1-fixture').touch()
        (r/'events').touch()
        vt.write_text('base-v')
        at.write_text('base-a')
        conf.write_text(legacy)
        conf.chmod(0o640)
        (r/'sequence').write_text('300\n')
        initial='root / rootfs rw 0 0\n'
        if name.startswith('foreign'):
            initial+=f'disk {vt} ext4 rw 0 0\n'
            vt.write_text('foreign')
        table.write_text(initial)
        if name.endswith('link'):
            tx.symlink_to(bin)
        for cmd in 'printf dirname stat chmod chown ls cmp sha256sum mkdir rmdir rm ln grep'.split():
            (bin/cmd).symlink_to('/usr/bin/'+cmd)
        if engine=='toybox130':
            toy=work/'toy'
            for cmd in 'printf dirname stat chmod chown ls cmp sha256sum mkdir rmdir rm'.split():
                tool=bin/cmd
                tool.unlink()
                line=shlex.join(['/usr/bin/qemu-aarch64','-cpu','max',str(rt/'ld-musl-aarch64.so.1'),'--library-path',str(toy),str(toy/'toybox'),cmd])
                tool.write_text('#!/bin/sh\nexec '+line+' "$@"\n')
                tool.chmod(0o700)
        for cmd in 'mount umount service_control pidof sleep mv cat'.split():
            (bin/cmd).write_text(stub)
            (bin/cmd).chmod(0o700)
        (bin/'sh').write_text('#!/bin/sh\ncase "$FAULT" in return33*) exit 33;; esac\nexec '+shlex.join(prefix)+' "$@"\n')
        (bin/'sh').chmod(0o700)
        env=dict(PATH=str(bin),FIX=td,VT=str(vt),AT=str(at),FAULT=fault,TMPDIR=td,HOME=td,LC_ALL='C')
        def run(action,code,fail=False):
            cmd=prefix+[str((old if original else stage)/'hotbind_r4p8_d1.sh'),'--'+action,
                        '--stage-dir',str(stage),'--root-prefix',td,'--mounts-file',str(table)]
            if original: cmd+=['--no-restart']
            p=subprocess.run(cmd,env=env,cwd=r,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=70)
            print(engine,name,action,p.returncode,p.stdout.replace(td,'<fixture>').strip(),flush=True)
            assert p.returncode==code,(name,code,p.returncode)
            if original: assert 'symlink_bak_dir' in p.stdout
            assert (f'HOTBIND_R4P8_D1_{action.upper()}_OK=1' in p.stdout)==(code==0 and not original)
            assert ('RECOVERY_FAILED=1' in p.stdout)==fail
            if name=='migration-busy' and action=='mount': assert 'FIRST_RC=33 RECOVERY_RC=53' in p.stdout
            if name=='migration33': assert 'FIRST_RC=33 RECOVERY_RC=0' in p.stdout
            if not original and code!=0 and action=='mount' and code not in (13,33,34):
                assert f'FIRST_RC={code} ' in p.stdout
        if name.startswith('foreign'):
            run('mount',13)
            run('unmount',13)
            assert not (r/'events').read_text().count('mount ') and vt.read_text()=='foreign'
            assert conf.read_text()==legacy and table.read_text()==initial
            return
        fail=name in ('rollback-busy','persistent','migration-busy')
        run('mount',rc,fail)
        if not rc and not original:
            assert 'tap_duration_ms=5000\n' in conf.read_text()
            assert 'aod_duration_ms=180000\n' in conf.read_text()
            assert 'force_aod_off=1' in conf.read_text()
            assert vt.samefile(tx/v) and at.samefile(tx/a)
            run('mount',13)
            if name=='retry':
                run('unmount',53,True)
                assert tx.is_dir()
            if name=='config-drift':
                saved=conf.read_bytes()
                conf.write_text('user edit')
                run('unmount',45,True)
                assert conf.read_text()=='user edit'
                conf.write_bytes(saved)
            run('unmount',0)
            events=(r/'events').read_text().count('service_control')
            run('unmount',0)
            assert events==(r/'events').read_text().count('service_control')
        if fail:
            assert tx.is_dir()
            env['FAULT']=''
            if name=='persistent': (r/'once-persistent').unlink()
            run('unmount',0)
        assert vt.read_text()=='base-v' and at.read_text()=='base-a'
        assert table.read_text()==initial and conf.read_text()==legacy and conf.stat().st_mode & 0o777==0o640
        assert tx.is_symlink() if name.endswith('link') else not tx.exists()
        if name=='partial':
            ops=[x for x in (r/'events').read_text().splitlines() if x.startswith('umount ')]
            assert ops==['umount '+str(vt)]
cases=[('legacy-link','',0),('reject-link','',33),('foreign-aod','aod',13),
       ('migration33','return33',33),('partial','aod',15),('write','write',10),('journal','journal',44),('replace','replace',46),
       ('false-success','false',47),('migrate-mv','mig33',46),('migrate-false','migfalse',47),
       ('stop','stop',61),('start','start',62),('missing','missing',63),
       ('not-live','zombie',63),('wrong-map','wrongmap',63),('wrong-exe','wrongexe',63),
       ('interrupt','interrupt',143),('migration-busy','return33,busy',33),('rollback-busy','aod,busy',15),
       ('persistent','persistent',62),('retry','busy',0),('config-drift','',0),('positive','',0)]
engines=[('host',['/bin/sh']),('mksh130',['/usr/bin/qemu-aarch64','-cpu','max',str(rt/'ld-musl-aarch64.so.1'),'--library-path',str(rt),str(rt/'sh')])]
if os.getenv('D1_TOYBOX')=='1':
    engines=[('toybox130',engines[1][1])]
    cases=[c for c in cases if c[0] in ('migration33','positive','replace')]
for engine,prefix in engines:
    for name,fault,rc in cases:
        case(name,fault,rc,original=name=='legacy-link')
        print('PASS',engine,name,flush=True)
