"""Linux x86_64 launcher. No owner credentials on the command line or disk."""
import argparse, fcntl, hashlib, json, os, pathlib, platform, shutil, signal, stat, subprocess, sys, tempfile, threading
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def verify():
    manifest=ROOT/'inventory.json'
    if manifest.is_symlink():raise ValueError("Invalid inventory")
    configured=json.loads(manifest.read_bytes())
    expected=set(configured)
    actual=set()
    for base,dirs,files in os.walk(ROOT):
        for name in dirs+files:
            p=Path(base)/name
            if p.is_symlink():raise ValueError("Unexpected symbolic link in package")
        for name in files:
            p=Path(base)/name
            rel=p.relative_to(ROOT).as_posix()
            if rel=='inventory.json':continue
            if rel not in expected or not stat.S_ISREG(p.lstat().st_mode):raise ValueError("Unexpected package file: "+rel)
            h=hashlib.sha256()
            with p.open('rb') as f:
                for block in iter(lambda:f.read(2**20),b''):h.update(block)
            if h.hexdigest()!=configured[rel]:raise ValueError("Changed package file: "+rel)
            actual.add(rel)
    if expected!=actual:raise ValueError("Incomplete package")
def private(p):
    p.mkdir(mode=0o700,parents=True,exist_ok=True)
    s=p.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode&0o077 or p.resolve()!=p:
        raise ValueError("Appa needs a private, user-owned profile directory")
    return p
def run(args):
    if args.verify:verify();print("APPA_VERIFIED");return 0
    if args.check:
        verify()
        if sys.platform!='linux':raise ValueError("This check requires Linux")
        missing=[]
        for filename in ('appa-guest','libcef.so'):
            r=subprocess.run(['/usr/bin/ldd',str(ROOT/'runtime/cef'/filename)],capture_output=True,text=True,env={**os.environ,'LC_ALL':'C'},timeout=25)
            missing.extend(row.strip() for row in r.stdout.splitlines() if 'not found' in row)
            if r.returncode and not missing:raise ValueError("Cannot inspect "+filename)
        if missing:raise ValueError("Missing system libraries: "+', '.join(sorted(set(missing)))+". See README.md.")
        print("APPA_LIBRARIES_OK");return 0
    if sys.platform!='linux' or platform.machine()!='x86_64' or sys.version_info<(3,10):raise ValueError("Linux x86_64 and Python 3.10+ are required")
    if os.geteuid()==0:raise ValueError("Run Appa from a normal user account")
    if not os.environ.get("DISPLAY"):raise ValueError("X11 or XWayland display required")
    verify()
    os.umask(0o077)
    base=Path(os.environ.get('XDG_DATA_HOME',str(Path.home()/'.local/share')))
    if not base.is_absolute():raise ValueError("XDG_DATA_HOME must be absolute")
    private_mode=args.temporary or args.smoke_test or args.network_test
    outer=tempfile.TemporaryDirectory(prefix='appa-private-') if private_mode else None
    root=private(Path(outer.name) if outer else base/'appa-alpha1')
    lock=os.open(root/'session.lock',os.O_NOFOLLOW|os.O_RDWR|os.O_CREAT|os.O_CLOEXEC,0o600)
    try:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError("This Appa profile is already open")
        with tempfile.TemporaryDirectory(prefix='run-',dir=root) as temp:
            run=Path(temp)
            sites="" if private_mode else str(private(private(root/'sites')/'personal'))
            state=private((run if private_mode else root)/'state')
            app=ROOT/'runtime/app'
            child=subprocess.Popen([sys.executable,'-I','-B',str(app/'launcher_service.py')],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
            try:
                msg=dict(profile=str(run),site_profile=sites,state_dir=str(state),smoke=bool(args.smoke_test or args.network_test))
                child.stdin.write(json.dumps(msg).encode()+b'\n');child.stdin.flush()
                line=child.stdout.readline(16385)
                if len(line)>16384 or not line.endswith(b'\n'):raise ValueError("Local service could not start")
                browser=subprocess.Popen([sys.executable,'-I','-B',str(app/'desktop_browser.py')]+(['--network-test'] if args.network_test else []),stdin=subprocess.PIPE)
                def stop(signum,frame):raise KeyboardInterrupt
                signal.signal(signal.SIGTERM,stop)
                try:
                    browser.communicate(line)
                    return browser.returncode
                finally:
                    if browser.poll() is None:browser.terminate()
                    browser.wait(timeout=10)
            finally:
                child.stdin.close();child.stdout.close()
                try:child.wait(timeout=12)
                except subprocess.TimeoutExpired:child.kill();child.wait()
    finally:
        os.close(lock)
        if outer:outer.cleanup()
if __name__=='__main__':
    ap=argparse.ArgumentParser(description="Appa Alpha 1 Chromium browser for Linux")
    g=ap.add_mutually_exclusive_group()
    for flag in ('verify','check','smoke-test','network-test','temporary'):g.add_argument('--'+flag,action='store_true')
    try:sys.exit(run(ap.parse_args()))
    except (OSError,ValueError,RuntimeError) as e:sys.exit("Appa: "+str(e))
    except KeyboardInterrupt:sys.exit(130)

