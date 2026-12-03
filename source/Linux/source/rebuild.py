"""Reassemble Linux runtime from this kit, a reviewed SDK and compiled appa-guest."""
from pathlib import Path
import argparse, hashlib, json, shutil, stat, sys
A=argparse.ArgumentParser()
A.add_argument('--sdk',required=True,type=Path)
A.add_argument('--guest',required=True,type=Path)
A.add_argument('--out',required=True,type=Path)
a=A.parse_args()
if not a.guest.is_file() or not all((a.sdk/p).exists() for p in ('Release/libcef.so','Resources/icudtl.dat','LICENSE.txt','CREDITS.html')):
    A.error("Provide a CEF Linux binary SDK and compiled appa-guest")
base=Path(__file__).resolve().parent
a.out.mkdir(exist_ok=False)
shutil.copytree(base/'release-files',a.out,dirs_exist_ok=True)
cef=a.out/'runtime/cef'
cef.mkdir()
for folder in ('Release','Resources'):
    for p in sorted((a.sdk/folder).rglob('*')):
        if p.is_file() and p.name!='chrome-sandbox':
            dest=cef/p.relative_to(a.sdk/folder)
            dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(p,dest)
for f in ('LICENSE.txt','CREDITS.html'):shutil.copyfile(a.sdk/f,cef/f)
shutil.copyfile(a.guest,cef/'appa-guest')
(a.out/'Appa').chmod(0o755)
(cef/'appa-guest').chmod(0o755)
inventory={}
for p in sorted(a.out.rglob('*')):
    if p.is_file():
        h=hashlib.sha256()
        with p.open('rb') as f:
            for block in iter(lambda:f.read(2**20),b''):h.update(block)
        inventory[p.relative_to(a.out).as_posix()]=h.hexdigest()
(a.out/'inventory.json').write_text(json.dumps(inventory,indent=2)+'\n')

