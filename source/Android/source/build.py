"""Build Appa from reviewed source with JDK 17 and Google's Android SDK 36.
No Gradle plugins, Maven dependencies, downloads or credentials in this project.
"""
import argparse, hashlib, os, shutil, subprocess, sys, zipfile
from pathlib import Path

ROOT=Path(__file__).resolve().parent
WIN=os.name=="nt"
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--out",required=True,type=Path,help="A fresh output directory outside this source tree")
    opts=p.parse_args()
    dest=opts.out.resolve()
    if dest==ROOT or ROOT in dest.parents: raise SystemExit("Choose an external build directory")
    dest.mkdir(parents=True,exist_ok=False)
    sdk=Path(os.environ["ANDROID_SDK_ROOT"]).resolve()
    jdk=Path(os.environ["JAVA_HOME"]).resolve()
    bt=sdk/"build-tools/36.0.0"; platform=sdk/"platforms/android-36/android.jar"
    ext=".exe" if WIN else ""
    def run(*args):subprocess.run([str(x) for x in args],check=True)
    javac=jdk/("bin/javac"+ext); java=jdk/("bin/java"+ext); aapt=bt/("aapt2"+ext);align=bt/("zipalign"+ext)
    classes=dest/"classes";classes.mkdir()
    sources=sorted((ROOT/"src").rglob("*.java"))
    run(javac,"-encoding","UTF-8","--release","8","-classpath",platform,"-g:none","-d",classes,*sources)
    classjar=dest/"compiled.jar"
    with zipfile.ZipFile(classjar,"x") as z:
        for f in sorted(classes.rglob("*.class")):z.write(f,f.relative_to(classes).as_posix())
    dex=dest/"dex";dex.mkdir()
    run(java,"-cp",bt/"lib/d8.jar","com.android.tools.r8.D8","--release","--min-api","28","--lib",platform,"--output",dex,classjar)
    run(aapt,"compile","--dir",ROOT/"res","-o",dest/"resources.zip")
    raw=dest/"unaligned.apk"
    linked=dest/"linked.apk"
    run(aapt,"link","-o",linked,"--manifest",ROOT/"AndroidManifest.xml","-I",platform,"-A",ROOT/"assets","--min-sdk-version","28","--target-sdk-version","36","--version-name","0.5.0-alpha.1+explore.1","--version-code","50002",dest/"resources.zip")
    with zipfile.ZipFile(raw,"x") as z, zipfile.ZipFile(linked) as source:
        for orig in source.infolist():
            item=zipfile.ZipInfo(orig.filename,(2026,12,3,0,0,0))
            z.writestr(item,source.read(orig),compress_type=orig.compress_type,compresslevel=9)
        for f in sorted(dex.glob("classes*.dex")):
            item=zipfile.ZipInfo(f.name,(2026,12,3,0,0,0))
            z.writestr(item,f.read_bytes(),compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    unsigned=dest/"Appa-Alpha-1-unsigned.apk"
    run(align,"-P","16","4",raw,unsigned)
    run(align,"-c","-P","16","4",unsigned)
    if not os.environ.get("APPA_KEYSTORE"):
        print("Unsigned APK built. Provide APPA_KEYSTORE, APPA_KEY_ALIAS and APPA_KEYSTORE_PASS to sign.");return
    apk=dest/"Appa-Alpha-1-Android.apk"
    run(java,"-jar",bt/"lib/apksigner.jar","sign","--ks",os.environ["APPA_KEYSTORE"],"--ks-key-alias",os.environ["APPA_KEY_ALIAS"],"--ks-pass","env:APPA_KEYSTORE_PASS","--key-pass","env:APPA_KEYSTORE_PASS","--v1-signing-enabled","false","--v2-signing-enabled","true","--v3-signing-enabled","true","--v4-signing-enabled","false","--out",apk,unsigned)
    run(java,"-jar",bt/"lib/apksigner.jar","verify","--verbose","--print-certs","--min-sdk-version","28",apk)
    run(align,"-c","-P","16","4",apk)
    print("APK SHA256",hashlib.sha256(apk.read_bytes()).hexdigest(),flush=True)
if __name__=="__main__":main()
