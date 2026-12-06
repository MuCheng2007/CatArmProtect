#!/usr/bin/env python3
"""Install the checksum-pinned NDK locally or produce an explicit environment report."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import urllib.request
import zipfile

ROOT=Path(__file__).resolve().parents[2]
LOCK=json.loads((ROOT/'android/toolchain.lock.json').read_text())


from tool_paths import java_home_default,sdk_default

def digest(path,kind):
    h=hashlib.new(kind)
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):
            h.update(chunk)
    return h.hexdigest()


def install(base,direct):
    pin=LOCK['ndk']
    base.mkdir(parents=True,exist_ok=True)
    destination=base/pin['archive_root']
    if destination.exists():
        if not (destination/'source.properties').is_file():
            raise RuntimeError('existing incomplete NDK directory; preserve it and choose a new --toolchains directory')
        return destination
    archive=base/(pin['archive_root']+'-windows.zip')
    if not archive.exists():
        part=archive.with_suffix('.zip.part')
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({})) if direct else urllib.request.build_opener()
        start=part.stat().st_size if part.exists() else 0
        request=urllib.request.Request(pin['url'],headers={'Range':f'bytes={start}-'} if start else {})
        with opener.open(request,timeout=30) as response:
            append=start>0 and response.status==206
            count=start if append else 0
            next_progress=count+32*1024*1024
            with part.open('ab' if append else 'wb') as f:
                while chunk:=response.read(1024*1024):
                    f.write(chunk)
                    count+=len(chunk)
                    if count>=next_progress:
                        print(f'NDK download {count}/{pin["size"]}',flush=True)
                        next_progress=count+32*1024*1024
        if part.stat().st_size!=pin['size'] or digest(part,'sha1')!=pin['sha1']:
            raise RuntimeError('NDK archive size/checksum mismatch; not extracting')
        part.rename(archive)
    if archive.stat().st_size!=pin['size'] or digest(archive,'sha1')!=pin['sha1']:
        raise RuntimeError('cached NDK checksum mismatch; not extracting')
    print('NDK archive verified; extracting',flush=True)
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            path=(base/info.filename).resolve()
            if not path.is_relative_to(destination.resolve()):
                raise RuntimeError('archive member outside pinned NDK directory')
        z.extractall(base)
    (base/'ndk-download-verification.json').write_text(json.dumps(dict(
        url=pin['url'],size=archive.stat().st_size,sha1=digest(archive,'sha1'),
        sha256=digest(archive,'sha256')),indent=2)+'\n')
    return destination


def doctor(ndk,sdk,java_home):
    report=dict(schema=1,lock=LOCK,ndk=str(ndk),sdk=str(sdk),java_home=str(java_home),checks=[])
    def check(name,passed,detail):
        report['checks'].append(dict(name=name,pass_=bool(passed),detail=detail))
    properties=ndk/'source.properties'
    text=properties.read_text() if properties.is_file() else ''
    revision=next((line.split('=',1)[1].strip() for line in text.splitlines() if line.startswith('Pkg.Revision')),None)
    check('ndk_revision',revision==LOCK['ndk']['revision'],revision)
    bin_dir=ndk/'toolchains/llvm/prebuilt'/LOCK['ndk']['host']/'bin'
    for name,executable in [('clang',bin_dir/'clang.exe'),('linker',bin_dir/'ld.lld.exe'),('java',java_home/'bin/java.exe')]:
        if not executable.is_file():
            check(name,False,str(executable)+' missing')
            continue
        p=subprocess.run([str(executable),'-version' if name=='java' else '--version'],
                         capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=30)
        version=(p.stdout+p.stderr).strip()
        valid=p.returncode==0
        if name=='java':
            valid=valid and f'"{LOCK["java_major"]}.' in version
        check(name,valid,version)
    for name,path in [('platform',sdk/'platforms'/LOCK['platform']/'android.jar'),
                      ('build_tools',sdk/'build-tools'/LOCK['build_tools']/'aapt2.exe'),
                      ('adb',sdk/'platform-tools/adb.exe')]:
        check(name,path.is_file(),str(path))
    report['ready']=all(r['pass_'] for r in report['checks'])
    return report


def main():
    p=argparse.ArgumentParser()
    p.add_argument('command',choices=['install','doctor'])
    p.add_argument('--toolchains',type=Path,default=ROOT/'build/android-lab/toolchains')
    p.add_argument('--ndk',type=Path)
    p.add_argument('--sdk',type=Path,default=sdk_default(),required=sdk_default() is None)
    p.add_argument('--java-home',type=Path,default=java_home_default(),required=java_home_default() is None)
    p.add_argument('--report',type=Path,default=ROOT/'build/android-milestones/A04/environment.json')
    p.add_argument('--direct',action='store_true',help='explicitly bypass environment HTTP proxies for download')
    a=p.parse_args()
    ndk=a.ndk or a.toolchains/LOCK['ndk']['archive_root']
    if a.command=='install':
        if a.ndk:
            p.error('--ndk is for doctor; install uses --toolchains')
        ndk=install(a.toolchains,a.direct)
    report=doctor(ndk.resolve(),a.sdk.resolve(),a.java_home.resolve())
    a.report.parent.mkdir(parents=True,exist_ok=True)
    a.report.write_text(json.dumps(report,indent=2)+'\n')
    for row in report['checks']:
        print(row['name'],'PASS' if row['pass_'] else 'FAIL',row['detail'])
    print('NDK_ENVIRONMENT_READY' if report['ready'] else 'NDK_ENVIRONMENT_INCOMPLETE',a.report)
    return 0 if report['ready'] else 2


if __name__=='__main__':
    raise SystemExit(main())
