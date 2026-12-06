#!/usr/bin/env python3
"""Build a real JNI APK without Gradle or downloading a toolchain.

The assembly-only fixture deliberately has no libc or NDK-header dependencies.
General C/C++ business libraries should be built using the NDK.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[2]


def run(*args):
    print("RUN", " ".join(map(str,args)), flush=True)
    subprocess.run(list(map(str,args)),check=True)


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--sdk',type=Path,required=True)
    p.add_argument('--java-home',type=Path,required=True)
    p.add_argument('--llvm',type=Path,required=True)
    p.add_argument('--build-tools',default='36.1.0')
    p.add_argument('--output',type=Path,default=ROOT/'build/android-demo')
    a=p.parse_args()
    out=a.output.resolve(); out.mkdir(parents=True,exist_ok=True)
    bt=a.sdk/'build-tools'/a.build_tools
    examples=ROOT/'android/examples'
    java=a.java_home/'bin/java.exe'; javac=a.java_home/'bin/javac.exe'
    jar=a.sdk/'platforms/android-35/android.jar'
    clang=a.llvm/'clang.exe'
    so=out/'libcatprotectdemo.so'
    run(clang,'--target=aarch64-linux-android23','-fuse-ld=lld','-nostdlib','-shared',
        '-O1','-fno-builtin','-fno-stack-protector','-fno-asynchronous-unwind-tables',
        '-Wl,-z,max-page-size=16384','-Wl,-soname,libcatprotectdemo.so',
        examples/'native.S',examples/'portable.c','-o',so)
    classes=out/'classes'; classes.mkdir(exist_ok=True)
    run(javac,'-source','8','-target','8','-bootclasspath',jar,'-d',classes,examples/'MainActivity.java')
    dex=out/'dex';dex.mkdir(exist_ok=True)
    run(java,'-cp',bt/'lib/d8.jar','com.android.tools.r8.D8','--min-api','23','--lib',jar,
        '--output',dex,*classes.rglob('*.class'))
    resource=out/'resources.apk'
    run(bt/'aapt2.exe','link','-I',jar,'--manifest',examples/'AndroidManifest.xml','-o',resource)
    unsigned=out/'baseline-unsigned.apk'
    with zipfile.ZipFile(resource) as src,zipfile.ZipFile(unsigned,'w') as dst:
        for info in src.infolist(): dst.writestr(info,src.read(info))
        dst.write(dex/'classes.dex','classes.dex',compress_type=zipfile.ZIP_DEFLATED)
        dst.write(so,'lib/arm64-v8a/libcatprotectdemo.so',compress_type=zipfile.ZIP_STORED)
    key=out/'test-key.p12'
    os.environ['CATPROTECT_TEST_PASSWORD']='android-test-only'
    if not key.exists():
        # Generated local test identity, never a production signing key.
        run(a.java_home/'bin/keytool.exe','-genkeypair','-keystore',key,'-alias','catprotect-test',
            '-storepass:env','CATPROTECT_TEST_PASSWORD','-keypass:env','CATPROTECT_TEST_PASSWORD',
            '-dname','CN=CatProtect Local Test','-keyalg','RSA','-keysize','2048','-validity','365')
    aligned=out/'baseline-aligned.apk';baseline=out/'baseline.apk'
    run(bt/'zipalign.exe','-P','16','-f','4',unsigned,aligned)
    run(java,'-jar',bt/'lib/apksigner.jar','sign','--ks',key,'--ks-key-alias','catprotect-test',
        '--ks-pass','env:CATPROTECT_TEST_PASSWORD','--out',baseline,aligned)
    run(java,'-jar',bt/'lib/apksigner.jar','verify','--verbose',baseline)
    run(sys.executable,ROOT/'android/catprotect_android.py','apk',baseline,out/'protected.apk',
        '--selection',examples/'selection.json','--build-tools',bt,'--java',java,
        '--keystore',key,'--alias','catprotect-test','--password-env','CATPROTECT_TEST_PASSWORD')
    with zipfile.ZipFile(baseline) as original,zipfile.ZipFile(out/'protected.apk') as protected:
        assert original.read('classes.dex')==protected.read('classes.dex')
        assert original.read('lib/arm64-v8a/libcatprotectdemo.so')!=protected.read('lib/arm64-v8a/libcatprotectdemo.so')
    print(json.dumps({'baseline':str(baseline),'protected':str(out/'protected.apk'),
        'dex_unchanged':True,'native_library_changed':True,'device_execution':'pending'}))


if __name__=='__main__': main()
