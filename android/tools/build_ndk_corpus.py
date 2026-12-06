#!/usr/bin/env python3
"""Build normal NDK O0/O1/O2 stripped libraries/APKs, then compare on Android."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import struct
import sys
import time
import zipfile
from ndk_environment import LOCK, ROOT, doctor

spec=importlib.util.spec_from_file_location('cp',ROOT/'android/catprotect_android.py')
cp=importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)


from tool_paths import java_home_default,sdk_default

def run(*args):
    print('RUN',' '.join(map(str,args)),flush=True)
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,
                     encoding='utf-8',errors='replace',timeout=120)
    if p.returncode:
        raise RuntimeError(p.stdout+p.stderr)
    return p.stdout.strip()


def check_linkage(elf):
    """Prove the corpus actually contains constructor/GOT/canary mechanisms."""
    got=[]
    imported=set()
    for s in elf.sections:
        if s[1]!=11:continue
        strings_section=elf.sections[s[6]]
        strings=cp.checked_slice(elf.data,strings_section[4],strings_section[5])
        for off in range(s[4],s[4]+s[5],cp.SYM.size):
            index,_,_,section,_,_=cp.SYM.unpack_from(elf.data,off)
            if section==0:imported.add(strings[index:].split(b'\0',1)[0].decode())
    for s in elf.sections:
        if s[1]!=4:continue
        symbols=elf.sections[s[6]]
        strings_section=elf.sections[symbols[6]]
        strings=cp.checked_slice(elf.data,strings_section[4],strings_section[5])
        for off in range(s[4],s[4]+s[5],24):
            target,info,_=struct.unpack_from('<QQq',elf.data,off)
            if (info&0xffffffff)!=1025:continue  # R_AARCH64_GLOB_DAT
            index=cp.SYM.unpack_from(elf.data,symbols[4]+(info>>32)*cp.SYM.size)[0]
            name=strings[index:].split(b'\0',1)[0].decode()
            if name=='cp_ndk_state':got.append(target)
    assert got,'corpus did not produce the required dynamic GOT relocation'
    assert '__stack_chk_fail' in imported,'canary fixture was optimized away'
    assert any(s[1]==14 and s[5]>0 for s in elf.sections),'constructor array missing'
    return dict(state_glob_dat_targets=got,constructor_array=True,stack_chk_fail_import=True)


def device(adb,serial,artifacts,out,expected_cases=256):
    def call(*args):return run(adb,'-s',serial,*args)
    deadline=time.monotonic()+180
    print('Waiting for Android boot:',serial,flush=True)
    while True:
        probe=subprocess.run([str(adb),'-s',serial,'shell','getprop','sys.boot_completed'],
            capture_output=True,text=True,timeout=10)
        if probe.returncode==0 and probe.stdout.strip()=='1':break
        if time.monotonic()>=deadline:raise RuntimeError('Android boot did not complete: '+serial)
        time.sleep(2)
    report=dict(abi=call('shell','getprop','ro.product.cpu.abilist'),
        bridge=call('shell','getprop','ro.dalvik.vm.native.bridge'),
        page_size=call('shell','getconf','PAGE_SIZE'),serial=serial,runs=[])
    # Fixed test package only; newly generated test identity needs a clean install.
    subprocess.run([str(adb),'-s',serial,'uninstall','org.catprotect.corpus'],capture_output=True,timeout=30)
    for artifact in artifacts:
        for kind in ('baseline','protected'):
            apk=Path(artifact[kind])
            call('install','-r',apk)
            for iteration in range(2):
                call('shell','am','force-stop','org.catprotect.corpus')
                call('logcat','-c')
                launch=call('shell','am','start','-W','-n','org.catprotect.corpus/.MainActivity')
                deadline=time.monotonic()+25
                while True:
                    log=call('logcat','-d','-s','CatProtectCorpus:I','AndroidRuntime:E','libc:F')
                    if f'CATPROTECT_NDK cases={expected_cases} failures=0' in log:break
                    if 'FATAL EXCEPTION' in log or time.monotonic()>deadline:
                        (out/'device-failure.log').write_text(launch+'\n'+log)
                        raise RuntimeError(f'O{artifact["optimization"]} {kind} failed: '+log)
                    time.sleep(1)
                report['runs'].append(dict(optimization=artifact['optimization'],kind=kind,
                    iteration=iteration,apk_sha256=cp.sha(apk.read_bytes()),cases=expected_cases,failures=0,log=log))
                print(f'NDK O{artifact["optimization"]} {kind} run={iteration} PASS cases={expected_cases}',flush=True)
    (out/'device-results.json').write_text(json.dumps(report,indent=2)+'\n')
    print('NDK_ANDROID_PASS 3 optimization levels; baseline/protected; 2 runs each')


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--ndk',type=Path,default=ROOT/'build/android-lab/toolchains'/LOCK['ndk']['archive_root'])
    p.add_argument('--sdk',type=Path,default=sdk_default(),required=sdk_default() is None)
    p.add_argument('--java-home',type=Path,default=java_home_default(),required=java_home_default() is None)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--serial',help='explicitly install only the fixed org.catprotect.corpus fixture')
    p.add_argument('--relocations',choices=['rela','relr'],default='rela')
    p.add_argument('--device-only',action='store_true',help='run device checks for already built artifacts')
    a=p.parse_args()
    out=a.output.resolve()
    if a.device_only:
        if not a.serial:p.error('--device-only requires --serial')
        device(a.sdk/'platform-tools/adb.exe',a.serial,json.loads((out/'artifacts.json').read_text()),out)
        return
    if out.exists():raise RuntimeError('use a new output directory')
    env=doctor(a.ndk.resolve(),a.sdk.resolve(),a.java_home.resolve())
    if not env['ready']:raise RuntimeError(json.dumps(env))
    out.mkdir(parents=True)
    (out/'environment.json').write_text(json.dumps(env,indent=2)+'\n')
    sources=ROOT/'android/examples/ndk'
    bt=a.sdk/'build-tools'/LOCK['build_tools']
    jar=a.sdk/'platforms'/LOCK['platform']/'android.jar'
    java=a.java_home/'bin/java.exe'
    tools=a.ndk/'toolchains/llvm/prebuilt'/LOCK['ndk']['host']/'bin'
    key=out/'test-key.p12'
    os.environ['CATPROTECT_TEST_PASSWORD']='android-test-only'
    run(a.java_home/'bin/keytool.exe','-genkeypair','-keystore',key,'-alias','catprotect-test',
        '-storepass:env','CATPROTECT_TEST_PASSWORD','-keypass:env','CATPROTECT_TEST_PASSWORD',
        '-dname','CN=CatProtect NDK Test','-keyalg','RSA','-keysize','2048','-validity','365')
    classes=out/'classes';classes.mkdir()
    dex=out/'dex';dex.mkdir()
    run(a.java_home/'bin/javac.exe','-source','8','-target','8','-bootclasspath',jar,
        '-d',classes,sources/'MainActivity.java')
    run(java,'-cp',bt/'lib/d8.jar','com.android.tools.r8.D8','--min-api',str(LOCK['api']),
        '--lib',jar,'--output',dex,*classes.rglob('*.class'))
    resource=out/'resources.apk'
    run(bt/'aapt2.exe','link','-I',jar,'--manifest',sources/'AndroidManifest.xml','-o',resource)
    artifacts=[]
    for optimization in (0,1,2):
        work=out/f'O{optimization}';work.mkdir()
        original=work/'unstripped.so';stripped=work/'libcatprotectcorpus.so'
        run(tools/'clang.exe','--target=aarch64-linux-android23','-fPIC',f'-O{optimization}',
            '-fstack-protector-strong','-c',sources/'corpus_c.c','-o',work/'corpus_c.o')
        run(tools/'clang++.exe','--target=aarch64-linux-android23','-shared','-fPIC','-static-libstdc++',
            f'-O{optimization}','-fno-exceptions','-fno-rtti','-fstack-protector-strong',
            '-Wl,-z,max-page-size=16384','-Wl,-soname,libcatprotectcorpus.so',
            '-Wl,--pack-dyn-relocs='+('relr' if a.relocations=='relr' else 'none'),
            '-Wl,-Map,'+str(work/'link.map'),sources/'corpus.cpp',work/'corpus_c.o','-o',original)
        elf=cp.Elf(original.read_bytes())
        linkage=check_linkage(elf)
        (work/'linkage.json').write_text(json.dumps(linkage,indent=2)+'\n')
        selections=[]
        for name in ('cp_ndk_integer','cp_ndk_global','cp_ndk_c'):
            va,size=elf.symbol(name)
            selections.append(dict(name=name,va=hex(va),size=hex(size)))
        run(tools/'llvm-strip.exe','--strip-all',original,'-o',stripped)
        try:cp.Elf(stripped.read_bytes()).symbol('cp_ndk_global')
        except cp.Rejected:pass
        else:raise AssertionError('hidden symbol survived strip; explicit-region fixture is ineffective')
        inspection=cp.inspect_bytes(original.read_bytes(),
            [{'symbol':n} for n in ('cp_ndk_integer','cp_ndk_global','cp_ndk_c','cp_ndk_canary')],cp.BACKEND,work)
        (work/'capabilities.json').write_text(json.dumps(inspection,indent=2)+'\n')
        assert inspection['eligible']==3,inspection
        canary=inspection['functions'][3]
        assert not canary['eligible'] and canary['reason'],canary
        config=work/'selection.json'
        stripped_inspection=cp.inspect_bytes(stripped.read_bytes(),selections,cp.BACKEND,work)
        assert stripped_inspection['eligible']==3,stripped_inspection
        (work/'stripped-capabilities.json').write_text(json.dumps(stripped_inspection,indent=2)+'\n')
        config.write_text(json.dumps(dict(schema=1,libraries={'lib/arm64-v8a/libcatprotectcorpus.so':selections}),indent=2)+'\n')
        unsigned=work/'unsigned.apk'
        with zipfile.ZipFile(resource) as src,zipfile.ZipFile(unsigned,'w') as dst:
            for info in src.infolist():dst.writestr(info,src.read(info))
            dst.write(dex/'classes.dex','classes.dex',compress_type=zipfile.ZIP_DEFLATED)
            dst.write(stripped,'lib/arm64-v8a/libcatprotectcorpus.so',compress_type=zipfile.ZIP_STORED)
        aligned=work/'aligned.apk';baseline=work/'baseline.apk';protected=work/'protected.apk'
        run(bt/'zipalign.exe','-P','16','-f','4',unsigned,aligned)
        run(java,'-jar',bt/'lib/apksigner.jar','sign','--ks',key,'--ks-key-alias','catprotect-test',
            '--ks-pass','env:CATPROTECT_TEST_PASSWORD','--out',baseline,aligned)
        run(java,'-jar',bt/'lib/apksigner.jar','verify','--verbose',baseline)
        run(sys.executable,ROOT/'android/catprotect_android.py','apk',baseline,protected,
            '--selection',config,'--build-tools',bt,'--java',java,'--keystore',key,
            '--alias','catprotect-test','--password-env','CATPROTECT_TEST_PASSWORD')
        artifacts.append(dict(optimization=optimization,baseline=str(baseline),protected=str(protected),
                              selections=selections,sectionless=False,relocations=a.relocations,
                              execution='not_verified'))
    (out/'artifacts.json').write_text(json.dumps(artifacts,indent=2)+'\n')
    if a.serial:device(a.sdk/'platform-tools/adb.exe',a.serial,artifacts,out)
    print('NDK_CORPUS_BUILD_PASS',out)


if __name__=='__main__':main()
