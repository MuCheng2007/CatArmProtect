#!/usr/bin/env python3
"""Project APK: real FP/HFA/NEON, atomic threads and C++ throw through protected VM."""
import argparse,importlib.util,json,os,re,subprocess,sys,time,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT),str(ROOT/'android/tools')]
from a06_regression import source_identity
from a07_evidence import digest
from build_ndk_corpus import run
from ndk_environment import LOCK
from product import main as product
JAVA='''package org.catprotect.extended;import android.app.Activity;import android.os.Bundle;import android.util.Log;public class MainActivity extends Activity {static{System.loadLibrary("extended");}static native long nativeRun();public void onCreate(Bundle state){super.onCreate(state);new Thread(new Runnable(){public void run(){long checks=nativeRun();Log.i("CatProtect","CATPROTECT_EXTENDED checks="+checks+" failures="+(checks==1025?0:1));}}).start();}}'''
MANIFEST='''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.catprotect.extended"><uses-sdk android:minSdkVersion="23" android:targetSdkVersion="35"/><application android:label="CatProtect Extended" android:extractNativeLibs="false"><activity android:name=".MainActivity" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity></application></manifest>'''
ASM=r'''
.text
.global cp_fp
.type cp_fp,%function
cp_fp: fadd d0,d0,d1
ret
.size cp_fp,.-cp_fp
.global cp_hfa
.type cp_hfa,%function
cp_hfa: fadd d0,d0,d1
ret
.size cp_hfa,.-cp_hfa
.global cp_vec
.type cp_vec,%function
cp_vec: add v0.4s,v0.4s,v1.4s
ret
.size cp_vec,.-cp_vec
.global cp_atomic
.type cp_atomic,%function
cp_atomic: 1: ldaxr x1,[x0]
add x1,x1,#1
stlxr w2,x1,[x0]
cbnz w2,1b
ret
.size cp_atomic,.-cp_atomic
.global cp_unwind
.type cp_unwind,%function
cp_unwind:
.cfi_startproc
stp x29,x30,[sp,#-16]!
.cfi_def_cfa_offset 16
.cfi_offset 29,-16
.cfi_offset 30,-8
mov x29,sp
bl throw_helper
ldp x29,x30,[sp],#16
.cfi_def_cfa_offset 0
ret
.cfi_endproc
.size cp_unwind,.-cp_unwind
.section .note.GNU-stack,"",%progbits
'''
SOURCE=r'''
#include <jni.h>
#include <cstdint>
#include <thread>
#include <vector>
#include <atomic>
#include "stack_guard.h"
typedef std::uint32_t V __attribute__((vector_size(16)));
struct H2{double a,b;};struct Error{unsigned n;};static unsigned inner=0;
extern "C" {double cp_fp(double,double);H2 cp_hfa(H2);V cp_vec(V,V);void cp_atomic(void*);std::uint64_t cp_unwind(std::uint64_t);}
extern "C" __attribute__((visibility("protected"))) std::uint64_t throw_helper(std::uint64_t n){struct Scope{~Scope(){++inner;}}s;if(n&1)throw Error{(unsigned)n};return n+7;}
extern "C" JNIEXPORT jlong JNICALL Java_org_catprotect_extended_MainActivity_nativeRun(JNIEnv*,jclass){
 if(catprotect_stack_register(4194304,16,16384))return -1;unsigned checks=0,outer=0;inner=0;
 for(unsigned n=0;n<256;++n){if(cp_fp(n,0.5)!=n+0.5)return -2;++checks;H2 h=cp_hfa({(double)n,2});if(h.a!=n+2||h.b!=2)return -3;++checks;V v=cp_vec((V){n,n+1,n+2,n+3},(V){1,2,3,4});if(v[0]!=n+1||v[3]!=n+7)return -4;++checks;
  struct Scope{unsigned&x;~Scope(){++x;}};try{Scope s{outer};auto r=cp_unwind(n);if((n&1)||r!=n+7)return -5;}catch(const Error&e){if(!(n&1)||e.n!=n)return -6;}++checks;
 }
 if(inner!=256||outer!=256)return -7;alignas(64)std::uint64_t value=0;std::atomic<bool>good{true};std::vector<std::thread>threads;
 for(unsigned t=0;t<4;++t)threads.emplace_back([&]{if(catprotect_stack_register(2097152,8,16384)){good=false;return;}for(unsigned n=0;n<1000;++n)cp_atomic(&value);if(catprotect_stack_unregister())good=false;});for(auto&t:threads)t.join();if(!good||value!=4000)return -8;++checks;
 if(catprotect_stack_unregister())return -9;return checks;
}
'''
EXTRA_SOURCES=[]
EXTRA_OBJECTS=[]
EXTRA_FLAGS=[]
EXTRA_LIBS=[]
EXTRA_SELECTION=None
from tool_paths import java_home_default,sdk_default

def main():
 p=argparse.ArgumentParser();p.add_argument('--variants',type=int,default=3);p.add_argument('--iterations',type=int,default=2);p.add_argument('--output',type=Path,required=True);p.add_argument('--serial',required=True);p.add_argument('--sdk',type=Path,default=sdk_default(),required=sdk_default() is None);p.add_argument('--java-home',type=Path,default=java_home_default(),required=java_home_default() is None);p.add_argument('--ndk',type=Path,default=ROOT/'build/android-lab/toolchains'/LOCK['ndk']['archive_root']);a=p.parse_args();out=a.output.resolve()
 if out.exists():raise ValueError('output must be new')
 out.mkdir(parents=True);identity=source_identity();tools=a.ndk/'toolchains/llvm/prebuilt'/LOCK['ndk']['host']/'bin';bt=a.sdk/'build-tools'/LOCK['build_tools'];java=a.java_home/'bin/java.exe';jar=a.sdk/'platforms'/LOCK['platform']/'android.jar';adb=a.sdk/'platform-tools/adb.exe'
 for name,data in [('MainActivity.java',JAVA),('AndroidManifest.xml',MANIFEST),('sample.S',ASM),('sample.cpp',SOURCE)]:(out/name).write_text(data)
 flags=['--target=aarch64-linux-android23','-fPIC','-O2','-mno-outline-atomics','-mbranch-protection=none','-I'+str(ROOT/'android/runtime')]
 run(tools/'clang.exe',*flags,'-c',ROOT/'android/runtime/stack_guard.c','-o',out/'guard.o')
 objects=[]
 for source in EXTRA_OBJECTS:
  obj=out/(source.name+'.o');run(tools/'clang.exe',*flags,*EXTRA_FLAGS,'-c',source,'-o',obj);objects.append(obj)
 run(tools/'clang++.exe',*flags,*EXTRA_FLAGS,'-std=c++20','-fno-rtti','-shared','-static-libstdc++','-Wl,-z,max-page-size=16384,--hash-style=sysv,--pack-dyn-relocs=none,--eh-frame-hdr',out/'sample.S',out/'sample.cpp',out/'guard.o',ROOT/'android/runtime/unwind.cpp',*EXTRA_SOURCES,*objects,*EXTRA_LIBS,'-o',out/'baseline.so')
 classes=out/'classes';classes.mkdir();dex=out/'dex';dex.mkdir();run(a.java_home/'bin/javac.exe','-source','8','-target','8','-bootclasspath',jar,'-d',classes,out/'MainActivity.java');run(java,'-cp',bt/'lib/d8.jar','com.android.tools.r8.D8','--min-api','23','--lib',jar,'--output',dex,*classes.rglob('*.class'));run(bt/'aapt2.exe','link','-I',jar,'--manifest',out/'AndroidManifest.xml','-o',out/'resources.apk')
 key=out/'test-key.p12';os.environ['CATPROTECT_TEST_PASSWORD']='android-test-only';run(a.java_home/'bin/keytool.exe','-genkeypair','-keystore',key,'-alias','catprotect-test','-storepass:env','CATPROTECT_TEST_PASSWORD','-keypass:env','CATPROTECT_TEST_PASSWORD','-dname','CN=CatProtect Extended Test','-keyalg','RSA','-keysize','2048','-validity','365')
 with zipfile.ZipFile(out/'resources.apk') as src,zipfile.ZipFile(out/'unsigned.apk','w') as dst:
  for info in src.infolist():dst.writestr(info,src.read(info))
  dst.write(dex/'classes.dex','classes.dex');dst.writestr('lib/arm64-v8a/libextended.so',(out/'baseline.so').read_bytes(),compress_type=zipfile.ZIP_STORED)
 run(bt/'zipalign.exe','-P','16','-f','4',out/'unsigned.apk',out/'aligned.apk');run(java,'-jar',bt/'lib/apksigner.jar','sign','--ks',key,'--ks-key-alias','catprotect-test','--ks-pass','env:CATPROTECT_TEST_PASSWORD','--out',out/'baseline.apk',out/'aligned.apk')
 def sig(args,result,fp=False,throws=False):return dict(arguments=args,result=result,**({'abi':'aapcs64-fp-simd-v2'} if fp else {}),**({'may_unwind':True} if throws else {}))
 config=dict(schema=1,fp=True,atomic=True,unwind=True,functions={name:dict(signature=s,calls=[]) for name,s in [('cp_fp',sig(['f64','f64'],'f64',True)),('cp_hfa',sig(['hfa_f64_2'],'hfa_f64_2',True)),('cp_vec',sig(['v128','v128'],'v128',True)),('cp_atomic',sig(['pointer'],'void')),('cp_unwind',sig(['u64'],'u64',throws=True))]})
 config['functions']['cp_unwind']['calls']=[dict(offset=8,target='throw_helper',signature=sig(['u64'],'u64',throws=True))]
 if EXTRA_SELECTION:config=EXTRA_SELECTION((out/'baseline.so').read_bytes(),config)
 selection=out/'selection.json';selection.write_text(json.dumps(dict(schema=1,profile='arm64-extended-lab-v1',libraries={'lib/arm64-v8a/libextended.so':config}),indent=2)+'\n')
 for i in range(a.variants):
  product(['apk',str(out/'baseline.apk'),str(out/f'protected-{i}.apk'),'--selection',str(selection),'--experimental','--a12','--build-tools',str(bt),'--java',str(java),'--keystore',str(key),'--alias','catprotect-test','--password-env','CATPROTECT_TEST_PASSWORD'])
  report=json.loads((out/f'protected-{i}.apk.protection.json').read_text());library=report['libraries']['lib/arm64-v8a/libextended.so'];(out/f'protected-{i}.json').write_text(json.dumps(library,indent=2)+'\n')
  with zipfile.ZipFile(out/f'protected-{i}.apk') as z:(out/f'protected-{i}.so').write_bytes(z.read('lib/arm64-v8a/libextended.so'))
 def device(*args):return run(adb,'-s',a.serial,*args)
 report=dict(schema=1,source_identity=identity,pass_=False,serial=a.serial,abi=device('shell','getprop','ro.product.cpu.abilist'),bridge=device('shell','getprop','ro.dalvik.vm.native.bridge'),page_size=device('shell','getconf','PAGE_SIZE'),checkjni=device('shell','getprop','debug.checkjni'),runs=[])
 for name in ['baseline']+[f'protected-{i}' for i in range(a.variants)]:
  run(java,'-jar',bt/'lib/apksigner.jar','verify','--verbose',out/(name+'.apk'));run(bt/'zipalign.exe','-c','-P','16','4',out/(name+'.apk'))
  subprocess.run([str(adb),'-s',a.serial,'uninstall','org.catprotect.extended'],capture_output=True,timeout=30);device('install','--abi','arm64-v8a',out/(name+'.apk'))
  for iteration in range(a.iterations):
   device('shell','am','force-stop','org.catprotect.extended');device('logcat','-c');device('shell','am','start','-n','org.catprotect.extended/.MainActivity');deadline=time.monotonic()+90
   while True:
    log=device('logcat','-d','-s','CatProtect:I','AndroidRuntime:E','DEBUG:E','libc:F','*:S');match=re.search(r'CATPROTECT_EXTENDED checks=(-?\d+) failures=(\d+)',log)
    if match:break
    if time.monotonic()>deadline:raise RuntimeError('extended Android timeout\n'+log)
    time.sleep(1)
   checks,failures=map(int,match.groups());report['runs'].append(dict(artifact=name,iteration=iteration,checks=checks,failures=failures,apk_sha256=digest(out/(name+'.apk')),log=log));(out/'device-results.json').write_text(json.dumps(report,indent=2)+'\n');assert checks==EXPECTED_CHECKS and failures==0,log
 assert source_identity()==identity;report['pass_']=True;(out/'device-results.json').write_text(json.dumps(report,indent=2)+'\n');print('A17_EXTENDED_ANDROID_PASS runs='+str(len(report['runs']))+' checks='+str(sum(r['checks'] for r in report['runs']))+' native_increments='+str(4000*len(report['runs'])))
EXPECTED_CHECKS=1025
if __name__=='__main__':main()
