#!/usr/bin/env python3
"""Normal NDK C/C++ native calls at O0/O1/O2; explicit lab only."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import zipfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
from ndk_environment import LOCK,doctor
from build_ndk_corpus import run,device
spec=importlib.util.spec_from_file_location('lab',ROOT/'android/tools/protect_call_lab.py')
lab=importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


from tool_paths import java_home_default,sdk_default

def config(data):
    elf=lab.cp.Elf(data);functions={}
    for suffix,count in [('0',0),('1',1),('8',8),('9',9),('16',16),('indirect',16),('tail',1)]:
        name='cp_opt'+suffix;va,size=elf.symbol(name);off=elf.offset(va,size);calls=[]
        for i,(word,) in enumerate(struct.iter_unpack('<I',data[off:off+size])):
            pc=i*4
            direct=word&0x7c000000==0x14000000
            indirect=word&0xfffffc1f in (0xd61f0000,0xd63f0000)
            if direct:
                imm=word&0x3ffffff
                if imm&(1<<25):imm-=1<<26
                target=va+pc+imm*4
            if indirect or direct and (word&0x80000000 or not va<=target<va+size):
                calls.append(dict(offset=hex(pc),target='h'+str(count),signature=dict(arguments=['u64']*count,result='u64')))
        assert calls,'compiler removed native call in '+name
        functions[name]=dict(signature=dict(arguments=['u64'],result='u64'),calls=calls)
    return dict(schema=1,functions=functions)


def sources(out):
    declarations=[];helpers=['#include <stdint.h>','#include <jni.h>'];wrappers=[];c_wrappers=['#include "helpers.h"']
    attribute='__attribute__((noinline,visibility("protected")))'
    for n in (0,1,8,9,16):
        args=','.join('uint64_t a'+str(i) for i in range(n)) or 'void'
        declarations.append(f'{attribute} uint64_t h{n}({args});')
        expression='UINT64_C(33)'+''.join(f'+a{i}*{i+1}' for i in range(n))
        helpers.append(f'{attribute} uint64_t h{n}({args}){{return {expression};}}')
        call=','.join('a+'+str(i) for i in range(n))
        body=f'{attribute} uint64_t cp_opt{n}(uint64_t a){{volatile uint64_t saved=a;return h{n}({call})+saved;}}'
        (c_wrappers if n==0 else wrappers).append(body)
    header='#include <stdint.h>\n#ifdef __cplusplus\nextern "C" {\n#endif\n'+'\n'.join(declarations)+'\n#ifdef __cplusplus\n}\n#endif\n'
    (out/'helpers.h').write_text(header)
    (out/'wrappers_c.c').write_text('\n'.join(c_wrappers)+'\n')
    wrappers.insert(0,'#include "helpers.h"\nextern "C" {')
    args16=','.join(['uint64_t']*16)
    wrappers.extend([f'uint64_t (*volatile cp_opt_pointer)({args16})=h16;',
        f'{attribute} uint64_t cp_optindirect(uint64_t a){{volatile uint64_t saved=a;return cp_opt_pointer('+','.join('a+'+str(i) for i in range(16))+')+saved;}',
        f'{attribute} uint64_t cp_opttail(uint64_t a){{asm volatile("mov x9, x9" ::: "x9");return h1(a);}}','}'])
    (out/'wrappers.cpp').write_text('\n'.join(wrappers)+'\n')
    names=['cp_opt'+s for s in ('0','1','8','9','16','indirect','tail')]
    helpers.extend(f'extern uint64_t {n}(uint64_t);' for n in names)
    helpers.append('uint64_t cp_run_case(uint64_t a,int k){uint64_t(*f[])(uint64_t)={'+','.join(names)+'};return k>=0&&k<7?f[k](a):0;}')
    helpers.append(r'''
#include <pthread.h>
extern int catprotect_stack_register(uint64_t,unsigned,uint64_t);
extern int catprotect_stack_unregister(void);
struct worker_state {unsigned failure;};
static void* worker(void* opaque){
 struct worker_state*s=opaque;const unsigned counts[]={0,1,8,9,16,16,1};
 if(catprotect_stack_register(2*1024*1024,8,16384)){s->failure++;return 0;}
 for(unsigned i=0;i<64;i++)for(unsigned k=0;k<7;k++){
  uint64_t a=(UINT64_C(0x100000005)*i)^UINT64_C(0x8000000000000000),want=33;
  for(unsigned n=0;n<counts[k];n++)want+=(a+n)*(n+1);
  if(k!=6)want+=a;if(cp_run_case(a,k)!=want)s->failure++;
 }if(catprotect_stack_unregister())s->failure++;return 0;
}
int cp_stress(void){
 pthread_t threads[4];struct worker_state state[4]={{0}};unsigned created=0;
 for(;created<4;created++)if(pthread_create(threads+created,0,worker,state+created))break;
 unsigned failures=created!=4;
 for(unsigned i=0;i<created;i++){if(pthread_join(threads[i],0))failures++;failures+=state[i].failure;}
 return (int)failures;
}
''')
    (out/'helpers.c').write_text('\n'.join(helpers)+'\n')
    (out/'MainActivity.java').write_text('''package org.catprotect.corpus;
import android.app.Activity;import android.os.Bundle;import android.util.Log;import android.widget.TextView;
public class MainActivity extends Activity{
 static{System.loadLibrary("catprotectdriver");}private static native long nativeCase(long a,int k);private static native int nativeStress();
 @Override public void onCreate(Bundle b){super.onCreate(b);int failures=0,cases=0;
 long[] values={0,1,0xffffffffL,0x100000000L,0x100000005L,Long.MIN_VALUE,Long.MAX_VALUE,-1};
 int[] counts={0,1,8,9,16,16,1};for(long a:values)for(int k=0;k<7;k++){
 long want=33;for(int i=0;i<counts[k];i++)want+=(a+i)*(i+1);if(k!=6)want+=a;
 if(nativeCase(a,k)!=want)failures++;cases++;}
 int stress=nativeStress();if(stress!=0)failures++;cases++;
 Log.i("CatProtectCorpus","COLD_LOAD cycles=60 stress_checks=7168 failures="+stress);
 String r="CATPROTECT_NDK cases="+cases+" failures="+failures;Log.i("CatProtectCorpus",r);
 TextView t=new TextView(this);t.setText(r);setContentView(t);if(failures!=0)throw new AssertionError(r);}}
''')
    (out/'driver.c').write_text(r'''
#define _GNU_SOURCE
#include <jni.h>
#include <stdint.h>
#include <dlfcn.h>
#include <link.h>
#include <string.h>
static int match(struct dl_phdr_info*i,size_t size,void*p){(void)size;
 if(strstr(i->dlpi_name,"libcatprotectcorpus.so")){*(int*)p=1;return 1;}return 0;}
static int present(void){int result=0;dl_iterate_phdr(match,&result);return result;}
JNIEXPORT jlong JNICALL Java_org_catprotect_corpus_MainActivity_nativeCase(JNIEnv*e,jclass c,jlong a,jint k){
 (void)e;(void)c;if(present())return 0;void*h=dlopen("libcatprotectcorpus.so",RTLD_NOW|RTLD_LOCAL);
 if(!h||!present())return 0;uint64_t(*f)(uint64_t,int)=dlsym(h,"cp_run_case");
 uint64_t result=f?f(a,k):0;int ok=dlclose(h)==0&&!present();return ok?result:0;
}
JNIEXPORT jint JNICALL Java_org_catprotect_corpus_MainActivity_nativeStress(JNIEnv*e,jclass c){
 (void)e;(void)c;unsigned failures=0;
 for(unsigned round=0;round<4;round++){
  if(present())return -1;void*h=dlopen("libcatprotectcorpus.so",RTLD_NOW|RTLD_LOCAL);
  if(!h||!present())return -2;int(*f)(void)=dlsym(h,"cp_stress");
  failures+=f?f():1;if(dlclose(h)||present())return -3;
 }return failures;
}
''')


def main():
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--serial',required=True)
    p.add_argument('--sdk',type=Path,default=sdk_default(),required=sdk_default() is None);p.add_argument('--java-home',type=Path,default=java_home_default(),required=java_home_default() is None)
    p.add_argument('--ndk',type=Path,default=ROOT/'build/android-lab/toolchains'/LOCK['ndk']['archive_root'])
    a=p.parse_args();out=a.output.resolve()
    if out.exists():raise ValueError('use a new output directory')
    env=doctor(a.ndk.resolve(),a.sdk.resolve(),a.java_home.resolve())
    if not env['ready']:raise ValueError(json.dumps(env))
    out.mkdir(parents=True);sources(out)
    (out/'environment.json').write_text(json.dumps(env,indent=2)+'\n')
    tools=a.ndk/'toolchains/llvm/prebuilt'/LOCK['ndk']['host']/'bin';bt=a.sdk/'build-tools'/LOCK['build_tools'];java=a.java_home/'bin/java.exe';jar=a.sdk/'platforms'/LOCK['platform']/'android.jar'
    classes=out/'classes';classes.mkdir();dex=out/'dex';dex.mkdir()
    run(a.java_home/'bin/javac.exe','-source','8','-target','8','-bootclasspath',jar,'-d',classes,out/'MainActivity.java')
    run(java,'-cp',bt/'lib/d8.jar','com.android.tools.r8.D8','--min-api','23','--lib',jar,'--output',dex,*classes.rglob('*.class'))
    resources=out/'resources.apk'
    run(bt/'aapt2.exe','link','-I',jar,'--manifest',ROOT/'android/examples/ndk/AndroidManifest.xml','-o',resources)
    key=out/'test-key.p12';os.environ['CATPROTECT_TEST_PASSWORD']='android-test-only'
    run(a.java_home/'bin/keytool.exe','-genkeypair','-keystore',key,'-alias','catprotect-test','-storepass:env','CATPROTECT_TEST_PASSWORD','-keypass:env','CATPROTECT_TEST_PASSWORD','-dname','CN=CatProtect Optimized Call Lab','-keyalg','RSA','-keysize','2048','-validity','365')
    artifacts=[]
    driver=out/'libcatprotectdriver.so'
    run(tools/'clang.exe','--target=aarch64-linux-android23','-shared','-fPIC','-O1',
        '-Wl,-z,max-page-size=16384',out/'driver.c','-ldl','-o',driver)
    for optimization in (0,1,2):
        work=out/f'O{optimization}';work.mkdir();original=work/'original.so'
        common=['--target=aarch64-linux-android23','-fPIC',f'-O{optimization}','-fno-stack-protector']
        run(tools/'clang.exe',*common,'-c',out/'helpers.c','-o',work/'helpers.o')
        run(tools/'clang.exe',*common,'-c',out/'wrappers_c.c','-o',work/'wrappers_c.o')
        run(tools/'clang.exe','--target=aarch64-linux-android23','-fPIC','-O2','-c',ROOT/'android/runtime/stack_guard.c','-o',work/'stack_guard.o')
        run(tools/'clang++.exe',*common,'-fno-exceptions','-fno-rtti','-static-libstdc++','-shared','-Wl,-z,max-page-size=16384','-Wl,-soname,libcatprotectcorpus.so',out/'wrappers.cpp',work/'helpers.o',work/'wrappers_c.o',work/'stack_guard.o','-o',original)
        data=original.read_bytes();selection=config(data)
        (work/'selection.json').write_text(json.dumps(selection,indent=2)+'\n')
        protected,report=lab.protect(data,selection,lab.cp.BACKEND,work)
        (work/'protected.so').write_bytes(protected);(work/'protection.json').write_text(json.dumps(report,indent=2)+'\n')
        entry=dict(optimization=optimization)
        for name,library in [('baseline',data),('protected',protected)]:
            unsigned=work/(name+'-unsigned.apk');aligned=work/(name+'-aligned.apk');apk=work/(name+'.apk')
            with zipfile.ZipFile(resources) as src,zipfile.ZipFile(unsigned,'w') as dst:
                for info in src.infolist():dst.writestr(info,src.read(info))
                dst.write(dex/'classes.dex','classes.dex',compress_type=zipfile.ZIP_DEFLATED)
                dst.writestr('lib/arm64-v8a/libcatprotectcorpus.so',library,compress_type=zipfile.ZIP_STORED)
                dst.write(driver,'lib/arm64-v8a/libcatprotectdriver.so',compress_type=zipfile.ZIP_STORED)
            run(bt/'zipalign.exe','-P','16','-f','4',unsigned,aligned)
            run(java,'-jar',bt/'lib/apksigner.jar','sign','--ks',key,'--ks-key-alias','catprotect-test','--ks-pass','env:CATPROTECT_TEST_PASSWORD','--out',apk,aligned)
            run(java,'-jar',bt/'lib/apksigner.jar','verify','--verbose',apk);run(bt/'zipalign.exe','-c','-P','16','4',apk)
            entry[name]=str(apk)
        artifacts.append(entry)
    (out/'artifacts.json').write_text(json.dumps(artifacts,indent=2)+'\n')
    device(a.sdk/'platform-tools/adb.exe',a.serial,artifacts,out,expected_cases=57)
    print('OPTIMIZED_CALLS_PASS O0/O1/O2 C and C++; 0/1/8/9/16 args; indirect and tail calls')


if __name__=='__main__':main()
