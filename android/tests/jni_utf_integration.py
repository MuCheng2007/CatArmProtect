#!/usr/bin/env python3
"""Execute JNI UTF pointer ownership and failure paths on distinct native threads."""
import copy
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from jni_utf_fixture import selection,verify_header,reference_header

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('lab',ROOT/'android/tools/protect_call_lab.py')
lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=180)
    if p.returncode:raise RuntimeError(f'{args}: {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def main():
    out=ROOT/'build/android-milestones/A07-jni-utf';out.mkdir(parents=True,exist_ok=True)
    header=reference_header()
    slots=verify_header(header);shutil.copyfile(header,out/'jni.h')
    (out/'bridge.c').write_text('''#include <jni.h>
#include <stdint.h>
extern uint64_t cp_jni_utf(JNIEnv*,jstring);
__attribute__((visibility("protected"))) uint64_t bridge(JNIEnv* e,jstring s){return cp_jni_utf(e,s);}
''')
    (out/'host.c').write_text(r'''#define _GNU_SOURCE
#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <pthread.h>
#include <dlfcn.h>
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
struct text {unsigned char bytes[65];unsigned length;};
static _Thread_local unsigned pending,mode,acquires,releases,clears,lengths,errors;
static _Thread_local const char* live;static _Thread_local jstring owner;
static uint64_t(*f)(JNIEnv*,jstring);
static jboolean check(JNIEnv* e){(void)e;return pending;}
static void clear(JNIEnv* e){(void)e;if(!pending)errors++;pending=0;clears++;}
static jsize length(JNIEnv* e,jstring s){(void)e;lengths++;if(!s||pending)errors++;return ((struct text*)s)->length;}
static const char* acquire(JNIEnv* e,jstring s,jboolean* copy){(void)e;acquires++;if(!s||pending||live||copy)errors++;
if(mode>=2){pending=mode==2;return 0;}struct text* t=(void*)s;char* p=malloc(t->length+1);if(!p)_exit(90);
for(unsigned i=0;i<t->length;i++)p[i]=t->bytes[i];p[t->length]=0;live=p;owner=s;return p;}
static void release(JNIEnv* e,jstring s,const char* p){(void)e;releases++;if(!p||p!=live||s!=owner||pending){errors++;return;}free((void*)p);live=0;owner=0;}
static void trap(int s,siginfo_t* i,void* c){(void)s;(void)i;uintptr_t pc=((ucontext_t*)c)->uc_mcontext.pc;_exit(*(uint32_t*)pc==0xd43800c0&&!acquires&&!releases?77:78);}
static void* worker(void* id){
struct JNINativeInterface table={0};table.ExceptionCheck=check;table.ExceptionClear=clear;table.GetStringUTFLength=length;table.GetStringUTFChars=acquire;table.ReleaseStringUTFChars=release;
JNIEnv env=&table;struct text text={0},empty={0};
for(unsigned i=0;i<128;i++){
text.length=i%65;uint32_t sum=0;for(unsigned j=0;j<text.length;j++){text.bytes[j]=(i+j*17+(uintptr_t)id)&255;sum=sum*33+text.bytes[j];}
mode=0;if(f(&env,(jstring)&text)!=((uint64_t)text.length<<32|sum))return (void*)1;
if(f(&env,(jstring)&empty)!=0||f(&env,0)!=(uint64_t)-1)return (void*)2;
pending=1;if(f(&env,(jstring)&text)!=(uint64_t)-2||pending)return (void*)3;
mode=2;if(f(&env,(jstring)&text)!=(uint64_t)-3||pending)return (void*)4;
mode=3;if(f(&env,(jstring)&text)!=(uint64_t)-3||pending)return (void*)5;
}
return errors||live||acquires!=512||releases!=256||clears!=256||lengths!=512?(void*)6:0;
}
int main(int argc,char** argv){void* h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){puts(dlerror());return 2;}f=dlsym(h,"bridge");if(!f)return 3;
if(argc>2){struct sigaction sa={0};sa.sa_sigaction=trap;sa.sa_flags=SA_SIGINFO;sigemptyset(&sa.sa_mask);sigaction(SIGTRAP,&sa,0);}
if(worker(0))return 4;pthread_t threads[4];for(unsigned i=0;i<4;i++)if(pthread_create(threads+i,0,worker,(void*)(uintptr_t)(i+1)))return 5;
for(unsigned i=0;i<4;i++){void* result;if(pthread_join(threads[i],&result)||result)return 6;}
puts("JNI_UTF_PASS calls=3840 threads=5 releases=1280 failed_acquires=1280 clears=1280 live=0");dlclose(h);return 0;}
''')
    original=out/'original.so';provider=out/'provider.so'
    run('aarch64-linux-gnu-gcc','-shared','-O1','-fPIC','-I'+str(out),'-Wl,-z,max-page-size=16384',ROOT/'android/examples/jni_utf.c',out/'bridge.c','-o',original)
    run('aarch64-linux-gnu-gcc','-shared','-nostdlib','-O2','-fPIC','-mno-outline-atomics','-fno-stack-protector',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wl,-z,max-page-size=16384,--hash-style=sysv,-Bsymbolic',ROOT/'android/runtime/stack_guard.c','-o',provider)
    run('aarch64-linux-gnu-gcc','-O2','-I'+str(out),out/'host.c','-pthread','-ldl','-o',out/'host')
    execute=lambda path:run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'host',path)
    baseline=execute(original);data=original.read_bytes()
    config=dict(schema=1,functions={'cp_jni_utf':selection(lab,data)},thread_entries={'bridge':dict(arguments=['pointer','pointer'],result='u64')})
    (out/'selection.json').write_text(json.dumps(config,indent=2)+'\n');results=[]
    for i in range(3):
        with tempfile.TemporaryDirectory(dir=out) as tmp:protected,report=lab.protect(data,config,lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
        path=out/f'protected-{i}.so';path.write_bytes(protected);actual=execute(path);assert actual==baseline
        report['execution']=actual;results.append(report);print(i,actual,flush=True)
    bad=copy.deepcopy(config);site=bad['functions']['cp_jni_utf']['calls'][0]
    assert site['target']['jni_slot']==228
    site.update(target=dict(jni_slot=17),signature=dict(arguments=['pointer'],result='void'))
    with tempfile.TemporaryDirectory(dir=out) as tmp:protected,_=lab.protect(data,bad,lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
    path=out/'wrong-slot.so';path.write_bytes(protected)
    p=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'host'),str(path),'trap'],capture_output=True,timeout=120);assert p.returncode==77,(p.returncode,p.stderr)
    refusals=[]
    for name in ('critical','signature','void-as-pointer'):
        bad=copy.deepcopy(config);sites=bad['functions']['cp_jni_utf']['calls']
        if name=='critical':sites[0]['target']={'jni_slot':224}
        if name=='signature':next(s for s in sites if s['target']['jni_slot']==169)['signature']['result']='u64'
        if name=='void-as-pointer':next(s for s in sites if s['target']['jni_slot']==170)['signature']['result']='pointer'
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            try:lab.protect(data,bad,lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
            except ValueError as e:refusals.append(dict(name=name,reason=str(e)))
            else:raise AssertionError('accepted '+name)
    (out/'results.json').write_text(json.dumps(dict(runs=results,jni_slots=slots,reference_header='pinned-AOSP-libnativehelper',protected_calls=11520,protected_releases=3840,protected_failed_acquires=3840,protected_clears=3840,wrong_slot_exit=77,refusals=refusals,lifetime_enforcement='fixture counters, not a runtime ownership ledger'),indent=2)+'\n')
    print('JNI_UTF_INTEGRATION_PASS 3 layouts; acquire/release/thread ownership; failure and null paths')


if __name__=='__main__':main()
