#!/usr/bin/env python3
"""Copy/direct JNI byte buffers, isCopy out parameter, COMMIT and ABORT."""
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
    out=ROOT/'build/android-milestones/A07-jni-bytes';out.mkdir(parents=True,exist_ok=True)
    header=reference_header()
    slots=verify_header(header);shutil.copyfile(header,out/'jni.h')
    (out/'bridge.c').write_text('''#include <jni.h>
#include <stdint.h>
extern uint64_t cp_jni_bytes(JNIEnv*,jbyteArray,jint);
__attribute__((visibility("protected"))) uint64_t bridge(JNIEnv* e,jbyteArray a,jint m){return cp_jni_bytes(e,a,m);}
''')
    (out/'host.c').write_text(r'''#define _GNU_SOURCE
#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <dlfcn.h>
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
struct array {unsigned char data[65];unsigned length;};
static _Thread_local unsigned pending,failed,copy_mode,acquires,releases,commits,aborts,frees,clears,errors;
static _Thread_local jbyte* live;static _Thread_local struct array* owner;static _Thread_local JNIEnv* origin;
static uint64_t(*f)(JNIEnv*,jbyteArray,jint);
static jboolean check(JNIEnv* e){(void)e;return pending;}
static void clear(JNIEnv* e){(void)e;if(!pending)errors++;pending=0;clears++;}
static jsize length(JNIEnv* e,jarray a){(void)e;if(!a||pending)errors++;return ((struct array*)a)->length;}
static jbyte* acquire(JNIEnv* e,jbyteArray a,jboolean* copy){acquires++;if(!a||pending||live||!copy)errors++;*copy=copy_mode;
if(failed){pending=failed==1;return 0;}owner=(void*)a;origin=e;
live=copy_mode?malloc(65):(jbyte*)owner->data;if(!live)_exit(90);if(copy_mode)memcpy(live,owner->data,65);return live;}
static void release(JNIEnv* e,jbyteArray a,jbyte* p,jint mode){releases++;if(!p||p!=live||a!=(jbyteArray)owner||e!=origin||pending||mode<0||mode>2){errors++;return;}
if(mode!=JNI_ABORT&&copy_mode)memcpy(owner->data,p,owner->length);
if(mode==JNI_COMMIT){commits++;return;}if(mode==JNI_ABORT)aborts++;
if(copy_mode)free(p);live=0;owner=0;origin=0;frees++;}
static void trap(int s,siginfo_t* i,void* c){(void)s;(void)i;uintptr_t pc=((ucontext_t*)c)->uc_mcontext.pc;_exit(*(uint32_t*)pc==0xd43800c0&&!acquires&&!releases?77:78);}
static void* worker(void* id){
struct JNINativeInterface table={0};table.ExceptionCheck=check;table.ExceptionClear=clear;table.GetArrayLength=length;table.GetByteArrayElements=acquire;table.ReleaseByteArrayElements=release;
JNIEnv env=&table;struct array a={0};
for(unsigned i=0;i<128;i++){
for(copy_mode=0;copy_mode<2;copy_mode++)for(unsigned mode=0;mode<4;mode++){
a.length=i%65;unsigned char before[65];uint32_t sum=0;
for(unsigned j=0;j<a.length;j++){before[j]=a.data[j]=(i+j*17+(uintptr_t)id)&255;sum=sum*33+(mode==2?before[j]:(unsigned char)(before[j]+1));}
uint64_t got=f(&env,(jbyteArray)&a,mode),want=((uint64_t)copy_mode<<63)|((uint64_t)a.length<<32)|sum;
if(got!=want||live)return (void*)1;
for(unsigned j=0;j<a.length;j++){unsigned char expected=(mode==2||(mode==3&&copy_mode))?before[j]:(unsigned char)(before[j]+1);if(a.data[j]!=expected)return (void*)2;}
}
if(f(&env,0,0)!=(uint64_t)-1||f(&env,(jbyteArray)&a,7)!=(uint64_t)-4)return (void*)3;
pending=1;if(f(&env,(jbyteArray)&a,0)!=(uint64_t)-2||pending)return (void*)4;
copy_mode=0;failed=1;if(f(&env,(jbyteArray)&a,0)!=(uint64_t)-3||pending)return (void*)5;
failed=2;if(f(&env,(jbyteArray)&a,0)!=(uint64_t)-3||pending)return (void*)6;failed=0;
}
return errors||live||acquires!=1280||releases!=1280||commits!=256||aborts!=512||frees!=1024||clears!=256?(void*)7:0;
}
int main(int argc,char** argv){void* h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){puts(dlerror());return 2;}f=dlsym(h,"bridge");if(!f)return 3;
if(argc>2){struct sigaction sa={0};sa.sa_sigaction=trap;sa.sa_flags=SA_SIGINFO;sigemptyset(&sa.sa_mask);sigaction(SIGTRAP,&sa,0);}
if(worker(0))return 4;pthread_t threads[4];for(unsigned i=0;i<4;i++)if(pthread_create(threads+i,0,worker,(void*)(uintptr_t)(i+1)))return 5;
for(unsigned i=0;i<4;i++){void* result;if(pthread_join(threads[i],&result)||result)return 6;}
puts("JNI_BYTES_PASS calls=8320 threads=5 releases=6400 commits=1280 aborts=2560 frees=5120 failed_acquires=1280 live=0");dlclose(h);return 0;}
''')
    original=out/'original.so';provider=out/'provider.so'
    run('aarch64-linux-gnu-gcc','-shared','-O1','-fPIC','-I'+str(out),'-Wl,-z,max-page-size=16384',ROOT/'android/examples/jni_bytes.c',out/'bridge.c','-o',original)
    run('aarch64-linux-gnu-gcc','-shared','-nostdlib','-O2','-fPIC','-mno-outline-atomics','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wl,-z,max-page-size=16384,--hash-style=sysv,-Bsymbolic',ROOT/'android/runtime/stack_guard.c','-o',provider)
    run('aarch64-linux-gnu-gcc','-O2','-I'+str(out),out/'host.c','-pthread','-ldl','-o',out/'host')
    execute=lambda path:run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'host',path)
    baseline=execute(original);data=original.read_bytes()
    config=dict(schema=1,functions={'cp_jni_bytes':selection(lab,data,'cp_jni_bytes',{17,171,184,192,228},['pointer','pointer','u64'],stack_failure=True)},thread_entries={'bridge':dict(arguments=['pointer','pointer','u64'],result='u64')})
    (out/'selection.json').write_text(json.dumps(config,indent=2)+'\n');results=[]
    for i in range(3):
        with tempfile.TemporaryDirectory(dir=out) as tmp:protected,report=lab.protect(data,config,lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
        path=out/f'protected-{i}.so';path.write_bytes(protected);actual=execute(path);assert actual==baseline
        report['execution']=actual;results.append(report);print(i,actual,flush=True)
    bad=copy.deepcopy(config);site=bad['functions']['cp_jni_bytes']['calls'][0]
    assert site['target']['jni_slot']==228;site.update(target=dict(jni_slot=17),signature=dict(arguments=['pointer'],result='void'))
    with tempfile.TemporaryDirectory(dir=out) as tmp:protected,_=lab.protect(data,bad,lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
    path=out/'wrong-slot.so';path.write_bytes(protected)
    p=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'host'),str(path),'trap'],capture_output=True,timeout=120);assert p.returncode==77,(p.returncode,p.stderr)
    refusals=[]
    for name in ('critical','missing-release-mode','release-result','get-result'):
        bad=copy.deepcopy(config);sites=bad['functions']['cp_jni_bytes']['calls']
        if name=='critical':sites[0]['target']={'jni_slot':222}
        if name=='missing-release-mode':next(s for s in sites if s['target']['jni_slot']==192)['signature']['arguments'].pop()
        if name=='release-result':next(s for s in sites if s['target']['jni_slot']==192)['signature']['result']='pointer'
        if name=='get-result':next(s for s in sites if s['target']['jni_slot']==184)['signature']['result']='u64'
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            try:lab.protect(data,bad,lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
            except ValueError as e:refusals.append(dict(name=name,reason=str(e)))
            else:raise AssertionError('accepted '+name)
    (out/'results.json').write_text(json.dumps(dict(runs=results,jni_slots=slots,reference_header='pinned-AOSP-libnativehelper',protected_calls=24960,protected_releases=19200,protected_commits=3840,protected_aborts=7680,protected_frees=15360,protected_failed_acquires=3840,wrong_slot_exit=77,refusals=refusals,copy_and_direct=True,is_copy_argument='stack byte out parameter'),indent=2)+'\n')
    print('JNI_BYTES_INTEGRATION_PASS copy/direct; isCopy; COMMIT then final release; ABORT is not rollback')


if __name__=='__main__':main()
