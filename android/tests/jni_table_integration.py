#!/usr/bin/env python3
"""Static JNI-shaped tables with local RELATIVE and exported ABS64 entries."""
import copy
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('calls',ROOT/'android/tests/call_integration.py')
calls=importlib.util.module_from_spec(spec);spec.loader.exec_module(calls)
from android.guard_injector import _symbols


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=180)
    if p.returncode:raise RuntimeError(f'{args}: exit={p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def main():
    out=ROOT/'build/android-milestones/A06-jni-tables';out.mkdir(parents=True,exist_ok=True)
    calls.fixtures(out)
    (out/'table.c').write_text(r'''
#include <stdint.h>
extern uint64_t cp_callback(uint64_t);
static uint64_t local_calc(void* e,void* c,uint64_t x){if(e!=(void*)0x1234||c!=(void*)0x5678)return 999;return cp_callback(x);}
uint64_t visible_calc(void* e,void* c,uint64_t x){return local_calc(e,c,x)+9;}
static uint64_t sum14(void* e,void* c,uint64_t a0,uint64_t a1,uint64_t a2,uint64_t a3,uint64_t a4,uint64_t a5,uint64_t a6,uint64_t a7,uint64_t a8,uint64_t a9,uint64_t a10,uint64_t a11,uint64_t a12,uint64_t a13){
 if(e!=(void*)0x1234||c!=(void*)0x5678)return 998;
 return a0+a1*2+a2*3+a3*4+a4*5+a5*6+a6*7+a7*8+a8*9+a9*10+a10*11+a11*12+a12*13+a13*14;
}
struct method{const char* name;const char* signature;void* function;};
__attribute__((visibility("hidden"))) const struct method native_table[]={
 {"calc","(J)J",(void*)local_calc},{"sum","(JJJJJJJJJJJJJJ)J",(void*)sum14},{"visible","(J)J",(void*)visible_calc}};
const struct method* get_table(void){return native_table;}
''')
    (out/'loader-jni.c').write_text(r'''
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
struct method{const char* name;const char* signature;void* function;};static const struct method* table;
static void* worker(void* unused){
 (void)unused;
 uint64_t(*calc)(void*,void*,uint64_t)=table[0].function;
 uint64_t(*visible)(void*,void*,uint64_t)=table[2].function;
 uint64_t(*sum)(void*,void*,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t)=table[1].function;
 for(unsigned i=0;i<64;i++){
  uint64_t x=UINT64_C(0x8000000100000005)+i,want=0;for(unsigned k=0;k<14;k++)want+=(x+k)*(k+1);
  if(calc((void*)0x1234,(void*)0x5678,x)!=x*3+27||visible((void*)0x1234,(void*)0x5678,x)!=x*3+36)return (void*)1;
  if(sum((void*)0x1234,(void*)0x5678,x,x+1,x+2,x+3,x+4,x+5,x+6,x+7,x+8,x+9,x+10,x+11,x+12,x+13)!=want)return (void*)2;
 }
 return 0;
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 for(unsigned round=0;round<3;round++){
  void* h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){fprintf(stderr,"%s\n",dlerror());return 3;}
  const struct method*(*get)(void)=dlsym(h,"get_table");if(!get)return 4;table=get();
  if(strcmp(table[0].name,"calc")||strcmp(table[1].signature,"(JJJJJJJJJJJJJJ)J"))return 5;
  if(worker(0))return 6;
  pthread_t threads[4];for(unsigned i=0;i<4;i++)if(pthread_create(threads+i,0,worker,0))return 7;
  for(unsigned i=0;i<4;i++){void* r;if(pthread_join(threads[i],&r)||r)return 8;}
  unsigned* registry=dlsym(h,"catprotect_stack_registry");if(registry){unsigned n=0;for(unsigned i=0;i<128;i++)n+=registry[i*16]!=0;if(n!=1)return 9;}
  if(dlclose(h))return 10;
 }
 puts("JNI_TABLE_PASS calls=2880 methods=3 reloads=3");return 0;
}
''')
    original=out/'original.so';provider=out/'provider.so'
    run('aarch64-linux-gnu-gcc','-shared','-O2','-fPIC','-Wl,-z,max-page-size=16384',out/'calls.S',out/'table.c','-o',original)
    run('aarch64-linux-gnu-gcc','-shared','-nostdlib','-O2','-fPIC','-mno-outline-atomics','-fno-stack-protector',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wall','-Wextra','-Werror',
        '-Wl,-z,max-page-size=16384,--hash-style=sysv,-Bsymbolic',ROOT/'android/runtime/stack_guard.c','-o',provider)
    run('aarch64-linux-gnu-gcc','-O2',out/'loader-jni.c','-pthread','-ldl','-o',out/'loader-jni')
    execute=lambda path:run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader-jni',path)
    baseline=execute(original);data=original.read_bytes();elf=calls.lab.cp.Elf(data)
    table=next(row[4] for name,row in _symbols(elf,2) if name=='native_table')
    types={r['type'] for r in elf.metadata.relocations if r['target'] in (table+16,table+40,table+64)}
    assert types=={257,1027},types
    config=calls.config_for(data);config['jni_tables']=[dict(va=hex(table),count=3)]
    (out/'selection.json').write_text(json.dumps(config,indent=2)+'\n');results=[]
    for i in range(3):
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            protected,report=calls.lab.protect(data,config,calls.lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
        path=out/f'protected-{i}.so';path.write_bytes(protected);actual=execute(path);assert actual==baseline
        report['execution']=actual;results.append(report);print(i,actual,flush=True)
    variants=[]
    for name in ('empty','zero-count','bool-count','misaligned','unknown-field','overlap'):
        bad=copy.deepcopy(config)
        if name=='empty':bad['jni_tables']=[]
        if name=='zero-count':bad['jni_tables'][0]['count']=0
        if name=='bool-count':bad['jni_tables'][0]['count']=True
        if name=='misaligned':bad['jni_tables'][0]['va']=hex(table+1)
        if name=='unknown-field':bad['jni_tables'][0]['guess']=True
        if name=='overlap':bad['jni_tables']*=2
        variants.append((name,data,bad))
    records={}
    for off in range(elf.metadata.location(elf.metadata.tags[7],elf.metadata.tags[8]),elf.metadata.location(elf.metadata.tags[7],elf.metadata.tags[8])+elf.metadata.tags[8],24):
        records[struct.unpack_from('<Q',data,off)[0]]=off
    descriptor=next(r['pointer'] for r in elf.metadata.relocations if r['target']==table+8)
    for name,kind in [('fp-descriptor',b'F'),('bad-descriptor',b'X')]:
        bad=bytearray(data);bad[elf.metadata.location(descriptor,4)+1]=kind[0];variants.append((name,bad,config))
    for name,value in [('non-executable',table),('vm-overlap',elf.symbol('cp_callback')[0])]:
        bad=bytearray(data);struct.pack_into('<q',bad,records[table+16]+16,value);variants.append((name,bad,config))
    bad=bytearray(data);struct.pack_into('<Q',bad,records[table+16]+8,0);variants.append(('no-relocation',bad,config))
    bad=bytearray(data);struct.pack_into('<q',bad,records[table+64]+16,4);variants.append(('interior-function-pointer',bad,config))
    refusals=[]
    for name,source,selection in variants:
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            try:calls.lab.protect(source,selection,calls.lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
            except ValueError as error:refusals.append(dict(name=name,reason=str(error)))
            else:raise AssertionError('accepted '+name)
    (out/'results.json').write_text(json.dumps(dict(baseline=baseline,runs=results,refusals=refusals,original_function_relocation_types=sorted(types)),indent=2)+'\n')
    print('JNI_TABLE_INTEGRATION_PASS 3 layouts; RELATIVE/ABS64, hidden functions, foreign threads, 14 Java arguments')


if __name__=='__main__':main()
