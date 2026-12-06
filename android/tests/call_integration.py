#!/usr/bin/env python3
"""Actual AArch64 call/callback/recursion differential gate, Linux/QEMU lab only."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import copy

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('lab',ROOT/'android/tools/protect_call_lab.py')
lab=importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=180)
    if p.returncode:raise RuntimeError(f'exit={p.returncode}: {args}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def fixtures(out):
    asm=['.arch armv8-a','.text','.p2align 2']
    def fn(name,body):
        asm.extend([f'.global {name}',f'.protected {name}',f'.type {name},%function',name+':',*body,f'.size {name},.-{name}'])
    for count in (0,1,8,9,16):
        body=['mov x10,#33','mov x11,sp','tst x11,#15','b.ne 9f']
        for i in range(count):
            reg=f'x{i}' if i<8 else 'x11'
            if i>=8:body.append(f'ldr x11,[sp,#{(i-8)*8}]')
            body.extend([f'mov x12,#{i+1}',f'madd x10,{reg},x12,x10'])
        body.extend(['mov x0,x10','ret','9: mov x0,#0xeeee','ret'])
        fn(f'helper{count}',body)
    for name,count,indirect in [(f'cp_call{n}',n,False) for n in (0,1,8,9,16)]+[('cp_indirect',16,True)]:
        body=['sub sp,sp,#96','stp x29,x30,[sp,#80]','mov x9,x0']
        for i in range(1,min(count,8)):body.append(f'add x{i},x9,#{i}')
        for i in range(8,count):body.extend([f'add x10,x9,#{i}',f'str x10,[sp,#{(i-8)*8}]'])
        body.extend([f'adr x16,helper{count}','blr x16'] if indirect else [f'bl helper{count}'])
        body.extend(['ldp x29,x30,[sp,#80]','add sp,sp,#96','ret'])
        fn(name,body)
    fn('cp_leaf',['mov x1,#3','mul x0,x0,x1','add x0,x0,#7','ret'])
    fn('helper_callback',['stp x29,x30,[sp,#-16]!','bl cp_leaf','add x0,x0,#11','ldp x29,x30,[sp],#16','ret'])
    fn('cp_callback',['stp x29,x30,[sp,#-16]!','bl helper_callback','add x0,x0,#9','ldp x29,x30,[sp],#16','ret'])
    fn('helper_reentry',['stp x29,x30,[sp,#-16]!','cbz x0,1f','sub x0,x0,#1','bl cp_reentry',
        'add x0,x0,#1','b 2f','1: mov x0,#3','2: ldp x29,x30,[sp],#16','ret'])
    fn('cp_reentry',['stp x29,x30,[sp,#-16]!','bl helper_reentry','add x0,x0,#2','ldp x29,x30,[sp],#16','ret'])
    fn('cp_recursive',['stp x29,x30,[sp,#-32]!','str x0,[sp,#16]','cbz x0,1f',
        'sub x0,x0,#1','bl cp_recursive','ldr x1,[sp,#16]','add x0,x0,x1','b 2f',
        '1: mov x0,#3','2: ldp x29,x30,[sp],#32','ret'])
    fn('cp_internal',['stp x29,x30,[sp,#-16]!','bl 1f','add x0,x0,#4',
        'ldp x29,x30,[sp],#16','ret','1: add x0,x0,#7','ret'])
    fn('cp_tail',['b helper1','mov x0,x0'])
    fn('helper_pair',['add x0,x0,#7','mov x2,#0x55','eor x1,x1,x2','ret'])
    fn('helper_sret',['stp x0,x1,[x8]','add x2,x0,x1','str x2,[x8,#16]','ret'])
    for name,helper in [('cp_paircall','helper_pair'),('cp_sretcall','helper_sret')]:
        fn(name,['stp x29,x30,[sp,#-16]!',f'bl {helper}','ldp x29,x30,[sp],#16','ret'])
    probe=['sub sp,sp,#112']
    for i in range(0,12,2):probe.append(f'stp x{19+i},x{20+i},[sp,#{i*8}]')
    probe.extend(['str x18,[sp,#96]','mov x16,x0','mov x0,x1'])
    for i in range(19,30):probe.append(f'mov x{i},#{0x100+i}')
    probe.extend(['blr x16','mov x0,#1','ldr x9,[sp,#96]','cmp x18,x9','b.ne 3f'])
    for i in range(19,30):probe.extend([f'cmp x{i},#{0x100+i}','b.ne 3f'])
    probe.extend(['mov x0,#0','3:'])
    for i in range(0,12,2):probe.append(f'ldp x{19+i},x{20+i},[sp,#{i*8}]')
    probe.extend(['add sp,sp,#112','ret'])
    fn('cp_probe',probe)
    asm.append('.section .note.GNU-stack,"",%progbits')
    (out/'calls.S').write_text('\n'.join(asm)+'\n')
    (out/'loader.c').write_text(r'''
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
typedef uint64_t(*fn)(uint64_t);
struct pair {uint64_t a,b;}; struct triple {uint64_t a,b,c;};
static int(*register_stack)(uint64_t,unsigned,uint64_t);
static int(*unregister_stack)(void);
static void* thread_test(void* arg){
 if(register_stack(2*1024*1024,8,16384))return (void*)1;
 fn f=(fn)arg;
 for(unsigned i=0;i<64;i++)if(f(i)!=i*3+27)return (void*)1;
 if(unregister_stack())return (void*)1;
 return 0;
}
int main(int argc,char **argv){
 if(argc!=2)return 2;
 unsigned cases=0;
 for(unsigned round=0;round<4;round++){
  void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){fprintf(stderr,"%s\n",dlerror());return 3;}
  register_stack=dlsym(h,"catprotect_stack_register");unregister_stack=dlsym(h,"catprotect_stack_unregister");
  if(!register_stack||!unregister_stack)return 14;
  const char*names[]={"cp_call0","cp_call1","cp_call8","cp_call9","cp_call16","cp_indirect",
    "cp_callback","cp_reentry","cp_recursive","cp_internal","cp_tail"};
  unsigned counts[]={0,1,8,9,16,16};
  for(unsigned n=0;n<11;n++){
   fn f=(fn)dlsym(h,names[n]);if(!f)return 4;
   for(unsigned i=0;i<128;i++){
    uint64_t a=(UINT64_C(0x100000005)*i)^UINT64_C(0x8000000000000000),want=0;
    if(n<6){want=33;for(unsigned k=0;k<counts[n];k++)want+=(a+k)*(k+1);}
    else if(n==6)want=a*3+27;
    else if(n==7){a=i%4;want=5+a*3;}
    else if(n==8){a=i%24;want=3+a*(a+1)/2;}
    else if(n==9)want=a+11;
    else want=a+33;
    uint64_t got=f(a);cases++;
    if(got!=want){fprintf(stderr,"%s input=%llx got=%llx want=%llx\n",names[n],(unsigned long long)a,(unsigned long long)got,(unsigned long long)want);return 10;}
   }
  }
  struct pair(*pair)(uint64_t,uint64_t)=dlsym(h,"cp_paircall");
  struct triple(*triple)(uint64_t,uint64_t)=dlsym(h,"cp_sretcall");
  uint64_t(*probe)(void*,uint64_t)=dlsym(h,"cp_probe");
  fn callback=dlsym(h,"cp_callback");if(!pair||!triple||!probe||!callback)return 5;
  for(unsigned i=0;i<128;i++){
   uint64_t a=UINT64_C(0xffffffffffffff05)+i,b=i*97;
   struct pair p=pair(a,b);struct triple t=triple(a,b);
   if(p.a!=a+7||p.b!=(b^0x55)||t.a!=a||t.b!=b||t.c!=a+b||probe((void*)callback,a))return 11;
   cases+=3;
  }
  pthread_t threads[4];for(unsigned i=0;i<4;i++)if(pthread_create(threads+i,0,thread_test,(void*)callback))return 12;
  for(unsigned i=0;i<4;i++){void*result;if(pthread_join(threads[i],&result)||result)return 13;cases+=64;}
  dlclose(h);
 }
 printf("ARM64_CALL_PASS cases=%u\n",cases);return 0;
}
''')


def config_for(data):
    elf=lab.cp.Elf(data)
    single=lambda n,result='u64':dict(arguments=['u64']*n,result=result)
    functions={}
    for name in [f'cp_call{n}' for n in (0,1,8,9,16)]+['cp_indirect','cp_leaf','cp_callback','cp_reentry','cp_recursive','cp_internal','cp_tail','cp_paircall','cp_sretcall']:
        entry=single(2,'pair_u64') if name=='cp_paircall' else (dict(**single(2,'sret'),sret_size=24) if name=='cp_sretcall' else single(1))
        calls=[]
        va,size=elf.symbol(name);off=elf.offset(va,size)
        import struct
        for i,(word,) in enumerate(struct.iter_unpack('<I',data[off:off+size])):
            pc=i*4
            indirect=word&0xfffffc1f in (0xd61f0000,0xd63f0000)
            direct=word&0x7c000000==0x14000000
            if direct:
                imm=word&0x3ffffff
                if imm&(1<<25):imm-=1<<26
                target=va+pc+imm*4
            if not (indirect or direct and (word&0x80000000 or not va<=target<va+size)):continue
            count=int(name[7:]) if name.startswith('cp_call') and name[7:].isdigit() else (16 if indirect else 1)
            signature=single(2,'pair_u64') if name=='cp_paircall' else (dict(**single(2,'sret'),sret_size=24) if name=='cp_sretcall' else single(count))
            calls.append(dict(offset=hex(pc),target='helper16' if indirect else hex(target),signature=signature))
        functions[name]=dict(signature=entry,calls=calls)
    return dict(schema=1,functions=functions)


def main():
    out=ROOT/'build/android-milestones/A06-calls';out.mkdir(parents=True,exist_ok=True)
    fixtures(out)
    original=out/'original.so'
    run('aarch64-linux-gnu-gcc','-shared','-O2','-pthread','-Wl,-z,max-page-size=16384',out/'calls.S',ROOT/'android/runtime/stack_guard.c','-o',original)
    run('aarch64-linux-gnu-gcc','-O2',out/'loader.c','-pthread','-ldl','-o',out/'loader')
    def execute(path):return run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',path)
    baseline=execute(original);print('baseline:',baseline,flush=True)
    data=original.read_bytes();config=config_for(data)
    (out/'selection.json').write_text(json.dumps(config,indent=2)+'\n')
    results=[]
    for seed in range(3):
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            protected,report=lab.protect(data,config,lab.cp.BACKEND,Path(tmp))
        path=out/f'protected-{seed}.so';path.write_bytes(protected)
        actual=execute(path)
        assert actual==baseline,(actual,baseline)
        report['execution']='qemu-call-lab-pass';results.append(report)
        print('seed',seed,actual,flush=True)
    assert len({r['output_sha256'] for r in results})==3
    # Contract mistakes must fail before a protected file can be published.
    refused=0
    for variant in ('missing','unused','target','fp','entry'):
        bad=copy.deepcopy(config)
        name='cp_call1'
        if variant=='missing':bad['functions'][name]['calls']=[]
        if variant=='unused':bad['functions'][name]['calls'][0]['offset']='0x0'
        if variant=='target':bad['functions'][name]['calls'][0]['target']='helper0'
        if variant=='fp':bad['functions'][name]['calls'][0]['signature']['arguments']=['f64']
        if variant=='entry':bad['functions']['cp_recursive']['calls'][0]['signature']['arguments']=[]
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            try:lab.protect(data,bad,lab.cp.BACKEND,Path(tmp))
            except (ValueError,lab.cp.Rejected):refused+=1
            else:raise AssertionError('invalid lab contract accepted: '+variant)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        try:lab.cp.protect_bytes(data,[{'symbol':'cp_callback'}],lab.cp.BACKEND,Path(tmp))
        except lab.cp.Rejected:refused+=1
        else:raise AssertionError('formal leaf profile accepted calls')
    # BLR runtime target mismatch: declared helper16, actual pointer helper9.
    import struct,resource
    mutated=bytearray(data);elf=lab.cp.Elf(data)
    va,size=elf.symbol('cp_indirect');site=int(config['functions']['cp_indirect']['calls'][0]['offset'],0)-4
    delta=elf.symbol('helper9')[0]-(va+site)
    adr=0x10000010|((delta&3)<<29)|(((delta>>2)&0x7ffff)<<5)
    struct.pack_into('<I',mutated,elf.offset(va+site,4),adr)
    only=dict(schema=1,functions={'cp_indirect':config['functions']['cp_indirect']})
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        negative,_=lab.protect(mutated,only,lab.cp.BACKEND,Path(tmp))
    negative_path=out/'wrong-indirect.so';negative_path.write_bytes(negative)
    p=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'loader'),str(negative_path)],
        capture_output=True,text=True,timeout=120,preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_CORE,(0,0)))
    assert p.returncode in (-5,133),(p.returncode,p.stdout,p.stderr)
    (out/'results.json').write_text(json.dumps(dict(baseline=baseline,runs=results),indent=2)+'\n')
    (out/'refusals.json').write_text(json.dumps(dict(contract_refusals=refused,
        indirect_mismatch_returncode=p.returncode,stderr=p.stderr,formal_calls_enabled=False),indent=2)+'\n')
    print('CALL_INTEGRATION_PASS 3 layouts; native callbacks, recursion, stack args, pair/sret, callee-saved/x18, threads/reloads')


if __name__=='__main__':main()
