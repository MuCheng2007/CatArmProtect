#!/usr/bin/env python3
"""Real frontend rejection and QEMU execution at stack/CallVM depth boundaries."""
import importlib.util
import json
from pathlib import Path
import resource
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('lab',ROOT/'android/tools/protect_call_lab.py')
lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=120)
    if p.returncode:raise RuntimeError(f'{args}: {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def main():
    out=ROOT/'build/android-milestones/A06-stack-boundaries';out.mkdir(parents=True,exist_ok=True)
    assembly=['.text','.p2align 2']
    def fn(name,body):assembly.extend([f'.global {name}',f'.protected {name}',f'.type {name},%function',name+':',*body,f'.size {name},.-{name}'])
    fn('helper1',['add x0,x0,#33','ret'])
    fn('helper16',['add x0,x0,#33','ret'])
    for pages in (2,8,16):
        fn(f'frame{pages}',['sub sp,sp,#'+str(pages)+',lsl #12','stp x29,x30,[sp]','str x0,[sp,#16]',
            'bl helper1','ldr x1,[sp,#16]','add x0,x0,x1','ldp x29,x30,[sp]',
            'add sp,sp,#'+str(pages)+',lsl #12','ret'])
    fn('depth',['stp x29,x30,[sp,#-16]!','cbz x0,1f','sub x0,x0,#1','bl depth','add x0,x0,#1',
        'b 2f','1: mov x0,#7','2: ldp x29,x30,[sp],#16','ret'])
    fn('heavy',['sub sp,sp,#15,lsl #12','str x30,[sp]','bl 3f','ldr x30,[sp]',
        'add sp,sp,#15,lsl #12','ret','3: stp x29,x30,[sp,#-16]!',
        'cbz x0,4f','sub x0,x0,#1','bl 3b','add x0,x0,#1','b 5f',
        '4: mov x0,#7','5: ldp x29,x30,[sp],#16','ret'])
    fn('dynamic_sp',['sub sp,sp,x0','add sp,sp,x0','ret'])
    fn('oversized',['sub sp,sp,#16,lsl #12','sub sp,sp,#16','add sp,sp,#16','add sp,sp,#16,lsl #12','ret'])
    fn('drifting',['sub sp,sp,#16','sub x0,x0,#1','cbnz x0,drifting','add sp,sp,#16','ret'])
    fn('bad_return',['sub sp,sp,#16','ret'])
    fn('bad_tail',['b helper16','mov x0,x0'])
    fn('large_recursive',['sub sp,sp,#512','str x30,[sp]','cbz x0,1f','sub x0,x0,#1',
        'bl large_recursive','1: ldr x30,[sp]','add sp,sp,#512','ret'])
    assembly.append('.section .note.GNU-stack,"",%progbits')
    (out/'boundary.S').write_text('\n'.join(assembly)+'\n')
    (out/'loader.c').write_text(r'''
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
int main(int argc,char **argv){
 if(argc<2)return 2;void*h=dlopen(argv[1],2);if(!h){puts(dlerror());return 3;}
 uint64_t(*depth)(uint64_t)=dlsym(h,"depth");if(!depth)return 4;
 uint64_t(*heavy)(uint64_t)=dlsym(h,"heavy");if(!heavy)return 6;
 if(argc==3){printf("unexpected=%llu\n",(unsigned long long)(argv[2][0]=='h'?heavy(256):depth(257)));return 10;}
 unsigned cases=0;
 const char*names[]={"frame2","frame8","frame16"};
 for(unsigned n=0;n<3;n++){
  uint64_t(*f)(uint64_t)=dlsym(h,names[n]);if(!f)return 5;
  for(unsigned i=0;i<128;i++){uint64_t a=(UINT64_C(0x100000005)*i)^UINT64_C(0x8000000000000000);
   if(f(a)!=a*2+33)return 11;cases++;}
 }
 for(unsigned i=0;i<=256;i++){if(depth(i)!=i+7)return 12;cases++;}
 for(unsigned i=0;i<256;i++){if(heavy(i)!=i+7)return 13;cases++;}
 printf("STACK_BOUNDARY_PASS cases=%u\n",cases);return 0;
}
''')
    original=out/'original.so'
    run('aarch64-linux-gnu-gcc','-shared','-O2','-pthread','-Wl,-z,max-page-size=16384',out/'boundary.S',ROOT/'android/runtime/stack_guard.c','-o',original)
    run('aarch64-linux-gnu-gcc','-O2',out/'loader.c','-ldl','-o',out/'loader')
    data=original.read_bytes();elf=lab.cp.Elf(data)
    sig=lambda n:dict(arguments=['u64']*n,result='u64')
    def selection(names):
        import struct
        functions={}
        for name in names:
            va,size=elf.symbol(name);off=elf.offset(va,size);calls=[]
            for i,(word,) in enumerate(struct.iter_unpack('<I',data[off:off+size])):
                if word&0xfc000000!=0x94000000 and not (name=='bad_tail' and i==0):continue
                imm=word&0x3ffffff
                if imm&(1<<25):imm-=1<<26
                calls.append(dict(offset=hex(i*4),target=hex(va+i*4+imm*4),signature=sig(16 if name=='bad_tail' else 1)))
            functions[name]=dict(signature=sig(1),calls=calls)
        return dict(schema=1,functions=functions)
    baseline=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',original)
    print('baseline:',baseline,flush=True);runs=[]
    for index in range(3):
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            result,report=lab.protect(data,selection(['frame2','frame8','frame16','depth','heavy']),lab.cp.BACKEND,Path(tmp))
        path=out/f'protected-{index}.so';path.write_bytes(result)
        actual=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',path)
        assert actual==baseline
        assert [f['stack_analysis']['maximum_bytes'] for f in report['functions']]==[8192,32768,65536,4112,65536]
        runs.append(report);print(index,actual,flush=True)
    refusals={}
    for name in ('dynamic_sp','oversized','drifting','bad_return','bad_tail','large_recursive'):
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            try:lab.protect(data,selection([name]),lab.cp.BACKEND,Path(tmp))
            except (ValueError,lab.cp.Rejected) as error:refusals[name]=str(error)
            else:raise AssertionError('unsafe stack accepted: '+name)
        assert 'stack analysis' in refusals[name],refusals[name]
    p=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'loader'),str(out/'protected-0.so'),'exhaust'],
        capture_output=True,text=True,timeout=120,preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_CORE,(0,0)))
    assert p.returncode in (-5,133),(p.returncode,p.stdout,p.stderr)
    heavy=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'loader'),str(out/'protected-0.so'),'heavy'],
        capture_output=True,text=True,timeout=120,preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_CORE,(0,0)))
    assert heavy.returncode in (-5,133),(heavy.returncode,heavy.stdout,heavy.stderr)
    (out/'results.json').write_text(json.dumps(dict(baseline=baseline,runs=runs,refusals=refusals,
        internal_depth_limit=256,depth257_returncode=p.returncode,heavy256_returncode=heavy.returncode,stderr=p.stderr),indent=2)+'\n')
    print('STACK_BOUNDARY_INTEGRATION_PASS 8/32/64KiB; depth 0..256; six static refusals; depth257 hard-fault')


if __name__=='__main__':main()
