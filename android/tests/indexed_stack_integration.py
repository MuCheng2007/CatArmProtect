#!/usr/bin/env python3
"""Bounded stack-index execution and analysis counterexamples through real A64."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('lab',ROOT/'android/tools/protect_call_lab.py')
lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=180)
    if p.returncode:raise RuntimeError(f'{args}: {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def main():
    out=ROOT/'build/android-milestones/A07-indexed-stack';out.mkdir(parents=True,exist_ok=True)
    assembly=['.text']
    def fn(name,body):assembly.extend([f'.global {name}',f'.protected {name}',f'.type {name},%function',name+':',*body.splitlines(),f'.size {name},.-{name}'])
    positive={
        'masked':('and x8,x0,#63','x8'),
        'ubfx':('ubfx w8,w0,#8,#6','x8'),
        'uxtw':('and w8,w0,#63','w8,uxtw'),
        'sxtw':('and w8,w0,#63','w8,sxtw'),
        'joined':('cbz x1,1f\nand x8,x0,#15\nb 2f\n1: and x8,x0,#63\n2:','x8'),
        'spilled':('and x8,x0,#63\nstr x8,[sp,#16]\nldr x8,[sp,#16]','x8'),
        'offset':('and x8,x0,#31\nadd x8,x8,#16','x8'),
    }
    names=[]
    for name,(index,operand) in positive.items():
        name='cp_'+name;names.append(name)
        fn(name,f'sub sp,sp,#128\nadd x9,sp,#32\n{index}\nstrb w0,[x9,{operand}]\nldrb w0,[x9,{operand}]\nadd sp,sp,#128\nret')
    names+=['cp_scaled','cp_last_byte']
    fn('cp_scaled','sub sp,sp,#128\nadd x9,sp,#32\nand x8,x0,#7\nstr x0,[x9,x8,lsl #3]\nldr x0,[x9,x8,lsl #3]\nand x0,x0,#255\nadd sp,sp,#128\nret')
    fn('cp_last_byte','sub sp,sp,#128\nmov x9,sp\nand x8,x0,#127\nstrb w0,[x9,x8]\nldrb w0,[x9,x8]\nadd sp,sp,#128\nret')
    bad={
        'unknown':'mov x8,x0',
        'upper':'and x8,x0,#127',
        'negative':'mov x8,#-1',
        'joined_unknown':'cbz x1,1f\nand x8,x0,#63\nb 2f\n1: mov x8,x0\n2:',
        'wrapped':'and x8,x0,#63\nsub x8,x8,#1',
    }
    for name,index in bad.items():fn('bad_'+name,f'sub sp,sp,#128\nadd x9,sp,#32\n{index}\nstrb w0,[x9,x8]\nadd sp,sp,#128\nret')
    fn('bad_width','sub sp,sp,#128\nadd x9,sp,#96\nand x8,x0,#31\nstr x0,[x9,x8]\nadd sp,sp,#128\nret')
    fn('bad_scaled','sub sp,sp,#128\nadd x9,sp,#32\nand x8,x0,#63\nstr x0,[x9,x8,lsl #3]\nadd sp,sp,#128\nret')
    fn('bad_signed','sub sp,sp,#128\nadd x9,sp,#32\nmov w8,#-1\nstrb w0,[x9,w8,sxtw]\nadd sp,sp,#128\nret')
    fn('bad_dynamic_sp','sub sp,sp,#128\nand x8,x0,#15\nadd sp,sp,x8\nsub sp,sp,x8\nadd sp,sp,#128\nret')
    fn('bad_alias','sub sp,sp,#128\nadd x9,sp,#32\nstr x9,[sp,#16]\nmov x9,sp\nand x8,x0,#31\nstrb w0,[x9,x8]\nldr x9,[sp,#16]\nmov sp,x9\nadd sp,sp,#96\nret')
    fn('helper','mov x8,#4095\nret')
    fn('bad_call_clobber','sub sp,sp,#128\nstr x30,[sp,#112]\nand x8,x0,#63\nbl helper\nadd x9,sp,#32\nstrb w0,[x9,x8]\nldr x30,[sp,#112]\nadd sp,sp,#128\nret')
    assembly.append('.section .note.GNU-stack,"",%progbits')
    (out/'indexed.S').write_text('\n'.join(assembly)+'\n')
    (out/'host.c').write_text('''#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
int main(int argc,char** argv){(void)argc;void* h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){puts(dlerror());return 2;}
const char* names[]={'''+','.join('"'+n+'"' for n in names)+'''};unsigned checks=0;
for(unsigned n=0;n<sizeof(names)/sizeof(*names);n++){uint64_t(*f)(uint64_t,uint64_t)=dlsym(h,names[n]);if(!f)return 3;
for(unsigned i=0;i<4096;i++){uint64_t a=((uint64_t)i<<8)|(i&255);if(i&1)a|=UINT64_C(0x8000000000000000);for(unsigned b=0;b<2;b++){if(f(a,b)!=(a&255))return 4;checks++;}}}
printf("INDEXED_STACK_PASS checks=%u functions=%u\\n",checks,(unsigned)(sizeof(names)/sizeof(*names)));dlclose(h);return 0;}
''')
    original=out/'original.so'
    run('aarch64-linux-gnu-gcc','-shared','-O2','-fPIC','-pthread','-Wl,-z,max-page-size=16384',out/'indexed.S',ROOT/'android/runtime/stack_guard.c','-o',original)
    run('aarch64-linux-gnu-gcc','-O2',out/'host.c','-ldl','-o',out/'host')
    execute=lambda path:run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'host',path)
    baseline=execute(original);data=original.read_bytes();sig=dict(arguments=['u64','u64'],result='u64')
    config=dict(schema=1,functions={n:dict(signature=sig,calls=[]) for n in names});results=[]
    for i in range(3):
        with tempfile.TemporaryDirectory(dir=out) as tmp:protected,report=lab.protect(data,config,lab.cp.BACKEND,Path(tmp))
        path=out/f'protected-{i}.so';path.write_bytes(protected);actual=execute(path);assert actual==baseline
        assert all(f['stack_analysis']['indexed_access_checks']>=2 for f in report['functions'])
        report['execution']=actual;results.append(report);print(i,actual,flush=True)
    refusals=[]
    for name in [*('bad_'+n for n in bad),'bad_width','bad_scaled','bad_signed','bad_dynamic_sp','bad_alias','bad_call_clobber']:
        item=dict(signature=sig,calls=[])
        if name=='bad_call_clobber':item['calls']=[dict(offset='0xc',target='helper',signature=dict(arguments=[],result='void'))]
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            try:lab.protect(data,dict(schema=1,functions={name:item}),lab.cp.BACKEND,Path(tmp))
            except ValueError as e:
                assert 'stack analysis' in str(e),(name,str(e));refusals.append(dict(name=name,reason=str(e)))
            else:raise AssertionError('accepted '+name)
    (out/'results.json').write_text(json.dumps(dict(runs=results,refusals=refusals,checks_per_layout=len(names)*8192),indent=2)+'\n')
    print('INDEXED_STACK_INTEGRATION_PASS layouts=3 negative_cases='+str(len(refusals)))


if __name__=='__main__':main()
