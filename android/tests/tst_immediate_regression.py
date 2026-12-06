#!/usr/bin/env python3
"""W-TST high-half poison, NZCV, XZR, and unchanged source-register execution."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('cp',ROOT/'android/catprotect_android.py')
cp=importlib.util.module_from_spec(spec);spec.loader.exec_module(cp)


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=180)
    if p.returncode:raise RuntimeError(f'{args}: {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def main():
    out=ROOT/'build/android-milestones/A07-tst-immediate';out.mkdir(parents=True,exist_ok=True)
    masks=[0xff,0xff00,0x80000000,0xffff0000,1,0x55555555,0x80000001]
    conditions=['eq','ne','cs','cc','mi','pl','vs','vc','hi','ls','ge','lt','gt','le']
    assembly=['.text'];rows=[]
    def fn(name,body):assembly.extend([f'.global {name}',f'.protected {name}',f'.type {name},%function',name+':',*body,f'.size {name},.-{name}'])
    for width in (32,64):
        for mask in masks:
            if width==64:mask={0x55555555:0x5555555555555555,0x80000001:0x8000000000000001}.get(mask,mask)
            name=f'flags_{width}_{mask:x}';rows.append((name,width,mask,-1))
            fn(name,[f'tst {"w0" if width==32 else "x0"},#{mask}',
                'cset x1,eq','cset x2,mi','orr x1,x1,x2,lsl #1','cset x2,cs','orr x1,x1,x2,lsl #2','cset x2,vs','orr x1,x1,x2,lsl #3','ret'])
            if width==64:continue
            for condition in conditions:
                name=f'branch_{mask:x}_{condition}';rows.append((name,32,mask,conditions.index(condition)))
                fn(name,[f'tst w0,#{mask}',f'b.{condition} 1f','mov x0,#0','ret','1: mov x0,#1','ret'])
    fn('zero_register',['tst wzr,#255','cset x0,eq','ret'])
    assembly.append('.section .note.GNU-stack,"",%progbits');(out/'tst.S').write_text('\n'.join(assembly)+'\n')
    table=','.join('{"%s",%d,UINT64_C(%d),%d}'%r for r in rows)
    (out/'host.c').write_text('''#include <stdint.h>
#include <stdio.h>
#include <dlfcn.h>
struct pair{uint64_t a,b;};struct row{const char* name;unsigned width;uint64_t mask;int condition;};
static const struct row rows[]={'''+table+'''};
static int condition(int c,int z,int n){switch(c){case 0:return z;case 1:return !z;case 2:return 0;case 3:return 1;case 4:return n;case 5:return !n;case 6:return 0;case 7:return 1;case 8:return 0;case 9:return 1;case 10:return !n;case 11:return n;case 12:return !z&&!n;default:return z||n;}}
int main(int argc,char** argv){(void)argc;void* h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){puts(dlerror());return 2;}unsigned checks=0,errors=0;
for(unsigned r=0;r<sizeof(rows)/sizeof(*rows);r++){
void* f=dlsym(h,rows[r].name);if(!f)return 3;
for(unsigned i=0;i<512;i++){uint32_t lows[]={0,1,255,256,0x80000000,0xffffffff,0x7fffffff,0x55555555};uint64_t a=((UINT64_C(0x9e3779b9)*i+1)<<32)|lows[i%8];uint64_t v=a&rows[r].mask;if(rows[r].width==32)v=(uint32_t)v;int z=v==0,n=(v>>(rows[r].width-1))!=0;
if(rows[r].condition<0){struct pair got=((struct pair(*)(uint64_t))f)(a);if(got.a!=a||got.b!=(unsigned)(z|(n<<1)))errors++;}
else if(((uint64_t(*)(uint64_t))f)(a)!=(unsigned)condition(rows[r].condition,z,n))errors++;
checks++;}}
uint64_t(*zero)(void)=dlsym(h,"zero_register");if(!zero)return 4;for(unsigned i=0;i<512;i++){if(zero()!=1)errors++;checks++;}
printf("TST_IMMEDIATE checks=%u errors=%u\\n",checks,errors);return errors?5:0;}
''')
    original=out/'original.so'
    run('aarch64-linux-gnu-gcc','-shared','-fPIC','-Wl,-z,max-page-size=16384',out/'tst.S','-o',original)
    run('aarch64-linux-gnu-gcc','-O2',out/'host.c','-ldl','-o',out/'host')
    execute=lambda path:run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'host',path)
    baseline=execute(original);data=original.read_bytes();selections=[dict(symbol=r[0]) for r in rows]+[dict(symbol='zero_register')];results=[]
    for i in range(3):
        with tempfile.TemporaryDirectory(dir=out) as tmp:protected,report=cp.protect_bytes(data,selections,cp.BACKEND,Path(tmp))
        path=out/f'protected-{i}.so';path.write_bytes(protected);actual=execute(path);assert actual==baseline
        results.append(dict(execution=actual,output_sha256=report['output_sha256']));print(i,actual,flush=True)
    reference={}
    old_backend=ROOT/'build/android-milestones/A06-frozen-final/catprotect-arm64'
    if old_backend.is_file():
        with tempfile.TemporaryDirectory(dir=out) as tmp:old,_=cp.protect_bytes(data,selections,old_backend,Path(tmp),legacy_backend=True)
        path=out/'old-backend.so';path.write_bytes(old)
        process=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'host'),str(path)],capture_output=True,text=True,timeout=180)
        assert process.returncode==5,(process.returncode,process.stdout,process.stderr)
        reference=dict(backend=str(old_backend),backend_sha256=cp.sha(old_backend.read_bytes()),exit_code=process.returncode,output=process.stdout.strip())
        print('OLD_BACKEND_COUNTEREXAMPLE',reference['output'],flush=True)
    (out/'results.json').write_text(json.dumps(dict(runs=results,functions=len(selections),checks_per_layout=len(selections)*512,baseline=baseline,reference=reference),indent=2)+'\n')
    print('TST_IMMEDIATE_REGRESSION_PASS W/X flags, 14 branch conditions, XZR, preserved input')


if __name__=='__main__':main()
