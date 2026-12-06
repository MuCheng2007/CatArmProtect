#!/usr/bin/env python3
"""AArch64 width/condition differential gate. Requires WSL cross GCC and QEMU."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('cp', ROOT/'android/catprotect_android.py')
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)


def run(*args):
    p = subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=120)
    if p.returncode:
        raise RuntimeError(f'{args}: exit={p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def build_fixture(out):
    asm = ['.text', '.p2align 2']
    names = []

    def function(name, body):
        names.append(name)
        asm.extend([f'.global {name}', f'.type {name},%function', name+':',
                    *body, f'.size {name},.-{name}'])

    # Branches must preserve both the tested X register and NZCV.
    for width in ('w', 'x'):
        for op in ('cbz', 'cbnz'):
            for zero in (False, True):
                name = f'{op}_{width}_{int(zero)}'
                reg = width+'zr' if zero else width+'0'
                function(name, ['cmp x1,x2', f'{op} {reg},1f',
                    'add x0,x0,#2', 'b 2f', '1: add x0,x0,#1',
                    '2: csel x0,x0,x1,eq', 'ret'])
    for width in ('w', 'x'):
        for condition in ('eq','ne','cs','cc','mi','pl','vs','vc',
                          'hi','ls','ge','lt','gt','le','al','nv'):
            for overlap in ('left','right','zero','separate'):
                dst = {'left':0, 'right':1, 'zero':0, 'separate':3}[overlap]
                left = width+'zr' if overlap == 'zero' else width+'0'
                function(f'sel_{width}_{condition}_{overlap}', [
                    'cmp x1,x2', f'csel {width}{dst},{left},{width}1,{condition}',
                    f'mov x0,x{dst}', 'ret'])
    asm.append('.section .note.GNU-stack,"",%progbits')
    (out/'width.S').write_text('\n'.join(asm)+'\n')
    name_list = ','.join(json.dumps(n) for n in names)
    source = r'''
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
int main(int argc,char **argv) {
 if(argc!=2)return 2;
 void *h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);
 if(!h){fprintf(stderr,"%s\n",dlerror());return 3;}
 const char *names[]={NAMES};
 const uint64_t v[]={0,1,0xffffffffULL,0x100000000ULL,0x100000005ULL,
   0x7fffffffffffffffULL,0x8000000000000000ULL,0xffffffffffffffffULL};
 for(unsigned n=0;n<sizeof(names)/sizeof(*names);n++) {
  uint64_t(*f)(uint64_t,uint64_t,uint64_t)=dlsym(h,names[n]);
  if(!f)return 4;
  for(unsigned a=0;a<8;a++)for(unsigned b=0;b<8;b++)for(unsigned c=0;c<8;c++)
   printf("%s %u %u %u %016llx\n",names[n],a,b,c,
      (unsigned long long)f(v[a],v[b],v[c]));
 }
 dlclose(h);return 0;
}
'''.replace('NAMES', name_list)
    (out/'loader.c').write_text(source)
    original = out/'original.so'
    run('aarch64-linux-gnu-gcc', '-shared', '-nostdlib', '-Wl,-z,max-page-size=16384',
        out/'width.S', '-o', original)
    run('aarch64-linux-gnu-gcc', '-O2', out/'loader.c', '-ldl', '-o', out/'loader')
    return names,original


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--backend', type=Path, default=cp.BACKEND)
    parser.add_argument('--output', type=Path, default=ROOT/'build/android-milestones/A01')
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    names,original=build_fixture(out)
    def execute(path):
        return run('qemu-aarch64', '-L', '/usr/aarch64-linux-gnu', out/'loader', path)
    baseline = execute(original)
    (out/'baseline.txt').write_text(baseline+'\n')
    results = {'functions':len(names), 'cases_per_seed':len(baseline.splitlines()), 'runs':[]}
    failures = 0
    for index in range(3):
        work = out/f'work-{index}'
        work.mkdir(exist_ok=True)
        data, report = cp.protect_bytes(original.read_bytes(),
            [{'symbol':n} for n in names], args.backend.resolve(), work)
        protected = out/f'protected-{index}.so'
        protected.write_bytes(data)
        actual = execute(protected)
        differences = [(a,b) for a,b in zip(baseline.splitlines(),actual.splitlines()) if a!=b]
        equal = actual == baseline
        failures += not equal
        results['runs'].append({'pass':equal, 'differences':len(differences),
            'first_differences':differences[:8], 'protection':report})
        print(f'width seed={index} cases={results["cases_per_seed"]} differences={len(differences)} pass={equal}', flush=True)
    (out/'results.json').write_text(json.dumps(results,indent=2)+'\n')
    if failures:
        raise SystemExit(1)
    print('WIDTH_REGRESSION_PASS')


if __name__ == '__main__':
    main()
