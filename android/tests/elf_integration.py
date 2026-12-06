#!/usr/bin/env python3
"""Real AArch64 dlopen differential and malformed/refusal checks (Ubuntu/QEMU)."""
import importlib.util
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('protect',ROOT/'android/catprotect_android.py')
cp=importlib.util.module_from_spec(spec);spec.loader.exec_module(cp)


def run(*args):
    r=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=120)
    if r.returncode: raise AssertionError(f'{args}: exit={r.returncode}\n{r.stdout}\n{r.stderr}')
    return r.stdout.strip()


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--demo-dir',type=Path,default=ROOT/'build/android-demo-v1')
    args=parser.parse_args()
    output=ROOT/'build/android-integration';output.mkdir(parents=True,exist_ok=True)
    run('aarch64-linux-gnu-gcc','-O2',ROOT/'android/tests/loader.c','-ldl','-o',output/'loader')
    # Use exactly the Android ABI .so from build_demo, not a host reimplementation.
    original=args.demo_dir/'libcatprotectdemo.so'
    data=original.read_bytes(); reports=[]
    baseline=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',output/'loader',original)
    print('baseline:',baseline,flush=True)
    selections=[{'symbol':n} for n in ('cp_mix','cp_flags','cp_memory','cp_pair','cp_c_checksum','cp_c_license')]
    for index in range(3):
        with tempfile.TemporaryDirectory(dir=output) as tmp:
            protected,report=cp.protect_bytes(data,selections,cp.BACKEND,Path(tmp))
        path=output/f'protected-{index}.so';path.write_bytes(protected)
        actual=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',output/'loader',path)
        assert actual==baseline,(actual,baseline)
        report['execution']='qemu-dlopen-differential-pass';reports.append(report)
        print(f'seed set {index}:',actual,flush=True)
    assert len({r['output_sha256'] for r in reports})==3
    for name in ('cp_unsupported','cp_calls'):
        with tempfile.TemporaryDirectory(dir=output) as tmp:
            try: cp.protect_bytes(data,[{'symbol':name}],cp.BACKEND,Path(tmp))
            except cp.Rejected as error: print(name,'REFUSED',str(error),flush=True)
            else: raise AssertionError('unsupported function was accepted: '+name)
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        path=Path(tmp)/'existing.so';path.write_bytes(b'keep')
        try: cp.publish(path,b'overwrite')
        except FileExistsError: pass
        else: raise AssertionError('overwrite allowed')
        assert path.read_bytes()==b'keep'
    for invalid in (data[:20],data[:64],b'not an elf'):
        try: cp.Elf(invalid)
        except cp.Rejected: pass
        else: raise AssertionError('malformed ELF accepted')
    (output/'results.json').write_text(json.dumps({'baseline':baseline,'runs':reports,
        'refusal_checks':2,'no_overwrite':True,'malformed_checks':3},indent=2)+'\n')
    print('ELF_INTEGRATION_PASS 3 profile sets; 8157 cases each; refusals and no-overwrite passed')


if __name__=='__main__':main()
