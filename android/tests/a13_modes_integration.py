#!/usr/bin/env python3
"""Same ELF corpora through native Mutation, VM, and native-Mutation-to-VM Ultra."""
import json,sys,shutil,importlib.util
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
from a06_regression import source_identity
from a10_state_integration import run
spec=importlib.util.spec_from_file_location('calls',ROOT/'android/tests/call_integration.py');calls=importlib.util.module_from_spec(spec);spec.loader.exec_module(calls)
cp=calls.lab.cp

def main():
    identity=source_identity();out=ROOT/'build/android-milestones/A13-modes';out.mkdir(parents=True,exist_ok=True)
    width=out/'width';width.mkdir(exist_ok=True)
    spec=importlib.util.spec_from_file_location('width_fixture',ROOT/'android/tests/width_regression.py');fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture);fixture.build_fixture(width)
    demo=out/'demo';demo.mkdir(exist_ok=True);shutil.copyfile(ROOT/'build/android-milestones/A02-demo/libcatprotectdemo.so',demo/'original.so');shutil.copyfile(ROOT/'android/tests/loader.c',demo/'loader.c');run('aarch64-linux-gnu-gcc','-O2',demo/'loader.c','-ldl','-o',demo/'loader')
    call=out/'call';call.mkdir(exist_ok=True);calls.fixtures(call)
    run('aarch64-linux-gnu-gcc','-shared','-fPIC','-O2','-Wl,-z,max-page-size=16384',call/'calls.S',ROOT/'android/runtime/stack_guard.c','-o',call/'original.so');run('aarch64-linux-gnu-gcc','-O2','-pthread',call/'loader.c','-ldl','-o',call/'loader')
    reports=[]
    for corpus,directory in (('width',width),('demo',demo),('call',call)):
        data=(directory/'original.so').read_bytes();baseline=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',directory/'loader',directory/'original.so');(directory/'baseline.txt').write_text(baseline+'\n')
        if corpus=='width':names=[line.split()[0] for line in baseline.splitlines()[::512]];assert len(names)==136
        elif corpus=='demo':names=['cp_mix','cp_flags','cp_memory','cp_pair','cp_c_checksum','cp_c_license']
        else:config=calls.config_for(data)
        for mode in ('mutation','vm','ultra'):
            for seed in range(2):
                work=directory/f'work-{mode}-{seed}';work.mkdir(exist_ok=True)
                if corpus=='call':protected,report=calls.lab.protect(data,config,cp.BACKEND,work,a12=True,mode=mode)
                else:protected,report=cp.protect_bytes(data,[dict(symbol=n) for n in names],cp.BACKEND,work,a12=True,mode=mode)
                path=directory/f'{mode}-{seed}.so';path.write_bytes(protected);actual=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',directory/'loader',path);assert actual==baseline,(corpus,mode,seed,actual[:400],baseline[:400])
                functions=report['functions'];assert all(f['protection_mode']==mode for f in functions)
                changes=sum(f['mutation_rewrites'] for f in functions);assert mode=='vm' or changes>0
                if mode=='mutation':assert all(f['bytecode_revision']==0 and f['thread_stack_guard'] is False for f in functions)
                if mode=='ultra':assert all(f['mutation_fixed_pc'] is True and f['executed_passes']==['arm64-native-mutation','arm64-vm'] for f in functions)
                (directory/f'{mode}-{seed}.json').write_text(json.dumps(report,indent=2)+'\n');reports.append(dict(corpus=corpus,mode=mode,seed=seed,functions=len(functions),rewrites=changes,execution_match=True,output_sha256=cp.sha(protected)));print(corpus,mode,seed,'PASS rewrites='+str(changes),flush=True)
    assert source_identity()==identity
    result=dict(schema=1,pass_=True,source_identity=identity,runs=reports,mode_images=18,width_checks=136*512*6,demo_checks=8157*6,call_runs=6,flags_register_memory_addresses=True)
    (out/'results.json').write_text(json.dumps(result,indent=2)+'\n');print('A13_MODES_INTEGRATION_PASS images=18 width_checks=417792 demo_checks=48942 call_runs=6',flush=True)
if __name__=='__main__':main()
