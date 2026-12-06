#!/usr/bin/env python3
"""Exercise actual backend inspection and CLI refusal without publishing binaries."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('cp',ROOT/'android/catprotect_android.py')
cp=importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)


def main():
    out=ROOT/'build/android-milestones/A03'
    out.mkdir(parents=True,exist_ok=True)
    bodies={
        'good':'add w0,w0,#1\nret',
        'unknown':'.inst 0xffffffff\nret',
        'calls':'blr x1\nret',
        'fp':'fadd d0,d0,d1\nret',
        'simd':'add v0.4s,v0.4s,v1.4s\nret',
        'atomic':'ldar x0,[x0]\nret',
        'bti':'.inst 0xd503245f\nret',
        'pac':'.inst 0xd503233f\nret',
    }
    assembly=['.text','.p2align 2']
    for name,body in bodies.items():
        assembly.extend([f'.global {name}',f'.type {name},%function',name+':',body,f'.size {name},.-{name}'])
    source=out/'fixture.S'
    source.write_text('\n'.join(assembly)+'\n.section .note.GNU-stack,"",%progbits\n')
    library=out/'fixture.so'
    subprocess.run(['aarch64-linux-gnu-gcc','-shared','-nostdlib','-Wl,-z,max-page-size=16384',
                    str(source),'-o',str(library)],check=True)
    original=library.read_bytes()
    selections=[{'symbol':n} for n in bodies]
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        report=cp.inspect_bytes(original,selections,cp.BACKEND,Path(tmp))
    assert report['selected']==8 and report['eligible']==1 and report['rejected']==7,report
    for row in report['functions']:
        assert row['stages']['target_verified'] is False
        if row['selection']['symbol']!='good':
            assert not row['eligible'] and row['reason'],row
        else:
            assert row['stages']['runtime_implemented'] is True
    # FP has a decode/model implementation but is excluded from the formal profile.
    fp=next(r for r in report['functions'] if r['selection']['symbol']=='fp')
    assert fp['stages']['decode_only'] and fp['stages']['modeled'],fp
    assert fp['stages']['runtime_implemented'] is None
    (out/'mixed-report.json').write_text(json.dumps(report,indent=2)+'\n')
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        tmp=Path(tmp)
        for index,selected in enumerate(([],['unknown','calls','fp','simd','atomic','bti','pac'])):
            target=tmp/f'report-{index}.json'
            command=[sys.executable,str(ROOT/'android/catprotect_android.py'),'inspect',str(library),str(target)]
            for name in selected:
                command.extend(['--symbol',name])
            p=subprocess.run(command,capture_output=True,text=True)
            assert p.returncode==2,(p.returncode,p.stdout,p.stderr)
            assert json.loads(target.read_text())['eligible']==0
        sentinel=tmp/'existing.json'
        sentinel.write_text('keep')
        p=subprocess.run([sys.executable,str(ROOT/'android/catprotect_android.py'),'inspect',
            str(library),str(sentinel),'--symbol','good'],capture_output=True,text=True)
        assert p.returncode==2 and sentinel.read_text()=='keep'
        for name in list(bodies)[1:]:
            target=tmp/(name+'.so')
            p=subprocess.run([sys.executable,str(ROOT/'android/catprotect_android.py'),'so',
                str(library),str(target),'--symbol',name],capture_output=True,text=True)
            assert p.returncode==2 and not target.exists() and not Path(str(target)+'.protection.json').exists(),name
    assert library.read_bytes()==original
    print('CAPABILITY_INTEGRATION_PASS selected=8 eligible=1 rejected=7; zero coverage exits=2; no overwrite; rejected protection publishes nothing')


if __name__=='__main__':
    main()
