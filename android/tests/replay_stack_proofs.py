#!/usr/bin/env python3
"""Re-prove exact already-executed corpus payloads using their recorded seeds."""
import argparse
import importlib.util
import json
from pathlib import Path
import tempfile
import zipfile

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('cp',ROOT/'android/catprotect_android.py')
cp=importlib.util.module_from_spec(spec);spec.loader.exec_module(cp)


def main():
    p=argparse.ArgumentParser();p.add_argument('--corpus',type=Path,required=True);p.add_argument('--leaf',action='store_true')
    a=p.parse_args();results=[]
    for optimization in (0,1,2):
        work=a.corpus/f'O{optimization}'
        if a.leaf:
            original=work/'libcatprotectcorpus.so'
            key='lib/arm64-v8a/libcatprotectcorpus.so'
            with zipfile.ZipFile(work/'protected.apk') as apk:protected=apk.read(key)
            report=json.loads((work/'protected.apk.protection.json').read_text())['libraries'][key]
        else:
            original=work/'original.so';protected=(work/'protected.so').read_bytes()
            report=json.loads((work/'protection.json').read_text())
        assert cp.sha(original.read_bytes())==report['input_sha256']
        assert cp.sha(protected)==report['output_sha256']
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            for index,f in enumerate(report['functions']):
                blob,metadata=cp.emit_payload(cp.BACKEND,original.resolve(),f['va'],f['size'],
                    f['payload_va'],f['seed'],(Path(tmp)/'payload.bin').resolve(),None if a.leaf else (work/f'abi-{index}.tsv').resolve())
                assert blob==protected[f['payload_offset']:f['payload_offset']+f['payload_bytes']],f['name']
                results.append(dict(optimization=optimization,name=f['name'],stack_analysis=metadata['stack_analysis'],
                                    exact_payload=True,seed=f['seed'],payload_sha256=cp.sha(blob)))
    (a.corpus/'stack-replay.json').write_text(json.dumps(dict(schema=1,backend_sha256=cp.sha(cp.BACKEND.read_bytes()),proofs=results),indent=2)+'\n')
    print('REPLAY_STACK_PASS exact_payloads='+str(len(results)))


if __name__=='__main__':main()
