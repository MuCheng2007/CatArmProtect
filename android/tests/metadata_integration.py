#!/usr/bin/env python3
"""Actual NDK RELA/RELR/APS2, versioned symbols and native TLS metadata gates."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('cp',ROOT/'android/catprotect_android.py')
cp=importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)


def main():
    out=ROOT/'build/android-milestones/A05-metadata'
    out.mkdir(parents=True,exist_ok=True)
    lock=json.loads((ROOT/'android/toolchain.lock.json').read_text())
    clang=ROOT/'build/android-lab/toolchains'/lock['ndk']['archive_root']/'toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe'
    source=out/'fixture.c'
    source.write_text('''
__thread volatile unsigned long cp_tls=7;
__attribute__((noinline,visibility("protected")))
unsigned long cp_meta(unsigned long x){return x*17+3;}
void *cp_pointer=(void*)cp_meta;
unsigned long cp_tls_read(void){return ++cp_tls;}
''')
    version=out/'versions.map'
    version.write_text('CATPROTECT_1 { global: cp_meta; cp_tls; cp_tls_read; cp_pointer; local: *; };\n')
    results=[]
    for packing in ('none','relr','android'):
        original=out/f'{packing}.so'
        command=[str(clang),'--target=aarch64-linux-android29','-shared','-fPIC','-O1',
                 '-fno-emulated-tls','-Wl,-z,max-page-size=16384',
                 '-Wl,--pack-dyn-relocs='+packing,'-Wl,--version-script='+str(version),
                 str(source),'-o',str(original)]
        p=subprocess.run(command,capture_output=True,text=True,timeout=120)
        if p.returncode:raise RuntimeError(p.stdout+p.stderr)
        before=original.read_bytes()
        elf=cp.Elf(before)
        metadata=elf.metadata.report()
        assert metadata['tls'] and metadata['versions']['definitions'],metadata
        assert metadata['versions']['requirements'] and metadata['versions']['versym_count'],metadata
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            tmp=Path(tmp)
            if packing=='android':
                assert any(f['status']=='recognized_not_decoded' for f in metadata['relocation_formats'])
                try:cp.protect_bytes(before,[{'symbol':'cp_meta'}],cp.BACKEND,tmp)
                except cp.Rejected as error:reason=str(error)
                else:raise AssertionError('APS2 accepted without decoding')
                assert 'packed relocations' in reason
                outcome=dict(protected=False,reason=reason)
            else:
                data,report=cp.protect_bytes(before,[{'symbol':'cp_meta'}],cp.BACKEND,tmp)
                assert report['metadata_preserved']
                assert cp.Elf(data).metadata.report()==metadata
                (out/f'{packing}-protected.so').write_bytes(data)
                outcome=dict(protected=True,input_sha256=cp.sha(before),output_sha256=cp.sha(data))
                # A load-time pointer into the erased tail must be rejected.
                if packing=='none':
                    va,_=elf.symbol('cp_meta')
                    mutated=bytearray(before)
                    import struct
                    patched=False
                    for tag,value in elf.metadata.entries:
                        if tag!=7:continue
                        start=elf.metadata.location(value,elf.metadata.tags[8])
                        for off in range(start,start+elf.metadata.tags[8],24):
                            _,info,_=struct.unpack_from('<QQq',mutated,off)
                            if info&0xffffffff==1027:
                                struct.pack_into('<q',mutated,off+16,va+4)
                                patched=True
                                break
                    assert patched
                    try:cp.Elf(mutated).select([{'symbol':'cp_meta'}])
                    except cp.Rejected as error:assert 'indirect entry' in str(error)
                    else:raise AssertionError('dynamic indirect tail entry accepted')
        assert original.read_bytes()==before
        results.append(dict(packing=packing,metadata=metadata,**outcome))
        print('NDK_METADATA',packing,'PASS',flush=True)
    (out/'results.json').write_text(json.dumps(results,indent=2)+'\n')
    print('METADATA_INTEGRATION_PASS RELA/RELR preserve TLS+versions; APS2 refused; indirect tail entry refused')


if __name__=='__main__':main()
