#!/usr/bin/env python3
"""Protect existing NDK corpus canary binaries without recompiling their code."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import zipfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
from build_ndk_corpus import run,device
from ndk_environment import LOCK
spec=importlib.util.spec_from_file_location('lab',ROOT/'android/tools/protect_call_lab.py')
lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)


from tool_paths import java_home_default,sdk_default

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--corpus',type=Path,required=True)
    p.add_argument('--provider',type=Path,required=True)
    p.add_argument('--keystore',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--serial',required=True)
    p.add_argument('--sdk',type=Path,default=sdk_default(),required=sdk_default() is None)
    p.add_argument('--java-home',type=Path,default=java_home_default(),required=java_home_default() is None)
    a=p.parse_args();out=a.output.resolve()
    if out.exists():raise ValueError('use a new output directory')
    out.mkdir(parents=True);artifacts=[]
    bt=a.sdk/'build-tools'/LOCK['build_tools'];java=a.java_home/'bin/java.exe'
    os.environ['CATPROTECT_TEST_PASSWORD']='android-test-only'
    for optimization in (0,1,2):
        source=a.corpus/f'O{optimization}';work=out/f'O{optimization}';work.mkdir()
        data=(source/'unstripped.so').read_bytes();elf=lab.cp.Elf(data)
        va,size=elf.symbol('cp_ndk_canary');offset=elf.offset(va,size)
        words=struct.unpack_from('<'+'I'*(size//4),data,offset);sites=[]
        assert any(w&0xffffffe0==0xd53bd040 for w in words)
        for i,w in enumerate(words):
            if w&0xfc000000!=0x94000000:continue
            imm=w&0x3ffffff
            if imm&(1<<25):imm-=1<<26
            target=va+i*4+imm*4
            adrp,ldr,add,br=struct.unpack_from('<IIII',data,elf.offset(target,16))
            assert adrp&0x9f00001f==0x90000010 and ldr&0xffc003ff==0xf9400211 and br==0xd61f0220
            page_imm=((adrp>>5)&0x7ffff)<<2 | ((adrp>>29)&3)
            if page_imm&(1<<20):page_imm-=1<<21
            got=(target&~4095)+(page_imm<<12)+(((ldr>>10)&4095)*8)
            assert any(r['target']==got and r['type']==1026 and elf.metadata.symbols[r['symbol']]['name']=='__stack_chk_fail' for r in elf.metadata.relocations)
            sites.append(dict(offset=hex(i*4),target=hex(target),signature=dict(arguments=[],result='void'),noreturn=True))
        assert len(sites)==1
        entry='Java_org_catprotect_corpus_MainActivity_nativeCase'
        config=dict(schema=1,functions={'cp_ndk_canary':dict(signature=dict(arguments=['u64'],result='u64'),calls=sites)},
            thread_entries={entry:dict(arguments=['pointer','pointer','i64','i64','u64'],result='i64')})
        (work/'selection.json').write_text(json.dumps(config,indent=2)+'\n')
        protected,report=lab.protect(data,config,lab.cp.BACKEND,work,stack_provider=a.provider.read_bytes(),platform='android')
        assert report['functions'][0]['stack_analysis']['indexed_access_checks']>=2
        (work/'protected.so').write_bytes(protected);(work/'report.json').write_text(json.dumps(report,indent=2)+'\n')
        for kind in ('baseline','protected'):
            unsigned=work/(kind+'-unsigned.apk');aligned=work/(kind+'-aligned.apk');apk=work/(kind+'.apk')
            with zipfile.ZipFile(source/'baseline.apk') as src,zipfile.ZipFile(unsigned,'w') as dst:
                replaced=0
                for info in src.infolist():
                    if info.filename.startswith('META-INF/'):continue
                    content=src.read(info)
                    if info.filename=='lib/arm64-v8a/libcatprotectcorpus.so' and kind=='protected':content=protected;replaced+=1
                    dst.writestr(info,content)
                assert kind=='baseline' or replaced==1
            run(bt/'zipalign.exe','-P','16','-f','4',unsigned,aligned)
            run(java,'-jar',bt/'lib/apksigner.jar','sign','--ks',a.keystore,'--ks-key-alias','catprotect-test',
                '--ks-pass','env:CATPROTECT_TEST_PASSWORD','--out',apk,aligned)
            run(java,'-jar',bt/'lib/apksigner.jar','verify','--verbose',apk)
            run(bt/'zipalign.exe','-c','-P','16','4',apk)
        artifacts.append(dict(optimization=optimization,input_sha256=lab.cp.sha(data),baseline=str(work/'baseline.apk'),protected=str(work/'protected.apk'),report=str(work/'report.json')))
    (out/'artifacts.json').write_text(json.dumps(artifacts,indent=2)+'\n')
    device(a.sdk/'platform-tools/adb.exe',a.serial,artifacts,out)
    print('INDEXED_NDK_CORPUS_PASS existing O0/O1/O2 binaries; compiler canary bodies protected')


if __name__=='__main__':main()
